//! Inverse of build::scope_key. The same encoding identifies open tuples
//! and the ones remembered only by a predecessor link.
use super::{invalid, Decoder};
use crate::community_id::{icmp_ports, Ports};
use pcap_evidence_core::tcp::FlowKey;
use pcap_evidence_core::tunnel::{TunnelEndpoints, TunnelHop, TunnelPath, MAX_MPLS_LABELS};
use pcap_evidence_core::wire::{Endpoint, Scope};
use pcap_evidence_core::Result;
use std::net::IpAddr;

fn address(d: &mut Decoder<'_>) -> Result<IpAddr> {
    Ok(match d.u8()? {
        4 => {
            let mut octets = [0; 4];
            octets.copy_from_slice(d.take(4)?);
            octets.into()
        }
        6 => {
            let mut octets = [0; 16];
            octets.copy_from_slice(d.take(16)?);
            octets.into()
        }
        _ => return Err(invalid(d, "invalid address family")),
    })
}

fn outer(d: &mut Decoder<'_>) -> Result<TunnelEndpoints> {
    let low = address(d)?;
    let high = address(d)?;
    if low > high || low.is_ipv4() != high.is_ipv4() {
        return Err(invalid(d, "invalid outer endpoints"));
    }
    Ok(TunnelEndpoints::canonical(low, high))
}

fn tunnel(d: &mut Decoder<'_>, max_depth: usize) -> Result<TunnelPath> {
    let mut hops = Vec::new();
    let mut depth = 0;
    for _ in 0..d.u32()? {
        let kind = d.u8()?;
        let hop = match kind {
            1 if hops.is_empty() => {
                let mut bssid = [0; 6];
                bssid.copy_from_slice(d.take(6)?);
                TunnelHop::Wlan { bssid }
            }
            // A link can add an MPLS stack independently of the number of
            // IP tunnels peeled, including on the original link.
            2 if !matches!(hops.last(), Some(TunnelHop::Mpls { .. })) => {
                let n = usize::from(d.u8()?);
                if !(1..=MAX_MPLS_LABELS).contains(&n) {
                    return Err(invalid(d, "invalid MPLS stack length"));
                }
                let mut labels = Vec::new();
                for _ in 0..n {
                    let label = d.u32()?;
                    if label >= 1 << 20 {
                        return Err(invalid(d, "invalid MPLS label"));
                    }
                    labels.push(label);
                }
                TunnelHop::Mpls { labels }
            }
            3..=5 if depth < max_depth => {
                depth += 1;
                if kind == 3 {
                    TunnelHop::Gre {
                        key: d.option_u32()?,
                        outer: outer(d)?,
                    }
                } else {
                    let vni = d.u32()?;
                    if vni >= 1 << 24 {
                        return Err(invalid(d, "invalid virtual network identifier"));
                    }
                    let outer = outer(d)?;
                    if kind == 4 {
                        TunnelHop::Vxlan { vni, outer }
                    } else {
                        TunnelHop::Geneve { vni, outer }
                    }
                }
            }
            _ => return Err(invalid(d, "invalid or excessive tunnel hops")),
        };
        hops.push(hop);
    }
    Ok(TunnelPath::from_hops(hops))
}

pub(super) fn read(d: &mut Decoder<'_>, max_depth: usize) -> Result<((u8, FlowKey), Ports)> {
    let protocol = d.u8()?;
    let section = d.u32()?;
    let interface = d.u32()?;
    let link_interface = d.option_u32()?;
    let mut vlans = Vec::new();
    for _ in 0..d.u32()? {
        let vlan = d.u16()?;
        if vlans.len() == 8 || vlan >= 1 << 12 {
            return Err(invalid(d, "invalid VLAN stack"));
        }
        vlans.push(vlan);
    }
    let scope = Scope {
        section,
        interface,
        link_interface,
        vlans,
        tunnel: tunnel(d, max_depth)?,
    };
    let a = Endpoint {
        address: address(d)?,
        port: d.u16()?,
    };
    let b = Endpoint {
        address: address(d)?,
        port: d.u16()?,
    };
    if a.address.is_ipv4() != b.address.is_ipv4() {
        return Err(invalid(d, "mixed address families"));
    }
    let ports = match protocol {
        6 | 17 | 132 if a <= b => Ports::Transport(a.port, b.port),
        1 | 58 => {
            let kind = u8::try_from(a.port).map_err(|_| invalid(d, "invalid ICMP type"))?;
            let code = u8::try_from(b.port).map_err(|_| invalid(d, "invalid ICMP code"))?;
            let (_, peer, one_way) = icmp_ports(protocol, kind, code);
            if peer != b.port || (!one_way && a > b) {
                return Err(invalid(d, "invalid ICMP endpoint pair"));
            }
            Ports::Icmp { kind, code }
        }
        _ => return Err(invalid(d, "unknown transport or unordered endpoints")),
    };
    Ok(((protocol, FlowKey { scope, a, b }), ports))
}
