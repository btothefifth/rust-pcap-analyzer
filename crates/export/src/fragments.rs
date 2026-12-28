//! A candidate is already a verified record with a fragment diagnostic.
//! Compare only the headers it can establish, never transport ports or bytes
//! inferred from other fragments.
#[cfg(test)]
mod tests;

use crate::{bad, retrieval::Packet, selection::Member};
use pcap_evidence_core::{
    layers::{self, Decoded},
    provenance::{EvidenceBytes, PacketId},
    tunnel::TunnelEndpoints,
    wire::{Datagram, Scope},
    Result,
};
use pcap_evidence_index::receipt::Receipt;
use std::{net::IpAddr, str::FromStr};

/// Index rows use a canonical encoding. The scope is shared across transport
/// protocols and endpoint pairs, and includes the complete encapsulation path.
pub(crate) fn scope_key(row: &str) -> Result<String> {
    Ok(Receipt::parse(row)?.raw("scope")?.to_owned())
}

/// Where a packet belongs, as the scope of its connection says it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Place {
    pub section: u32,
    pub interface: u32,
    pub line: Option<Side>,
}

/// The side of a declared line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Side {
    pub number: usize,
    /// The VLAN stack of the line, where it is another one than that of the packet.
    pub vlans: Option<Vec<u16>>,
}

impl Place {
    pub(crate) fn of(m: &Member, packet: &Packet) -> Result<Self> {
        let physical = (packet.interface.section, packet.interface.interface);
        let Some(header) = &m.header else {
            return Ok(Self::on(physical));
        };
        let logical = m.logical.get(&physical).copied();
        let place = Self::on((0, logical.ok_or_else(|| bad("export_logical_interface"))?));
        let Some((line, number)) = header.line(place.interface) else {
            return Ok(place);
        };
        let own = decode(packet, (0, place.interface)).map_or_else(Vec::new, |d| d.scope.vlans);
        let mut scope = Scope {
            section: 0,
            interface: place.interface,
            link_interface: None,
            vlans: own.clone(),
            tunnel: Default::default(),
        };
        header.join(&mut scope);
        if scope.interface != line.id {
            return Ok(place);
        }
        Ok(Self {
            section: 0,
            interface: line.id,
            line: Some(Side {
                number,
                vlans: (scope.vlans != own).then_some(scope.vlans),
            }),
        })
    }

    pub(crate) fn on((section, interface): (u32, u32)) -> Self {
        Self {
            section,
            interface,
            line: None,
        }
    }
}

pub(crate) fn applies(packet: &Packet, place: &Place, row: &str) -> Result<bool> {
    let session = Receipt::parse(row)?;
    let logical = (place.section, place.interface);
    if logical
        != (
            number(&session, "scope.section")?,
            number(&session, "scope.interface")?,
        )
    {
        return Ok(false);
    }
    let target = Target::read(&session)?;
    let line = place.line.as_ref();
    let vlans = line.and_then(|line| line.vlans.as_ref());
    Ok(decode(packet, logical).is_none_or(|mut datagram| {
        if let Some(vlans) = vlans {
            datagram.scope.vlans.clone_from(vlans);
        }
        target.matches(datagram)
    }))
}

/// The outermost datagram of one record, or `None` if it holds no intact one.
pub(crate) fn decode(packet: &Packet, logical: (u32, u32)) -> Option<Datagram> {
    let scope = Scope {
        section: logical.0,
        interface: logical.1,
        link_interface: None,
        vlans: Vec::new(),
        tunnel: Default::default(),
    };
    // This one-record view never enters a reassembler. Its spans live only
    // through the header walk, so the verified record hash identifies it.
    let id = PacketId {
        capture: packet.entry.record_sha256,
        frame: packet.entry.frame,
        record_offset: packet.entry.record_offset,
    };
    let raw = EvidenceBytes::from_packet(&packet.data, id, 0);
    match layers::decode(packet.interface.link_type & 0xffff, &raw, scope) {
        Ok(Decoded::Ip(datagram)) => Some(datagram),
        _ => None,
    }
}

fn number<T: FromStr>(row: &Receipt<'_>, path: &str) -> Result<T> {
    row.raw(path)?.parse().map_err(|_| bad("export_scope"))
}

struct Target {
    link_interface: Option<u32>,
    vlans: Vec<u16>,
    path: Vec<String>,
    addresses: TunnelEndpoints,
    protocol: u8,
}

impl Target {
    fn read(row: &Receipt<'_>) -> Result<Self> {
        let address = |path| -> Result<IpAddr> {
            row.string(path)?.parse().map_err(|_| bad("export_address"))
        };
        Ok(Self {
            link_interface: match row.raw("scope.link_interface")? {
                "null" => None,
                _ => Some(number(row, "scope.link_interface")?),
            },
            vlans: (0..row.array_len("scope.vlans")?)
                .map(|i| number(row, &format!("scope.vlans.{i}")))
                .collect::<Result<_>>()?,
            path: (0..row.array_len("scope.tunnel_path")?)
                .map(|i| row.string(&format!("scope.tunnel_path.{i}")))
                .collect::<Result<_>>()?,
            addresses: TunnelEndpoints::canonical(
                address("initiator.address")?,
                address("responder.address")?,
            ),
            protocol: number(row, "protocol")?,
        })
    }

    fn matches(&self, mut d: Datagram) -> bool {
        // Each successful peel adds at least one hop. The target path bounds
        // this walk, including when the index used a non-default tunnel depth.
        loop {
            let scope = &d.scope;
            if scope.link_interface != self.link_interface
                || !self.vlans.starts_with(&scope.vlans)
                || !self.path.starts_with(&scope.tunnel.v1_labels())
            {
                return false;
            }
            let next = self.path.get(scope.tunnel.len());
            let addresses = TunnelEndpoints::canonical(d.source, d.destination);
            let expected = match next {
                None if addresses == self.addresses && self.vlans == scope.vlans => self.protocol,
                None => return false,
                Some(label) => {
                    // An outer fragment still identifies the outer endpoints
                    // even when it contains no tunnel header.
                    if !label.ends_with(&format!("@{},{}", addresses.low(), addresses.high())) {
                        return false;
                    }
                    match label.split_once(':').map(|(kind, _)| kind) {
                        Some("gre") => 47,
                        Some("vxlan" | "geneve") => 17,
                        _ => return false,
                    }
                }
            };
            let later = d.fragment.as_ref().is_some_and(|f| f.offset != 0);
            if d.ipv6 && matches!(d.protocol, 0 | 43 | 51 | 60) {
                // Only the first fragment starts with the extension chain.
                if later {
                    return true;
                }
                let fragment = d.fragment.take();
                let Ok(mut normalized) = layers::normalize(d) else {
                    return true;
                };
                normalized.fragment = fragment;
                d = normalized;
            }
            if d.protocol != expected {
                return false;
            }
            if later || !matches!(d.protocol, 17 | 47) {
                return true;
            }
            match layers::peel_prefix(&d) {
                // The index accepts ordinary UDP on a tunnel port if the
                // tunnel decode fails. A partial child leaves that possibility
                // open for a session on the outer addresses.
                Ok(Some((_, None))) if next.is_none() => return true,
                Ok(Some((hop, inner))) => {
                    if next != Some(&hop.v1_label()) {
                        return false;
                    }
                    match inner {
                        Some(Decoded::Ip(child)) => d = child,
                        _ => return true,
                    }
                }
                Ok(None) => return next.is_none(),
                Err(_) => return true,
            }
        }
    }
}
