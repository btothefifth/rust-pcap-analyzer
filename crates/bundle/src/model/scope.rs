//! Match typed capture coordinates. A literal empty stack is distinct from
//! an open stack, and both VLANs and tunnel hops keep their outer-first order.
use super::load::{child, keys, number};
use super::*;
use pcap_evidence_core::{
    hex,
    tunnel::{TunnelEndpoints, TunnelHop, TunnelPath, MAX_MPLS_LABELS},
};
use pcap_evidence_index::{config::IndexEncoder, receipt::Receipt};
use std::net::IpAddr;

type Interface = (u32, u32, Option<u32>);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Declared {
    point: Option<String>,
    interface: Option<Interface>,
    vlans: Option<Vec<u16>>,
    tunnel: Option<TunnelPath>,
}

fn interface(s: &Scope) -> Interface {
    (s.section, s.interface, s.link_interface)
}

pub fn scope_json(capture_point: &str, scope: &Scope) -> Json {
    Declared {
        point: Some(capture_point.into()),
        interface: Some(interface(scope)),
        vlans: Some(scope.vlans.clone()),
        tunnel: Some(scope.tunnel.clone()),
    }
    .json()
}

fn open(r: &Receipt<'_>, key: &str) -> Result<bool> {
    Ok(r.raw(key)?.starts_with('"') && r.string(key)? == "*")
}

impl Declared {
    pub(super) fn parse(r: &Receipt<'_>) -> Result<Self> {
        let r = child(r, "scope").map_err(|_| invalid("map_scope_undeclared"))?;
        keys(&r, &["capture_point", "interface", "vlans", "tunnel_path"])
            .map_err(|_| invalid("map_scope_undeclared"))?;
        let point = match r.string("capture_point")? {
            s if s == "*" => None,
            s if s.is_empty() || s.len() > 4096 => return Err(invalid("map_capture_point")),
            s => Some(s),
        };
        let interface = if open(&r, "interface")? {
            None
        } else {
            let i = child(&r, "interface").map_err(|_| invalid("map_scope_undeclared"))?;
            keys(&i, &["section", "interface", "link_interface"])
                .map_err(|_| invalid("map_scope_undeclared"))?;
            Some((
                number(&i, "section")?,
                number(&i, "interface")?,
                if i.raw("link_interface")? == "null" {
                    None
                } else {
                    Some(number(&i, "link_interface")?)
                },
            ))
        };
        let vlans = if open(&r, "vlans")? {
            None
        } else {
            let count = r.array_len("vlans")?;
            if count > 8 {
                return Err(invalid("map_vlans"));
            }
            let mut v = Vec::new();
            for i in 0..count {
                let tag: u16 = number(&r, &format!("vlans.{i}"))?;
                if tag > 4095 {
                    return Err(invalid("map_vlans"));
                }
                v.push(tag);
            }
            Some(v)
        };
        let tunnel = if open(&r, "tunnel_path")? {
            None
        } else {
            let count = r.array_len("tunnel_path")?;
            if count > 16 {
                return Err(invalid("map_tunnel_path"));
            }
            let mut hops = Vec::new();
            for i in 0..count {
                hops.push(hop(&child(&r, &format!("tunnel_path.{i}"))?)?);
            }
            Some(TunnelPath::from_hops(hops))
        };
        Ok(Self {
            point,
            interface,
            vlans,
            tunnel,
        })
    }

    pub(super) fn matches(&self, point: &str, scope: &Scope) -> bool {
        self.point.as_deref().is_none_or(|p| p == point)
            && self.interface.is_none_or(|i| i == interface(scope))
            && self.vlans.as_ref().is_none_or(|v| v == &scope.vlans)
            && self.tunnel.as_ref().is_none_or(|t| t == &scope.tunnel)
    }

    pub(super) fn mask(&self) -> u8 {
        u8::from(self.point.is_some())
            | (u8::from(self.interface.is_some()) << 1)
            | (u8::from(self.vlans.is_some()) << 2)
            | (u8::from(self.tunnel.is_some()) << 3)
    }

    pub(super) fn encode(&self, e: &mut IndexEncoder) -> Result<()> {
        e.u8(self.mask());
        if let Some(p) = &self.point {
            e.text(p)?;
        }
        if let Some((section, id, link)) = self.interface {
            e.u32(section);
            e.u32(id);
            e.option_u32(link);
        }
        if let Some(v) = &self.vlans {
            e.u8(v.len() as u8);
            for &tag in v {
                e.u16(tag);
            }
        }
        if let Some(path) = &self.tunnel {
            e.u8(path.len() as u8);
            for hop in path.hops() {
                hop.encode(e)?;
            }
        }
        Ok(())
    }

    pub(super) fn json(&self) -> Json {
        Json::object([
            ("capture_point", self.point.as_deref().unwrap_or("*").into()),
            (
                "interface",
                self.interface.map_or_else(
                    || "*".into(),
                    |(section, id, link)| {
                        Json::object([
                            ("section", section.into()),
                            ("interface", id.into()),
                            ("link_interface", Json::opt_int(link)),
                        ])
                    },
                ),
            ),
            (
                "vlans",
                self.vlans
                    .as_ref()
                    .map_or_else(|| "*".into(), |v| Json::array(v.iter().map(Json::int))),
            ),
            (
                "tunnel_path",
                self.tunnel.as_ref().map_or_else(
                    || "*".into(),
                    |p| Json::array(p.hops().iter().map(render_hop)),
                ),
            ),
        ])
    }
}

fn outer(r: &Receipt<'_>) -> Result<TunnelEndpoints> {
    if r.array_len("outer")? != 2 {
        return Err(invalid("map_outer"));
    }
    let address = |p| {
        r.string(p)?
            .parse::<IpAddr>()
            .map_err(|_| invalid("map_outer"))
    };
    let (a, b) = (address("outer.0")?, address("outer.1")?);
    if a.is_ipv4() != b.is_ipv4() {
        return Err(invalid("map_outer"));
    }
    Ok(TunnelEndpoints::canonical(a, b))
}

fn hop(r: &Receipt<'_>) -> Result<TunnelHop> {
    let kind = r.string("kind")?;
    Ok(match kind.as_str() {
        "wlan" => {
            keys(r, &["kind", "bssid"])?;
            TunnelHop::Wlan {
                bssid: hex::decode_array(&r.string("bssid")?)
                    .ok_or_else(|| invalid("map_bssid"))?,
            }
        }
        "mpls" => {
            keys(r, &["kind", "labels"])?;
            let count = r.array_len("labels")?;
            if !(1..=MAX_MPLS_LABELS).contains(&count) {
                return Err(invalid("map_labels"));
            }
            let mut labels = vec![];
            for i in 0..count {
                let label: u32 = number(r, &format!("labels.{i}"))?;
                if label > 0xfffff {
                    return Err(invalid("map_labels"));
                }
                labels.push(label);
            }
            TunnelHop::Mpls { labels }
        }
        "gre" => {
            keys(r, &["kind", "key", "outer"])?;
            let key = if r.raw("key")? == "null" {
                None
            } else {
                Some(number(r, "key")?)
            };
            TunnelHop::Gre {
                key,
                outer: outer(r)?,
            }
        }
        "vxlan" | "geneve" => {
            keys(r, &["kind", "vni", "outer"])?;
            let vni: u32 = number(r, "vni")?;
            if vni > 0xff_ffff {
                return Err(invalid("map_vni"));
            }
            let outer = outer(r)?;
            if kind == "vxlan" {
                TunnelHop::Vxlan { vni, outer }
            } else {
                TunnelHop::Geneve { vni, outer }
            }
        }
        _ => return Err(invalid("map_tunnel_kind")),
    })
}

fn render_hop(h: &TunnelHop) -> Json {
    let outer = |o: &TunnelEndpoints| {
        Json::array([o.low().to_string().into(), o.high().to_string().into()])
    };
    match h {
        TunnelHop::Wlan { bssid } => Json::object([
            ("kind", "wlan".into()),
            ("bssid", hex::encode(bssid).into()),
        ]),
        TunnelHop::Mpls { labels } => Json::object([
            ("kind", "mpls".into()),
            ("labels", Json::array(labels.iter().map(Json::int))),
        ]),
        TunnelHop::Gre { key, outer: o } => Json::object([
            ("kind", "gre".into()),
            ("key", Json::opt_int(*key)),
            ("outer", outer(o)),
        ]),
        TunnelHop::Vxlan { vni, outer: o } | TunnelHop::Geneve { vni, outer: o } => {
            let kind = if matches!(h, TunnelHop::Vxlan { .. }) {
                "vxlan"
            } else {
                "geneve"
            };
            Json::object([
                ("kind", kind.into()),
                ("vni", (*vni).into()),
                ("outer", outer(o)),
            ])
        }
    }
}
