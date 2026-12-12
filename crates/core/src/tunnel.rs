//! Typed tunnel identity. A decoded datagram's [`crate::wire::Scope`] carries the
//! encapsulation path that led to it, so identical inner tuples behind different
//! tunnels, wireless networks or label stacks never merge.
//!
//! Identity is built from header fields. [`TunnelHop::v1_label`] is the version 1
//! string rendering that output schemas print; ordering follows that rendering
//! so map iteration, and therefore output order, is the same as when the path
//! was a list of those strings.
use crate::codec::{Dialect, Encoder};
use crate::wire::encode_address;
use crate::{Error, Result};
use std::cmp::Ordering;
use std::fmt::Write as _;
use std::net::IpAddr;

/// The outer addresses of an IP tunnel, in canonical (ascending) order so that
/// both directions of one conversation share a single identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct TunnelEndpoints {
    low: IpAddr,
    high: IpAddr,
}

impl TunnelEndpoints {
    pub fn canonical(a: IpAddr, b: IpAddr) -> Self {
        if a <= b {
            Self { low: a, high: b }
        } else {
            Self { low: b, high: a }
        }
    }
    pub fn low(&self) -> IpAddr {
        self.low
    }
    pub fn high(&self) -> IpAddr {
        self.high
    }
}

/// One encapsulation layer between the capture link and a decoded datagram.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum TunnelHop {
    /// IEEE 802.11 data frame, identified by its BSSID.
    Wlan {
        bssid: [u8; 6],
    },
    /// MPLS label stack, outermost label first.
    Mpls {
        labels: Vec<u32>,
    },
    /// GRE with its optional key.
    Gre {
        key: Option<u32>,
        outer: TunnelEndpoints,
    },
    Vxlan {
        vni: u32,
        outer: TunnelEndpoints,
    },
    Geneve {
        vni: u32,
        outer: TunnelEndpoints,
    },
}

/// The most labels an MPLS hop holds in a persisted form.
pub const MAX_MPLS_LABELS: usize = 16;

impl TunnelHop {
    /// The canonical form persisted formats share: kind `u8` (1 wlan, 2 mpls,
    /// 3 gre, 4 vxlan, 5 geneve), then wlan: the six BSSID bytes; mpls: a `u8`
    /// count and `u32` labels; gre: an optional `u32` key, then outer; vxlan
    /// and geneve: a `u32` VNI, then outer. Outer is the low then the high
    /// address.
    pub fn encode<D: Dialect>(&self, e: &mut Encoder<D>) -> Result<()> {
        let outer = |e: &mut Encoder<D>, o: &TunnelEndpoints| {
            encode_address(e, o.low());
            encode_address(e, o.high());
        };
        match self {
            Self::Wlan { bssid } => {
                e.u8(1);
                e.0.extend_from_slice(bssid);
            }
            Self::Mpls { labels } => {
                if labels.len() > MAX_MPLS_LABELS {
                    return Err(Error::limit("mpls_labels"));
                }
                e.u8(2);
                e.u8(labels.len() as u8);
                for label in labels {
                    e.u32(*label);
                }
            }
            Self::Gre { key, outer: o } => {
                e.u8(3);
                e.option_u32(*key);
                outer(e, o);
            }
            Self::Vxlan { vni, outer: o } => {
                e.u8(4);
                e.u32(*vni);
                outer(e, o);
            }
            Self::Geneve { vni, outer: o } => {
                e.u8(5);
                e.u32(*vni);
                outer(e, o);
            }
        }
        Ok(())
    }

    /// The version 1 rendering, for example `gre:Some(7)@192.0.2.1,192.0.2.2`,
    /// `vxlan:42@…`, `mpls:[16, 17]` or `wlan:<bssid hex>`.
    pub fn v1_label(&self) -> String {
        let mut out = String::new();
        match self {
            Self::Wlan { bssid } => {
                out.push_str("wlan:");
                out.push_str(&crate::sha256::hex(bssid));
            }
            Self::Mpls { labels } => {
                out.push_str("mpls:[");
                for (i, label) in labels.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    let _ = write!(out, "{label}");
                }
                out.push(']');
            }
            Self::Gre { key, outer } => {
                match key {
                    Some(key) => {
                        let _ = write!(out, "gre:Some({key})");
                    }
                    None => out.push_str("gre:None"),
                }
                push_outer(&mut out, outer);
            }
            Self::Vxlan { vni, outer } => {
                let _ = write!(out, "vxlan:{vni}");
                push_outer(&mut out, outer);
            }
            Self::Geneve { vni, outer } => {
                let _ = write!(out, "geneve:{vni}");
                push_outer(&mut out, outer);
            }
        }
        out
    }

    /// Rank of the v1 label prefix; labels of different kinds compare by it.
    fn kind_rank(&self) -> u8 {
        // "geneve:" < "gre:" < "mpls:" < "vxlan:" < "wlan:"
        match self {
            Self::Geneve { .. } => 0,
            Self::Gre { .. } => 1,
            Self::Mpls { .. } => 2,
            Self::Vxlan { .. } => 3,
            Self::Wlan { .. } => 4,
        }
    }
}

fn push_outer(out: &mut String, outer: &TunnelEndpoints) {
    let _ = write!(out, "@{},{}", outer.low, outer.high);
}

impl Ord for TunnelHop {
    fn cmp(&self, other: &Self) -> Ordering {
        // The v1 label is injective, so this order agrees with `Eq`.
        self.kind_rank()
            .cmp(&other.kind_rank())
            .then_with(|| self.v1_label().cmp(&other.v1_label()))
    }
}
impl PartialOrd for TunnelHop {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Encapsulation layers from the capture link inward. Only the link and tunnel
/// decoders extend a path.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TunnelPath(Vec<TunnelHop>);

impl TunnelPath {
    pub fn hops(&self) -> &[TunnelHop] {
        &self.0
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// A path of these hops, outermost first, as a store recorded it.
    pub fn from_hops(hops: Vec<TunnelHop>) -> Self {
        Self(hops)
    }
    pub(crate) fn push(&mut self, hop: TunnelHop) {
        self.0.push(hop);
    }
    /// The version 1 rendering: one label per hop, outermost first.
    pub fn v1_labels(&self) -> Vec<String> {
        self.0.iter().map(TunnelHop::v1_label).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outer() -> TunnelEndpoints {
        TunnelEndpoints::canonical([192, 0, 2, 2].into(), [192, 0, 2, 1].into())
    }

    #[test]
    fn v1_labels_match_the_original_debug_renderings() {
        let labels: Vec<u32> = vec![16, 17];
        let key: Option<u32> = Some(7);
        let none: Option<u32> = None;
        let cases = [
            (
                TunnelHop::Gre {
                    key,
                    outer: outer(),
                },
                format!("gre:{key:?}@192.0.2.1,192.0.2.2"),
            ),
            (
                TunnelHop::Gre {
                    key: none,
                    outer: outer(),
                },
                format!("gre:{none:?}@192.0.2.1,192.0.2.2"),
            ),
            (
                TunnelHop::Mpls {
                    labels: labels.clone(),
                },
                format!("mpls:{labels:?}"),
            ),
            (
                TunnelHop::Mpls { labels: vec![] },
                format!("mpls:{:?}", Vec::<u32>::new()),
            ),
            (
                TunnelHop::Vxlan {
                    vni: 42,
                    outer: outer(),
                },
                "vxlan:42@192.0.2.1,192.0.2.2".into(),
            ),
            (
                TunnelHop::Geneve {
                    vni: 9,
                    outer: TunnelEndpoints::canonical(
                        "2001:db8::2".parse().unwrap(),
                        "2001:db8::1".parse().unwrap(),
                    ),
                },
                "geneve:9@2001:db8::1,2001:db8::2".into(),
            ),
            (
                TunnelHop::Wlan {
                    bssid: [0, 0x11, 0x22, 0xaa, 0xbb, 0xcc],
                },
                "wlan:001122aabbcc".into(),
            ),
        ];
        for (hop, label) in cases {
            assert_eq!(hop.v1_label(), label);
        }
    }

    #[test]
    fn hop_order_is_the_order_of_their_v1_labels() {
        let hops = [
            TunnelHop::Gre {
                key: Some(10),
                outer: outer(),
            },
            TunnelHop::Gre {
                key: Some(9),
                outer: outer(),
            },
            TunnelHop::Gre {
                key: None,
                outer: outer(),
            },
            TunnelHop::Vxlan {
                vni: 123,
                outer: outer(),
            },
            TunnelHop::Vxlan {
                vni: 12,
                outer: outer(),
            },
            TunnelHop::Geneve {
                vni: 1,
                outer: outer(),
            },
            TunnelHop::Mpls { labels: vec![2] },
            TunnelHop::Mpls {
                labels: vec![10, 1],
            },
            TunnelHop::Wlan { bssid: [0xff; 6] },
            TunnelHop::Wlan { bssid: [0; 6] },
        ];
        for a in &hops {
            for b in &hops {
                assert_eq!(a.cmp(b), a.v1_label().cmp(&b.v1_label()), "{a:?} {b:?}");
                assert_eq!(a == b, a.v1_label() == b.v1_label());
            }
        }
    }
}
