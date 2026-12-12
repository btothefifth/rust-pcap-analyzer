//! Bounded link/tunnel extensions. Inner payloads are sliced from EvidenceBytes,
//! never copied into a fabricated packet identity. Tunnel paths isolate namespaces.
use crate::hex::encode as hex;
use crate::{
    json::Json,
    provenance::{EvidenceBytes, PacketId},
    tunnel::{TunnelEndpoints, TunnelHop},
    wire::{self, Datagram, Scope, TcpHeader},
    Error, ErrorCode, Result,
};
use std::net::IpAddr;

mod neighbor_discovery;

fn malformed(field: &'static str, detail: impl Into<String>) -> Error {
    Error::new(ErrorCode::ProtocolFraming, 0, field, detail)
}

/// A decoded link frame. An IP datagram's scope carries the tunnel path that
/// led to it, including wireless and MPLS layers.
pub enum Decoded {
    Ip(Datagram),
    Metadata {
        protocol: &'static str,
        data: Json,
        supported: bool,
    },
}
fn need(b: &[u8], n: usize, field: &'static str) -> Result<()> {
    need_extent(b, n, field, false)
}

fn need_extent(b: &[u8], n: usize, field: &'static str, partial: bool) -> Result<()> {
    if b.len() >= n {
        return Ok(());
    }
    if partial {
        Err(Error::new(
            crate::ErrorCode::Truncated,
            0,
            field,
            "truncated header or payload",
        ))
    } else {
        Err(malformed(field, "truncated header or payload"))
    }
}
fn u16be(b: &[u8], p: usize) -> u16 {
    u16::from_be_bytes([b[p], b[p + 1]])
}
fn u32be(b: &[u8], p: usize) -> u32 {
    u32::from_be_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]])
}

pub fn decode(link: u32, raw: &EvidenceBytes, scope: Scope) -> Result<Decoded> {
    decode_extent(link, raw, scope, false)
}
fn decode_extent(link: u32, raw: &EvidenceBytes, scope: Scope, partial: bool) -> Result<Decoded> {
    if !raw.validate() {
        return Err(malformed("provenance", "invalid input spans"));
    }
    if link == 127 || link == 105 {
        return wireless(link, raw, scope, partial);
    }
    let b = raw.data();
    let mut scoped = scope.clone();
    let layout = match link {
        1 => {
            need_extent(b, 14, "ethernet", partial)?;
            Some((14, u16be(b, 12)))
        }
        113 => {
            need_extent(b, 16, "sll", partial)?;
            Some((16, u16be(b, 14)))
        }
        276 => {
            need_extent(b, 20, "sll2", partial)?;
            scoped.link_interface = Some(u32be(b, 4));
            Some((20, u16be(b, 0)))
        }
        _ => None,
    };
    if let Some((mut p, mut ty)) = layout {
        while [0x8100, 0x88a8, 0x9100].contains(&ty) {
            if scoped.vlans.len() >= 8 {
                return Err(Error::limit("vlan_depth"));
            }
            need_extent(b, p + 4, "vlan", partial)?;
            scoped.vlans.push(u16be(b, p) & 0x0fff);
            ty = u16be(b, p + 2);
            p += 4;
        }
        if ty == 0x0806 {
            return arp(&b[p..]);
        }
        if ty == 0x8847 || ty == 0x8848 {
            return mpls(&raw.slice(p..raw.len())?, scoped, partial);
        }
    }
    Ok(Decoded::Ip(decode_ip(link, raw, scope, partial)?))
}
fn decode_ip(link: u32, raw: &EvidenceBytes, scope: Scope, partial: bool) -> Result<Datagram> {
    if partial {
        need_extent(raw.data(), 1, "network", true)?;
    }
    let id = raw
        .spans()
        .first()
        .ok_or_else(|| malformed("network", "empty network packet"))?
        .packet;
    let mut d = wire::decode_packet_extent(link, raw.data(), id, scope, partial)?;
    // wire::decode_packet made a temporary single-span view. Rebind its relative
    // offsets through the ORIGINAL evidence (possibly several IP fragments).
    let start = d
        .payload
        .spans()
        .first()
        .map_or(raw.len(), |s| s.packet_start);
    let end = start
        .checked_add(d.payload.len())
        .ok_or_else(|| Error::limit("network_offset"))?;
    d.payload = raw.slice(start..end)?;
    Ok(d)
}
fn arp(b: &[u8]) -> Result<Decoded> {
    need(b, 8, "arp")?;
    let h = usize::from(b[4]);
    let p = usize::from(b[5]);
    if h == 0 || p == 0 || h > 32 || p > 32 {
        return Err(malformed("arp", "unsupported address length"));
    }
    let total = 8 + 2 * (h + p);
    need(b, total, "arp_addresses")?;
    let protocol = u16be(b, 2);
    let ip = |x: &[u8]| -> String {
        if protocol == 0x0800 && x.len() == 4 {
            format!("{}.{}.{}.{}", x[0], x[1], x[2], x[3])
        } else {
            hex(x)
        }
    };
    Ok(Decoded::Metadata {
        protocol: "arp",
        supported: true,
        data: Json::object([
            ("hardware_type", u16be(b, 0).into()),
            ("protocol_type", protocol.into()),
            ("opcode", u16be(b, 6).into()),
            ("sender_hardware", hex(&b[8..8 + h]).into()),
            ("sender_protocol", ip(&b[8 + h..8 + h + p]).into()),
            ("target_hardware", hex(&b[8 + h + p..8 + 2 * h + p]).into()),
            ("target_protocol", ip(&b[8 + 2 * h + p..total]).into()),
        ]),
    })
}
fn mpls(raw: &EvidenceBytes, mut scope: Scope, partial: bool) -> Result<Decoded> {
    let b = raw.data();
    let mut labels = Vec::new();
    let mut p = 0;
    loop {
        if labels.len() >= 16 {
            return Err(Error::limit("mpls_depth"));
        }
        need_extent(b, p + 4, "mpls", partial)?;
        let word = u32be(b, p);
        p += 4;
        labels.push(word >> 12);
        if word & 0x100 != 0 {
            break;
        }
    }
    need_extent(b, p + 1, "mpls_payload", partial)?;
    let link = match b[p] >> 4 {
        4 => 228,
        6 => 229,
        _ => {
            return Ok(Decoded::Metadata {
                protocol: "mpls",
                supported: false,
                data: Json::object([
                    ("reason", "non_ip_or_pseudowire_payload_not_decoded".into()),
                    ("labels", Json::array(labels.into_iter().map(Json::from))),
                ]),
            })
        }
    };
    scope.tunnel.push(TunnelHop::Mpls { labels });
    Ok(Decoded::Ip(decode_ip(
        link,
        &raw.slice(p..raw.len())?,
        scope,
        partial,
    )?))
}
fn wireless(link: u32, raw: &EvidenceBytes, mut scope: Scope, partial: bool) -> Result<Decoded> {
    let b = raw.data();
    let mut start = 0usize;
    let mut radiotap_length = 0u16;
    let mut end = b.len();
    let mut flags = 0u8;
    if link == 127 {
        need(b, 8, "radiotap")?;
        if b[0] != 0 {
            return Err(malformed("radiotap", "unsupported version"));
        }
        radiotap_length = u16::from_le_bytes([b[2], b[3]]);
        start = usize::from(radiotap_length);
        if start < 8 {
            return Err(malformed("radiotap", "invalid header length"));
        }
        need(b, start, "radiotap")?;
        let present = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        let mut at = 4;
        let mut word = present;
        let mut words = 0;
        loop {
            words += 1;
            if words > 16 {
                return Err(Error::limit("radiotap_present_words"));
            }
            at += 4;
            if word & 0x8000_0000 == 0 {
                break;
            }
            need(&b[..start], at + 4, "radiotap_present")?;
            word = u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        }
        if present & 1 != 0 {
            at = (at + 7) & !7;
            need(&b[..start], at + 8, "radiotap_tsft")?;
            at += 8;
        }
        if present & 2 != 0 {
            need(&b[..start], at + 1, "radiotap_flags")?;
            flags = b[at];
        }
        if flags & 0x10 != 0 && !partial {
            end = end
                .checked_sub(4)
                .ok_or_else(|| malformed("radiotap", "missing FCS"))?;
        }
        if start > end {
            return Err(malformed("radiotap", "FCS overlaps radiotap header"));
        }
    }
    need(&b[..end], start + 24, "80211")?;
    let fc = u16::from_le_bytes([b[start], b[start + 1]]);
    let subtype = (fc >> 4) & 15;
    let typ = (fc >> 2) & 3;
    let unsupported = |reason: &'static str| {
        Ok(Decoded::Metadata {
            protocol: "802.11",
            supported: false,
            data: Json::object([
                ("reason", reason.into()),
                ("frame_control", fc.into()),
                ("radiotap_length", radiotap_length.into()),
            ]),
        })
    };
    if fc & 3 != 0 || typ != 2 || subtype & 4 != 0 {
        return unsupported("non_data_or_null_frame");
    }
    if fc & 0x4000 != 0 {
        return unsupported("encrypted_80211_not_decrypted");
    }
    if flags & 0x40 != 0 {
        return unsupported("radiotap_reports_bad_fcs");
    }
    if fc & 0x0400 != 0 || b[start + 22] & 15 != 0 {
        return unsupported("80211_fragmentation_not_reassembled");
    }
    let both = fc & 0x0300 == 0x0300;
    let mut length = 24 + usize::from(both) * 6;
    if subtype & 8 != 0 {
        need(&b[..end], start + length + 2, "80211_qos")?;
        if b[start + length] & 0x80 != 0 {
            return unsupported("amsdu_not_deaggregated");
        }
        length += 2;
        if fc & 0x8000 != 0 {
            length += 4;
        }
    }
    if flags & 0x20 != 0 {
        length = (length + 3) & !3;
    }
    let p = start + length;
    need(&b[..end], p + 8, "80211_llc_snap")?;
    if b[p..p + 3] != [0xaa, 0xaa, 3]
        || ![&[0, 0, 0][..], &[0, 0, 0xf8][..]].contains(&&b[p + 3..p + 6])
    {
        return unsupported("non_snap_payload");
    }
    let ty = u16be(b, p + 6);
    // Preserve capture-layer namespace instead of merging all WLAN traffic.
    let bssid = match fc & 0x0300 {
        0 => start + 16,
        0x0100 => start + 4,
        0x0200 => start + 10,
        _ => start + 4,
    };
    let mut address = [0; 6];
    address.copy_from_slice(&b[bssid..bssid + 6]);
    scope.tunnel.push(TunnelHop::Wlan { bssid: address });
    ethertype(ty, &raw.slice(p + 8..end)?, scope, partial)
}
fn ethertype(ty: u16, raw: &EvidenceBytes, scope: Scope, partial: bool) -> Result<Decoded> {
    match ty {
        0x0800 => Ok(Decoded::Ip(decode_ip(228, raw, scope, partial)?)),
        0x86dd => Ok(Decoded::Ip(decode_ip(229, raw, scope, partial)?)),
        0x6558 => decode_extent(1, raw, scope, partial),
        0x8847 | 0x8848 => mpls(raw, scope, partial),
        0x0806 => arp(raw.data()),
        _ => Ok(Decoded::Metadata {
            protocol: "ethernet",
            supported: false,
            data: Json::object([
                ("reason", "unsupported_inner_ethertype".into()),
                ("ethertype", ty.into()),
            ]),
        }),
    }
}
/// Reassembled IPv6 payload can still contain post-fragment extension headers.
pub fn normalize(mut d: Datagram) -> Result<Datagram> {
    if d.fragment.is_some() {
        return Err(malformed("network", "normalize only after reassembly"));
    }
    if !d.ipv6 {
        return Ok(d);
    }
    let mut p = 0usize;
    let mut next = d.protocol;
    let b = d.payload.data();
    let mut depth = 0;
    while [0, 43, 51, 60].contains(&next) {
        depth += 1;
        if depth > 16 {
            return Err(Error::limit("ipv6_extension_depth"));
        }
        need(b, p + 2, "ipv6_extension")?;
        let n = if next == 51 {
            (usize::from(b[p + 1]) + 2) * 4
        } else {
            (usize::from(b[p + 1]) + 1) * 8
        };
        need(b, p + n, "ipv6_extension")?;
        if wire::ipv6_checksum_context(next, &b[p..p + n])? == wire::ChecksumContext::Unsupported {
            d.checksum_context = wire::ChecksumContext::Unsupported;
        }
        next = b[p];
        p += n;
    }
    if next == 44 {
        return Err(malformed("ipv6_fragment", "nested fragment header"));
    }
    d.protocol = next;
    d.declared_payload_len = d
        .declared_payload_len
        .checked_sub(p)
        .ok_or_else(|| malformed("network", "extension exceeds declared IP length"))?;
    d.payload = d.payload.slice(p..d.payload.len())?;
    d.network_header_len = d
        .network_header_len
        .checked_add(p)
        .ok_or_else(|| Error::limit("network_header"))?;
    Ok(d)
}
/// An optional validated encapsulation. Port hints select VXLAN/Geneve framing;
/// conflicting hints, unknown critical options, GRE routing/version extensions,
/// and encrypted tunnels never authorize inner decoding.
/// The inner datagram's scope already includes the returned hop.
/// Whether a UDP datagram names a UDP tunnel port (VXLAN 4789, Geneve 6081)
/// on either side: only such a datagram is an outer tunnel layer to `peel`.
pub fn udp_tunnel_hinted(d: &Datagram) -> bool {
    let b = d.payload.data();
    d.protocol == 17
        && b.len() >= 4
        && [u16be(b, 0), u16be(b, 2)]
            .iter()
            .any(|port| *port == 4789 || *port == 6081)
}
pub fn peel(d: &Datagram) -> Result<Option<(Decoded, TunnelHop)>> {
    d.require_complete()?;
    peel_extent(d, TunnelExtent::Complete, |_| {})
}

/// Inspect a captured prefix for fragment membership checks only. A known
/// tunnel hop can rule out a candidate even when the child header is missing.
/// Neither the hop nor a partial child establishes a reassembled datagram.
pub fn peel_prefix(d: &Datagram) -> Result<Option<(TunnelHop, Option<Decoded>)>> {
    if d.fragment.as_ref().is_some_and(|f| f.offset != 0) {
        return Err(malformed("tunnel_prefix", "missing initial fragment"));
    }
    let extent = TunnelExtent::Prefix {
        ip_length_known: d.fragment.is_none(),
    };
    let mut observed = None;
    match peel_extent(d, extent, |hop| observed = Some(hop.clone())) {
        Ok(result) => Ok(result.map(|(inner, hop)| (hop, Some(inner)))),
        Err(error) => observed.map(|hop| Some((hop, None))).ok_or(error),
    }
}
#[derive(Clone, Copy)]
enum TunnelExtent {
    Complete,
    Prefix { ip_length_known: bool },
    // Recover the identity of an earlier observation after definitive rejection.
    Resolve,
}

fn peel_extent(
    d: &Datagram,
    extent: TunnelExtent,
    observe: impl FnOnce(&TunnelHop),
) -> Result<Option<(Decoded, TunnelHop)>> {
    let partial = !matches!(extent, TunnelExtent::Complete);
    let ip_end = match extent {
        TunnelExtent::Complete
        | TunnelExtent::Prefix {
            ip_length_known: true,
        } => Some(d.declared_payload_len),
        _ => None,
    };
    let outer = TunnelEndpoints::canonical(d.source, d.destination);
    let decode_child = |ty, start, captured_end, declared_end: Option<usize>, hop: TunnelHop| {
        observe(&hop);
        let payload = d.payload.slice(start..captured_end)?;
        let mut scope = d.scope.clone();
        scope.tunnel.push(hop.clone());
        let child = ethertype(ty, &payload, scope, partial)?;
        if let (Decoded::Ip(inner), Some(end)) = (&child, declared_end) {
            let missing = inner
                .declared_payload_len
                .saturating_sub(inner.payload.len());
            if missing > end.saturating_sub(captured_end) {
                return Err(malformed(
                    "tunnel",
                    "inner IP length exceeds enclosing payload",
                ));
            }
        }
        Ok((child, hop))
    };
    let b = d.payload.data();
    let (ty, start, hop) = if d.protocol == 47 {
        need_extent(b, 4, "gre", partial)?;
        let f = u16be(b, 0);
        let ty = u16be(b, 2);
        if f & !0xb000 != 0 {
            return Err(malformed(
                "gre",
                "routing/version/reserved flags not supported",
            ));
        }
        let mut p = 4;
        let mut key = None;
        if f & 0x8000 != 0 {
            need_extent(b, p + 4, "gre_checksum", partial)?;
            if u16be(b, p + 2) != 0 || (!partial && wire::internet_checksum(b) != 0) {
                // One error for both causes: the stream output pins this text.
                return Err(malformed(
                    "gre_checksum",
                    "invalid checksum or reserved field",
                ));
            }
            p += 4;
        }
        if f & 0x2000 != 0 {
            need_extent(b, p + 4, "gre_key", partial)?;
            key = Some(u32be(b, p));
            p += 4;
        }
        if f & 0x1000 != 0 {
            need_extent(b, p + 4, "gre_sequence", partial)?;
            p += 4;
        }
        (ty, p, TunnelHop::Gre { key, outer })
    } else if d.protocol == 17 {
        need_extent(b, 8, "udp_tunnel", partial)?;
        let src = u16be(b, 0);
        let dst = u16be(b, 2);
        let n = usize::from(u16be(b, 4));
        if n < 8 || ip_end.is_some_and(|end| n > end) {
            return Err(malformed("udp_tunnel", "invalid UDP length"));
        }
        let vx = src == 4789 || dst == 4789;
        let ge = src == 6081 || dst == 6081;
        if vx && ge {
            return Err(malformed("udp_tunnel", "ambiguous tunnel hints"));
        }
        if !vx && !ge {
            return Ok(None);
        }
        let udp_end = (!matches!(extent, TunnelExtent::Resolve)).then_some(n);
        let n = n.min(b.len());
        let t = &b[8..n];
        need_extent(t, 8, "udp_tunnel_header", partial)?;
        let vni = (u32::from(t[4]) << 16) | (u32::from(t[5]) << 8) | u32::from(t[6]);
        if vx {
            if t[0] != 8 || t[1..4] != [0, 0, 0] || t[7] != 0 {
                return Err(malformed("vxlan", "unsupported flags/reserved bits"));
            }
            // Honor UDP length rather than accidentally decoding trailing IP bytes.
            return Ok(Some(decode_child(
                0x6558,
                16,
                n,
                udp_end,
                TunnelHop::Vxlan { vni, outer },
            )?));
        }
        if t[0] >> 6 != 0 || t[1] & 0x3f != 0 || t[7] != 0 {
            return Err(malformed("geneve", "unsupported version/reserved bits"));
        }
        let options = usize::from(t[0] & 0x3f) * 4;
        need_extent(t, 8 + options, "geneve_options", partial)?;
        let mut p = 8;
        let mut critical = false;
        while p < 8 + options {
            need_extent(&t[..8 + options], p + 4, "geneve_option", partial)?;
            if t[p + 3] & 0xe0 != 0 {
                return Err(malformed("geneve_option", "reserved option bits"));
            }
            critical |= t[p + 2] & 0x80 != 0;
            let size = 4 + usize::from(t[p + 3] & 31) * 4;
            need_extent(&t[..8 + options], p + size, "geneve_option", partial)?;
            p += size;
        }
        if critical || t[1] & 0x40 != 0 {
            return Err(malformed(
                "geneve",
                "unknown critical option not interpreted",
            ));
        }
        if t[1] & 0x80 != 0 {
            return Err(malformed(
                "geneve",
                "OAM payload not treated as user traffic",
            ));
        }
        return Ok(Some(decode_child(
            u16be(t, 2),
            16 + options,
            n,
            udp_end,
            TunnelHop::Geneve { vni, outer },
        )?));
    } else {
        return Ok(None);
    };
    Ok(Some(decode_child(ty, start, d.payload.len(), ip_end, hop)?))
}
/// ICMP and SCTP metadata, not ICMP sessions or SCTP association reassembly.
pub fn transport_metadata(d: &Datagram) -> Result<Option<(&'static str, Json)>> {
    read_transport_metadata(d, true)
}

pub(crate) fn read_transport_metadata(
    d: &Datagram,
    discovery: bool,
) -> Result<Option<(&'static str, Json)>> {
    let b = d.payload.data();
    match d.protocol {
        1 | 58 => {
            need(b, 4, "icmp")?;
            let valid = if d.protocol == 1 {
                Json::Bool(wire::internet_checksum(b) == 0)
            } else if d.checksum_context == wire::ChecksumContext::Unsupported {
                Json::Null
            } else {
                let mut c = crate::checksum::InternetChecksum::new();
                match (d.source, d.destination) {
                    (IpAddr::V6(a), IpAddr::V6(z)) => {
                        c.update(&a.octets());
                        c.update(&z.octets());
                    }
                    _ => return Err(malformed("icmpv6", "wrong address family")),
                }
                c.update(&(b.len() as u32).to_be_bytes());
                c.update(&[0, 0, 0, 58]);
                c.update(b);
                Json::Bool(c.finish() == 0)
            };
            let echo = if (d.protocol == 1 && [0, 8].contains(&b[0]))
                || (d.protocol == 58 && [128, 129].contains(&b[0]))
            {
                need(b, 8, "icmp_echo")?;
                Json::object([
                    ("identifier", u16be(b, 4).into()),
                    ("sequence", u16be(b, 6).into()),
                ])
            } else {
                Json::Null
            };
            let mut fields = vec![
                ("type", b[0].into()),
                ("code", b[1].into()),
                ("checksum_valid", valid),
                ("echo", echo),
            ];
            if discovery && d.protocol == 58 && d.ipv6 {
                if let Some(nd) = neighbor_discovery::observe(d) {
                    fields.push(("neighbor_discovery", nd));
                }
            }
            Ok(Some((
                if d.protocol == 1 { "icmp" } else { "icmpv6" },
                Json::Object(fields),
            )))
        }
        132 => {
            need(b, 12, "sctp")?;
            let mut p = 12;
            let mut chunks = Vec::new();
            while p < b.len() {
                if chunks.len() >= 256 {
                    return Err(Error::limit("sctp_chunks"));
                }
                need(b, p + 4, "sctp_chunk")?;
                let length = u16be(b, p + 2);
                let n = usize::from(length);
                if n < 4 {
                    return Err(malformed("sctp_chunk", "length smaller than header"));
                }
                need(b, p + n, "sctp_chunk")?;
                let data = if b[p] == 0 {
                    if n < 16 {
                        return Err(malformed("sctp_data", "truncated DATA chunk"));
                    }
                    Json::object([
                        ("tsn", u32be(b, p + 4).into()),
                        ("stream_id", u16be(b, p + 8).into()),
                        ("stream_sequence", u16be(b, p + 10).into()),
                        ("ppid", u32be(b, p + 12).into()),
                    ])
                } else {
                    Json::Null
                };
                chunks.push(Json::object([
                    ("type", b[p].into()),
                    ("flags", b[p + 1].into()),
                    ("length", length.into()),
                    ("data_header", data),
                ]));
                p += (n + 3) & !3;
                need(b, p, "sctp_padding")?;
            }
            let actual = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
            let mut crc = !0u32;
            for (i, &x) in b.iter().enumerate() {
                crc ^= u32::from(if (8..12).contains(&i) { 0 } else { x });
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        (crc >> 1) ^ 0x82f6_3b78
                    } else {
                        crc >> 1
                    };
                }
            }
            Ok(Some((
                "sctp",
                Json::object([
                    ("source_port", u16be(b, 0).into()),
                    ("destination_port", u16be(b, 2).into()),
                    ("verification_tag", u32be(b, 4).into()),
                    ("crc32c_valid", (!crc == actual).into()),
                    ("chunks", Json::Array(chunks)),
                    ("association_reassembly", "not_implemented".into()),
                ]),
            )))
        }
        _ => Ok(None),
    }
}

/// Recover the path and TCP header for loss attribution. A checksum can be
/// adjudicated when its entire covered extent is captured.
pub fn snapped_tcp(
    link: u32,
    raw: &EvidenceBytes,
    scope: Scope,
    max_depth: usize,
    policy: wire::ChecksumPolicy,
) -> Option<TcpWitness> {
    let Decoded::Ip(datagram) = decode_extent(link, raw, scope, true).ok()? else {
        return None;
    };
    tcp_prefix_path(&datagram, max_depth, HeaderUse::Loss(policy))
}

#[derive(Clone, Copy)]
pub enum HeaderUse {
    Loss(wire::ChecksumPolicy),
    Pending(wire::ChecksumPolicy),
    Resolve,
}

impl HeaderUse {
    fn policy(self) -> Option<wire::ChecksumPolicy> {
        match self {
            Self::Loss(policy) | Self::Pending(policy) => Some(policy),
            Self::Resolve => None,
        }
    }
}

/// A TCP header observed in one packet. The scope, including its tunnel path,
/// selects the flow namespace; the packet is the loss witness.
#[derive(Clone, Debug)]
pub struct TcpWitness {
    pub scope: Scope,
    pub header: TcpHeader,
    pub packet: PacketId,
}

/// TCP identity from a classified fragment set and its position in that set.
#[derive(Clone)]
pub struct PrefixHeader {
    pub witness: TcpWitness,
    offset: usize,
}

impl PrefixHeader {
    /// The header `observation` found directly in `datagram`, without a tunnel walk.
    pub fn direct(datagram: &Datagram, observation: &wire::TcpHeaderObservation) -> Self {
        Self {
            witness: TcpWitness {
                scope: datagram.scope.clone(),
                header: observation.header,
                packet: observation.packet,
            },
            // The observation was read from this datagram's own spans.
            offset: prefix_offset(datagram, observation).unwrap_or(0),
        }
    }

    pub fn witness_for(&self, incoming: &Datagram) -> TcpWitness {
        let mut witness = self.witness.clone();
        // A shorter duplicate may not independently identify the header.
        // In that case the original source remains the witness.
        if incoming.payload.len().saturating_sub(self.offset) >= wire::TCP_IDENTITY_BYTES {
            let spans = incoming.payload.spans();
            if let Some(span) = spans.get(spans.partition_point(|s| s.end <= self.offset)) {
                witness.packet = span.packet;
            }
        }
        witness
    }
}

/// Where the observed TCP header starts within `first`'s payload. A tunnel walk
/// preserves packet coordinates across payload slices.
fn prefix_offset(first: &Datagram, observation: &wire::TcpHeaderObservation) -> Option<usize> {
    first.payload.spans().iter().find_map(|s| {
        let within = observation.packet_start.checked_sub(s.packet_start)?;
        (s.packet == observation.packet && within < s.end - s.start).then(|| s.start + within)
    })
}

pub fn tcp_prefix_path(
    first: &Datagram,
    max_depth: usize,
    purpose: HeaderUse,
) -> Option<TcpWitness> {
    inspect_tcp_path(first, max_depth, purpose).ok().flatten()
}

/// Identify a new loss witness from agreed bytes. Checksums can depend on
/// disputed bytes outside the prefix; declared tunnel lengths still apply.
pub fn agreed_tcp_header(d: &Datagram, max_depth: usize) -> Result<Option<PrefixHeader>> {
    inspect_scheduled_tcp_path(
        d,
        max_depth,
        HeaderUse::Pending(wire::ChecksumPolicy::Observe),
        &mut None,
    )
}

pub fn inspect_tcp_path(
    first: &Datagram,
    max_depth: usize,
    purpose: HeaderUse,
) -> Result<Option<TcpWitness>> {
    inspect_scheduled_tcp_path(first, max_depth, purpose, &mut None)
        .map(|found| found.map(|h| h.witness))
}

/// Walk tunnels from `first` to a TCP header. The result's scope is the
/// innermost datagram's, so it carries every hop of the path.
pub fn inspect_scheduled_tcp_path(
    first: &Datagram,
    max_depth: usize,
    purpose: HeaderUse,
    next_check: &mut Option<usize>,
) -> Result<Option<PrefixHeader>> {
    // Nested lengths are relative to different headers. Their missing suffixes
    // all start at the same captured end while the nested payload is partial.
    let mut recheck_after = |missing: usize| {
        if missing > 0 {
            let at = first.payload.len() + missing;
            *next_check = Some(next_check.map_or(at, |previous| previous.min(at)));
        }
    };
    let mut next;
    let mut datagram = first;
    for depth in 0..=max_depth {
        if purpose.policy() == Some(wire::ChecksumPolicy::RequireValid)
            && datagram.ip_checksum == wire::Checksum::Invalid
        {
            return Ok(None);
        }
        if let Some(observation) = wire::inspect_tcp_header(datagram)? {
            if datagram.fragment.is_none()
                && purpose.policy() == Some(wire::ChecksumPolicy::RequireValid)
            {
                recheck_after(
                    datagram
                        .declared_payload_len
                        .saturating_sub(datagram.payload.len()),
                );
            }
            let header = match purpose {
                HeaderUse::Loss(policy) => observation.possible_loss(policy),
                HeaderUse::Pending(policy) => observation.pending_extent(policy),
                HeaderUse::Resolve => Some(observation.header),
            };
            let Some(header) = header else {
                return Ok(None);
            };
            let offset = prefix_offset(first, &observation).ok_or_else(|| {
                Error::new(
                    crate::ErrorCode::Invariant,
                    0,
                    "tcp_prefix",
                    "TCP header lost its source span",
                )
            })?;
            return Ok(Some(PrefixHeader {
                witness: TcpWitness {
                    scope: datagram.scope.clone(),
                    header,
                    packet: observation.packet,
                },
                offset,
            }));
        }
        if datagram.fragment.as_ref().is_some_and(|f| f.offset != 0) {
            return Ok(None);
        }
        // The captured start of an outer fragment can identify a tunnel.
        // This is a header walk only; no fragment bytes enter reassembly.
        if depth == max_depth {
            return Ok(None);
        }
        if !(matches!(datagram.protocol, 17 | 47)
            || datagram.ipv6 && matches!(datagram.protocol, 0 | 43 | 51 | 60))
        {
            return Ok(None);
        }
        // Normalization strips the fragment marker to walk extension headers.
        // Only the original datagram can establish the enclosing payload extent.
        let extent = match purpose.policy() {
            Some(_)
                if datagram.fragment.is_none()
                    && datagram.declared_payload_len == datagram.payload.len() =>
            {
                TunnelExtent::Complete
            }
            Some(_) => TunnelExtent::Prefix {
                ip_length_known: datagram.fragment.is_none(),
            },
            None => TunnelExtent::Resolve,
        };
        let normalized;
        let outer = if matches!(datagram.protocol, 17 | 47) {
            datagram
        } else {
            let mut extensions = datagram.clone();
            extensions.fragment = None;
            normalized = normalize(extensions)?;
            &normalized
        };
        if outer.protocol == 17 && purpose.policy() == Some(wire::ChecksumPolicy::RequireValid) {
            let header = outer.payload.data();
            need_extent(header, 8, "udp_tunnel", true)?;
            match wire::udp_checksum_if_captured(outer, outer.checksum_context, header)? {
                Some(wire::Checksum::Invalid | wire::Checksum::NotChecked) => return Ok(None),
                None => recheck_after(usize::from(u16be(header, 4)).saturating_sub(header.len())),
                _ => {}
            }
        }
        if outer.protocol == 47
            && datagram.fragment.is_none()
            && outer
                .payload
                .data()
                .first()
                .is_some_and(|byte| byte & 0x80 != 0)
        {
            recheck_after(
                outer
                    .declared_payload_len
                    .saturating_sub(outer.payload.len()),
            );
        }
        let Some((Decoded::Ip(inner), _)) = peel_extent(outer, extent, |_| {})? else {
            return Ok(None);
        };
        next = inner;
        datagram = &next;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fragment::{FragmentOutcome, FragmentReassembler, PrefixInspector},
        provenance::PacketId,
        wire::{Checksum, ChecksumContext, FragmentInfo},
        Limits,
    };
    use pcap_evidence_testkit::tiny_capture;

    /// A prefix inspector made of one classifier closure; disputes never occur here.
    struct Classify<F>(F);
    impl<V, F: FnMut(&Datagram, &[PacketId]) -> (Option<usize>, Option<V>)> PrefixInspector<V>
        for Classify<F>
    {
        fn inspect(&mut self, prefix: &Datagram, ids: &[PacketId]) -> (Option<usize>, Option<V>) {
            (self.0)(prefix, ids)
        }
        fn inspect_disputed(&mut self, _: &Datagram, _: &[PacketId]) -> Option<usize> {
            None
        }
    }

    fn fragment_input(
        frame: &[u8],
        range: std::ops::Range<usize>,
        more: bool,
        sequence: u64,
    ) -> Datagram {
        let id = PacketId {
            capture: [0; 32],
            frame: sequence,
            record_offset: sequence * 128,
        };
        let bytes = tiny_capture::ipv4_fragment(frame, range, more);
        let scope = Scope {
            section: 0,
            interface: 0,
            link_interface: None,
            vlans: vec![],
            tunnel: Default::default(),
        };
        wire::decode_packet(1, &bytes, id, scope).unwrap()
    }

    #[test]
    fn agreed_header_requires_room_for_the_declared_inner_datagram() {
        let inner = tiny_capture::tcp(false, 100, 0, 2, &[0; 32]);
        let mut frame = tiny_capture::tunneled("vxlan", 7, false, &inner);
        let length = (frame.len() - 34) as u16;
        for udp_bytes in [length, length - 1] {
            frame[38..40].copy_from_slice(&udp_bytes.to_be_bytes());
            let prefix = fragment_input(&frame, 0..72, true, 1);
            let header = agreed_tcp_header(&prefix, 4);
            if udp_bytes == length {
                assert_eq!(header.unwrap().unwrap().witness.packet.frame, 1);
            } else {
                assert!(matches!(header, Err(e) if e.field == "tunnel"));
            }
        }
    }

    #[test]
    fn identified_tunnel_waits_for_the_checksum_extent() {
        let inner = tiny_capture::tcp(false, 100, 0, 2, &[0; 512]);
        let mut frame = tiny_capture::tunneled("vxlan", 7, false, &inner);
        let udp_len = frame.len() - 34;
        // A nonzero checksum needs the full UDP payload for a verdict.
        frame[40..42].copy_from_slice(&1u16.to_be_bytes());
        let covered_at = udp_len.next_multiple_of(8);
        frame.resize(34 + covered_at + 16, 0);
        let mut reassembler = FragmentReassembler::with_prefix_cache(Limits::default()).unwrap();
        let mut calls = Vec::new();
        let mut inspect = |prefix: &Datagram, _: &[PacketId]| {
            let mut next = None;
            let found = inspect_scheduled_tcp_path(
                prefix,
                4,
                HeaderUse::Loss(wire::ChecksumPolicy::RequireValid),
                &mut next,
            )
            .unwrap();
            calls.push((prefix.payload.len(), found.is_some(), next));
            (next, Some(found))
        };
        // The initial fragment identifies the flow. Later fragments grow the
        // prefix eight bytes at a time, including one beyond the UDP extent.
        let ranges =
            std::iter::once(0..72).chain((72..covered_at + 8).step_by(8).map(|n| n..n + 8));
        for (i, range) in ranges.enumerate() {
            let sequence = i as u64 + 1;
            let d = fragment_input(&frame, range, true, sequence);
            assert!(matches!(
                reassembler
                    .admit(d, sequence, &[], &mut Classify(&mut inspect))
                    .outcome
                    .unwrap(),
                FragmentOutcome::Pending
            ));
        }
        assert_eq!(
            calls,
            [(72, true, Some(udp_len)), (covered_at, false, None)]
        );
    }

    #[test]
    fn duplicate_fragment_uses_the_settled_verdict_and_keeps_its_witness() {
        let inner = tiny_capture::tcp(false, 100, 0, 2, &[0; 512]);
        let mut frame = tiny_capture::tunneled("vxlan", 7, false, &inner);
        let mut bytes = frame[26..34].to_vec();
        bytes.extend_from_slice(&[0, 17]);
        bytes.extend_from_slice(&frame[38..40]);
        bytes.extend_from_slice(&frame[34..]);
        let checksum = wire::internet_checksum(&bytes);
        let checksum = if checksum == 0 { u16::MAX } else { checksum };
        let covered = (frame.len() - 34).next_multiple_of(8);
        frame.resize(34 + covered + 16, 0);

        for (sum, valid) in [(checksum, true), (if checksum == 1 { 2 } else { 1 }, false)] {
            frame[40..42].copy_from_slice(&sum.to_be_bytes());
            for cap in [2, 5, 6] {
                let mut ip = FragmentReassembler::with_prefix_cache(Limits {
                    max_fragments_per_set: cap,
                    ..Limits::default()
                })
                .unwrap();
                let mut calls = Vec::new();
                let ranges = [
                    0..72,
                    72..covered,
                    0..72,
                    0..48,
                    0..covered,
                    covered..covered + 16,
                ];
                for (i, range) in ranges.into_iter().enumerate() {
                    let more = i != 5;
                    let sequence = i as u64 + 1;
                    let d = fragment_input(&frame, range, more, sequence);
                    if (2..5).contains(&i) {
                        let cached: &Option<PrefixHeader> =
                            ip.cached_prefix(&d).expect("classified duplicate");
                        assert_eq!(cached.is_some(), valid);
                        if let Some(h) = cached {
                            // Only the 48-byte duplicate stops before the TCP identity.
                            assert_eq!(
                                h.witness_for(&d).packet.frame,
                                if i == 3 { 1 } else { sequence }
                            );
                        }
                    } else {
                        assert!(ip.cached_prefix(&d).is_none());
                    }
                    let result = ip
                        .admit(
                            d,
                            sequence,
                            &[],
                            &mut Classify(|prefix: &Datagram, ids: &[PacketId]| {
                                let mut next = None;
                                let header = inspect_scheduled_tcp_path(
                                    prefix,
                                    4,
                                    HeaderUse::Loss(wire::ChecksumPolicy::RequireValid),
                                    &mut next,
                                )
                                .unwrap();
                                calls.push((sequence, header.is_some(), ids.len()));
                                (next, Some(header))
                            }),
                        )
                        .outcome;
                    if i == cap {
                        assert_eq!(result.err().unwrap().field, "fragments_per_set");
                        break;
                    }
                    if more {
                        assert!(matches!(result.unwrap(), FragmentOutcome::Pending));
                    } else {
                        let FragmentOutcome::Complete(_, ids) = result.unwrap() else {
                            panic!("expected all six fragments")
                        };
                        assert_eq!(
                            ids.iter().map(|p| p.frame).collect::<Vec<_>>(),
                            [1, 2, 3, 4, 5, 6]
                        );
                    }
                }
                let mut expected = vec![(1, true, 1), (2, valid, 2)];
                // Refused completion establishes the terminal extent.
                if cap == 5 {
                    expected.push((6, valid, 6));
                }
                assert_eq!(calls, expected);
            }
        }
    }

    #[test]
    fn ordinary_udp_prefix_is_classified_once() {
        for fragments in [16, 32, 64] {
            let mut ip = FragmentReassembler::new(Limits::default()).unwrap();
            let mut inspected = Vec::new();
            // Settled at once: additional bytes cannot change the classification.
            let mut inspect = |prefix: &Datagram, _: &[PacketId]| -> (Option<usize>, Option<()>) {
                assert!(inspect_tcp_path(prefix, 4, HeaderUse::Resolve)
                    .unwrap()
                    .is_none());
                inspected.push(prefix.payload.len());
                (None, None)
            };
            for i in 0..fragments {
                let mut bytes = [0; 64];
                if i == 0 {
                    bytes[2..4].copy_from_slice(&53u16.to_be_bytes());
                    bytes[4..6].copy_from_slice(&4096u16.to_be_bytes());
                }
                let frame = i as u64 + 1;
                let id = PacketId {
                    capture: [0; 32],
                    frame,
                    record_offset: frame * 100,
                };
                let datagram = Datagram {
                    scope: Scope {
                        section: 0,
                        interface: 0,
                        link_interface: None,
                        vlans: vec![],
                        tunnel: Default::default(),
                    },
                    source: [192, 0, 2, 1].into(),
                    destination: [192, 0, 2, 2].into(),
                    protocol: 17,
                    ipv6: false,
                    network_header_len: 20,
                    declared_payload_len: bytes.len(),
                    fragment: Some(FragmentInfo {
                        id: 5,
                        offset: i * 64,
                        more: true,
                    }),
                    payload: EvidenceBytes::from_packet(&bytes, id, 34),
                    ip_checksum: Checksum::Valid,
                    checksum_context: ChecksumContext::BaseAddresses,
                };
                assert!(matches!(
                    ip.admit(datagram, frame, &[], &mut Classify(&mut inspect))
                        .outcome
                        .unwrap(),
                    FragmentOutcome::Pending
                ));
            }
            assert_eq!(inspected, [64]);
        }
    }
}
