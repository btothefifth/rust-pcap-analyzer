//! Link Layer Discovery Protocol (IEEE 802.1AB, clauses 8.3–8.5).
//! Advertised identity and lifetime are observations of this frame alone.
use crate::{
    framing::{admit, bad, be16, be32, over_bound, service::add, short, Frame},
    json::Json,
    sha256, Result,
};
use pcap_evidence_core::hex;
use std::net::{Ipv4Addr, Ipv6Addr};

const MAX_TLVS: usize = 128;

fn display(b: &[u8]) -> Json {
    match std::str::from_utf8(b) {
        Ok(text) if !text.chars().any(char::is_control) => Json::object([("text", text.into())]),
        _ => Json::object([("hex", hex::encode(b).into())]),
    }
}

fn network(data: &[u8]) -> Result<Json> {
    let (&family, bytes) = data
        .split_first()
        .ok_or_else(|| bad("lldp_network", "missing address family"))?;
    let address = match (family, bytes) {
        (1, [a, b, c, d]) => Ipv4Addr::new(*a, *b, *c, *d).to_string(),
        (2, bytes) if bytes.len() == 16 => {
            Ipv6Addr::from(<[u8; 16]>::try_from(bytes).expect("16 bytes")).to_string()
        }
        (1 | 2, _) | (_, []) => {
            return Err(bad("lldp_network", "address length does not match family"))
        }
        _ => {
            return Ok(Json::object([
                ("family", family.into()),
                ("address_hex", hex::encode(bytes).into()),
            ]))
        }
    };
    Ok(Json::object([
        ("family", family.into()),
        ("address", address.into()),
    ]))
}

fn identifier(kind: u8, b: &[u8]) -> Result<Json> {
    if !(2..=256).contains(&b.len()) || !(1..=7).contains(&b[0]) {
        return Err(bad(
            "lldp_identifier",
            "invalid identifier subtype or length",
        ));
    }
    let data = &b[1..];
    let value = match (kind, b[0]) {
        (1, 4) | (2, 3) => {
            if data.len() != 6 {
                return Err(bad("lldp_mac", "expected six address bytes"));
            }
            Json::object([("mac_hex", hex::encode(data).into())])
        }
        (1, 5) | (2, 4) => network(data)?,
        (1, 2) | (2, 2 | 6) => Json::object([("hex", hex::encode(data).into())]),
        _ => display(data),
    };
    Ok(Json::object([
        ("subtype", b[0].into()),
        ("identifier", value),
    ]))
}

fn management(b: &[u8]) -> Result<Json> {
    let n = usize::from(
        *b.first()
            .ok_or_else(|| bad("lldp_management", "missing address"))?,
    );
    if !(2..=32).contains(&n)
        || b.len() < n + 7
        || !(1..=3).contains(&b[n + 1])
        || b[n + 6] > 128
        || b.len() != n + 7 + usize::from(b[n + 6])
    {
        return Err(bad(
            "lldp_management",
            "invalid address, interface or OID extent",
        ));
    }
    Ok(Json::object([
        ("network", network(&b[1..=n])?),
        ("interface_subtype", b[n + 1].into()),
        ("interface_number", be32(b, n + 2).into()),
        ("oid_hex", hex::encode(&b[n + 7..]).into()),
    ]))
}

fn optional(kind: u8, b: &[u8]) -> Result<Json> {
    match kind {
        4..=6 if b.len() <= 255 => Ok(display(b)),
        7 if b.len() == 4 => {
            let supported = be16(b, 0);
            let enabled = be16(b, 2);
            Ok(Json::object([
                ("supported", supported.into()),
                ("enabled", enabled.into()),
                ("enabled_subset", (enabled & !supported == 0).into()),
            ]))
        }
        8 => management(b),
        127 if b.len() >= 4 => Ok(Json::object([
            ("oui_hex", hex::encode(&b[..3]).into()),
            ("subtype", b[3].into()),
            (
                "payload_sha256",
                sha256::hex(&sha256::digest(&b[4..])).into(),
            ),
        ])),
        4..=7 | 127 => Err(bad("lldp_tlv", "invalid defined TLV length")),
        _ => Ok(Json::object([(
            "sha256",
            sha256::hex(&sha256::digest(b)).into(),
        )])),
    }
}

/// Consume through the End TLV. Any Ethernet padding belongs to the parent.
pub fn decode(bytes: &[u8]) -> Result<Frame> {
    admit(bytes)?;
    let mut at = 0;
    let mut frame = Frame::new(0);
    let mut entries = vec![];
    let mut seen = 0u8;
    for index in 0..MAX_TLVS {
        let start = at;
        if at + 2 > bytes.len() {
            return Err(short("lldp_tlv_header", at + 2));
        }
        let header = be16(bytes, at);
        let kind = (header >> 9) as u8;
        let n = usize::from(header & 511);
        at += 2;
        let b = bytes
            .get(at..at + n)
            .ok_or_else(|| short("lldp_tlv", at + n))?;
        if index < 3 && usize::from(kind) != index + 1 || index >= 3 && (1..=3).contains(&kind) {
            return Err(bad(
                "lldp_mandatory",
                "expected chassis ID, port ID and TTL once, in order",
            ));
        }
        if (4..=7).contains(&kind) {
            if seen & (1 << kind) != 0 {
                return Err(bad("lldp_duplicate", "repeated singleton TLV"));
            }
            seen |= 1 << kind;
        }
        let value = match kind {
            0 if n == 0 => Json::Null,
            0 => return Err(bad("lldp_end", "end TLV must be empty")),
            1 | 2 => identifier(kind, b)?,
            3 if n == 2 => {
                let ttl = be16(b, 0);
                frame = frame.num("ttl_seconds", ttl, at, at + 2);
                Json::object([("shutdown", (ttl == 0).into())])
            }
            3 => return Err(bad("lldp_ttl", "TTL must be two bytes")),
            _ => optional(kind, b)?,
        };
        at += n;
        entries.push(Json::object([
            ("type", kind.into()),
            ("start", Json::int(start)),
            ("end", Json::int(at)),
            ("value", value),
        ]));
        if kind == 0 {
            add(&mut frame, "lldp_tlvs", Json::array(entries), 0, at);
            frame.consumed = at;
            frame.support = "implemented-partial";
            return Ok(frame);
        }
    }
    Err(over_bound("lldp_tlvs", MAX_TLVS))
}
