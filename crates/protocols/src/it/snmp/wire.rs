//! ASN.1 value constraints for the SNMP subset. The shared BER reader
//! already bounded every content slice and decoded all constructed values.
use crate::{
    ber::{self, Element},
    depth::model::uint,
};
use pcap_evidence_core::{depth::bad, Result};
use std::{fmt::Write, net::Ipv4Addr};

pub(super) fn expect(e: &Element, tag: u8, field: &'static str) -> Result<()> {
    if e.identifier != tag {
        return Err(bad(field, e.header.start, "unexpected BER identifier"));
    }
    Ok(())
}

// X.690 section 8.3. An extra positive sign octet is required for some
// unsigned values. It cannot be skipped before checking for redundant sign.
fn canonical_integer<'a>(b: &'a [u8], e: &Element) -> Result<&'a [u8]> {
    let raw = &b[e.content.clone()];
    if raw.is_empty() || matches!(raw, [0, 0..=127, ..] | [255, 128..=255, ..]) {
        return Err(bad(
            "snmp_integer",
            e.content.start,
            "invalid integer sign extent",
        ));
    }
    Ok(raw)
}

pub(super) fn integer(b: &[u8], e: &Element) -> Result<i64> {
    expect(e, 2, "snmp_integer")?;
    if canonical_integer(b, e)?.len() > 4 {
        return Err(bad(
            "snmp_integer",
            e.content.start,
            "outside signed 32-bit range",
        ));
    }
    e.integer(b)
}

pub(super) fn bounded(
    b: &[u8],
    e: &Element,
    field: &'static str,
    min: i64,
    max: i64,
) -> Result<u64> {
    let n = integer(b, e)?;
    if !(min..=max).contains(&n) {
        return Err(bad(field, e.content.start, "integer outside field range"));
    }
    Ok(n as u64)
}

pub(super) fn unsigned(b: &[u8], e: &Element) -> Result<u64> {
    let raw = canonical_integer(b, e)?;
    let magnitude = raw.strip_prefix(&[0]).unwrap_or(raw);
    let width = if e.identifier == 0x46 { 8 } else { 4 };
    if raw[0] & 0x80 != 0 || magnitude.len() > width {
        return Err(bad(
            "snmp_unsigned",
            e.content.start,
            "unsigned application value out of range",
        ));
    }
    uint(magnitude, false)
}

pub(super) fn ipv4(b: &[u8], e: &Element) -> Result<String> {
    expect(e, 0x40, "snmp_ip_address")?;
    let octets: [u8; 4] = b[e.content.clone()].try_into().map_err(|_| {
        bad(
            "snmp_ip_address",
            e.content.start,
            "IpAddress requires four octets",
        )
    })?;
    Ok(Ipv4Addr::from(octets).to_string())
}

/// An administrative table instance can encode an engine ID, user or
/// community index directly in its name. Withhold names and references to
/// these modules even when they occur in an OBJECT IDENTIFIER value.
pub(super) fn oid(b: &[u8], e: &Element) -> Result<Option<String>> {
    expect(e, 6, "snmp_oid")?;
    // RFC 2578 limits arcs, not bytes. The first two arcs share one
    // base-128 subidentifier. Even 2.4294967295 fits in five octets.
    const ARCS: usize = 128;
    let arcs = ber::oid_bounded(&b[e.content.clone()], (ARCS - 1) * 5)
        .map_err(|_| bad("snmp_oid", e.content.start, "invalid or oversized OID"))?;
    if arcs.len() > ARCS || arcs.iter().any(|a| *a > u64::from(u32::MAX)) {
        return Err(bad(
            "snmp_oid",
            e.content.start,
            "OID exceeds SMI arc limits",
        ));
    }
    if matches!(
        arcs.as_slice(),
        [1, 3, 6, 1, 6, 3, 12 | 13 | 16 | 18, ..] | [1, 3, 6, 1, 6, 3, 15, 1, 2, ..]
    ) {
        return Ok(None);
    }
    let mut name = String::new();
    for arc in arcs {
        if !name.is_empty() {
            name.push('.');
        }
        let _ = write!(name, "{arc}");
    }
    Ok(Some(name))
}
