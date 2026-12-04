//! BACnet/IP and MS/TP envelope framing. Recognition never establishes device semantics.
use super::{apdu_header_len, npdu, NpduDefect, NpduPart};
use crate::framing::*;
use pcap_evidence_core::{Error, ErrorCode, Result};
pub fn bacnet_ip(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 4, "bvlc")?;
    if b[0] != 0x81 || b[1] > 11 {
        return Err(bad("bvlc", "unsupported BVLC type/function"));
    }
    let n = usize::from(be16(b, 2));
    if n < 4 {
        return Err(bad("bvlc", "length below header"));
    }
    need(b, n, "bvlc")?;
    let mut d = Frame::new(n)
        .num("bvlc_function", b[1], 1, 2)
        .num("bvlc_length", n as u64, 2, 4);
    let mut at = match b[1] {
        4 => {
            need(&b[..n], 10, "bvlc_forwarded")?;
            10
        }
        9..=11 => 4,
        _ => {
            d.issues.push("bvlc_management_payload_opaque");
            return Ok(d);
        }
    };
    let net = npdu(&b[..n], at).map_err(|defect| match defect {
        NpduDefect::Short { part, need } => shortfall(
            match part {
                NpduPart::Header => "npdu",
                NpduPart::Destination => "npdu_destination",
                NpduPart::Source => "npdu_source",
                NpduPart::Hop => "npdu_hop",
            },
            need,
        ),
        NpduDefect::Version { .. } => bad("npdu", "version outside subset"),
        NpduDefect::ReservedBits { .. } => bad("npdu", "reserved control bits"),
        NpduDefect::EmptySource { .. } => bad("npdu_source", "empty source address"),
    })?;
    d = d.num("npdu_control", net.control, at + 1, at + 2);
    at = net.payload;
    need(&b[..n], at + 1, "npdu_payload")?;
    if net.network_message() {
        d = d.num("network_message_type", b[at], at, at + 1);
        if b[at] >= 0x80 {
            need(&b[..n], at + 3, "npdu_vendor")?;
        }
        d.issues.push("network_message_body_opaque");
    } else {
        let ty = b[at] >> 4;
        let header = apdu_header_len(b[at]).ok_or_else(|| bad("apdu", "unknown PDU type"))?;
        need(&b[..n], at + header, "apdu")?;
        d = d.num("apdu_type", ty, at, at + 1);
        d.issues.push("bacnet_service_and_object_semantics_opaque");
    }
    Ok(d)
}
fn header_crc(b: &[u8]) -> u8 {
    let mut c = 0xffu8;
    for &v in b {
        c ^= v;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0x81 } else { c >> 1 };
        }
    }
    c ^ 0xff
}
pub fn mstp(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 8, "mstp_header")?;
    if b[..2] != [0x55, 0xff] {
        return Err(bad("mstp", "bad preamble"));
    }
    if b[2] > 7 {
        return Err(Error::new(
            ErrorCode::UnsupportedTransport,
            2,
            "mstp_type",
            "extended MS/TP outside legacy subset",
        ));
    }
    if header_crc(&b[2..7]) != b[7] {
        return Err(Error::new(
            ErrorCode::Checksum,
            7,
            "mstp_header_crc",
            "CRC mismatch",
        ));
    }
    let len = usize::from(be16(b, 5));
    if len > 501 {
        return Err(bad("mstp_length", "legacy payload exceeds 501"));
    }
    let n = 8 + len + if len > 0 { 2 } else { 0 };
    need(b, n, "mstp_data")?;
    if len > 0 && crc16(&b[8..8 + len], 0x8408, 0xffff, true, 0xffff) != le16(b, 8 + len) {
        return Err(Error::new(
            ErrorCode::Checksum,
            (8 + len) as u64,
            "mstp_data_crc",
            "CRC mismatch",
        ));
    }
    Ok(Frame::new(n)
        .num("frame_type", b[2], 2, 3)
        .num("destination", b[3], 3, 4)
        .num("source", b[4], 4, 5)
        .num("data_length", len as u64, 5, 7))
}
