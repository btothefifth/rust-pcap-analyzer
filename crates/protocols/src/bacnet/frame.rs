//! BACnet/IP and MS/TP envelope framing. Recognition never establishes device semantics.
use crate::framing::*;
use pcap_evidence_core::{Error, ErrorCode, Result};
pub fn bacnet_ip(b: &[u8]) -> Result<Frame> {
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
    need(&b[..n], at + 2, "npdu")?;
    if b[at] != 1 {
        return Err(bad("npdu", "version outside subset"));
    }
    let ctl = b[at + 1];
    if ctl & 0x50 != 0 {
        return Err(bad("npdu", "reserved control bits"));
    }
    d = d.num("npdu_control", ctl, at + 1, at + 2);
    at += 2;
    if ctl & 0x20 != 0 {
        need(&b[..n], at + 3, "npdu_destination")?;
        let k = usize::from(b[at + 2]);
        at += 3;
        need(&b[..n], at + k, "npdu_destination")?;
        at += k;
    }
    if ctl & 0x08 != 0 {
        need(&b[..n], at + 3, "npdu_source")?;
        let k = usize::from(b[at + 2]);
        if k == 0 {
            return Err(bad("npdu_source", "empty source address"));
        }
        at += 3;
        need(&b[..n], at + k, "npdu_source")?;
        at += k;
    }
    if ctl & 0x20 != 0 {
        need(&b[..n], at + 1, "npdu_hop")?;
        at += 1;
    }
    need(&b[..n], at + 1, "npdu_payload")?;
    if ctl & 0x80 != 0 {
        d = d.num("network_message_type", b[at], at, at + 1);
        if b[at] >= 0x80 {
            need(&b[..n], at + 3, "npdu_vendor")?;
        }
        d.issues.push("network_message_body_opaque");
    } else {
        let ty = b[at] >> 4;
        let header = match ty {
            0 => {
                if b[at] & 8 != 0 {
                    6
                } else {
                    4
                }
            }
            1 => 2,
            2 => 3,
            3 => {
                if b[at] & 8 != 0 {
                    5
                } else {
                    3
                }
            }
            4 => 4,
            5 => 3,
            6 | 7 => 3,
            _ => return Err(bad("apdu", "unknown PDU type")),
        };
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
