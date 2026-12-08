//! Framing-only industrial envelopes: HART-IP, FINS, ADS/AMS, MELSEC 3E and
//! C37.118. Recognition never establishes device semantics.
use crate::framing::*;
use pcap_evidence_core::{Error, ErrorCode, Result};
pub fn hart(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 8, "hart_ip")?;
    if b[0] != 1 || b[1] > 2 {
        return Err(bad("hart_ip", "version/type outside subset"));
    }
    let n = usize::from(be16(b, 6));
    if n < 8 {
        return Err(bad("hart_ip_length", "length below header"));
    }
    need(b, n, "hart_ip_body")?;
    Ok(Frame::new(n)
        .num("version", b[0], 0, 1)
        .num("message_type", b[1], 1, 2)
        .num("message_id", b[2], 2, 3)
        .num("status", b[3], 3, 4)
        .num("sequence", be16(b, 4), 4, 6))
}
pub fn fins_udp(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 12, "fins_udp")?;
    if b[0] & 0x80 == 0 || b[1] != 0 || b[2] > 7 {
        return Err(bad("fins_udp", "invalid fixed FINS header"));
    }
    let response = b[0] & 0x40 != 0;
    if response {
        need(b, 14, "fins_response")?;
    }
    let mut d = Frame::new(b.len())
        .num("control", b[0], 0, 1)
        .num("service_id", b[9], 9, 10)
        .num("command", be16(b, 10), 10, 12);
    d.issues.push("fins_command_body_opaque");
    Ok(d)
}
fn overflow(field: &'static str) -> Error {
    bad(field, "length overflows the address space")
}
pub fn fins_tcp(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 16, "fins_tcp")?;
    if &b[..4] != b"FINS" {
        return Err(bad("fins_tcp", "signature mismatch"));
    }
    let len = usize::try_from(be32(b, 4)).map_err(|_| overflow("fins_length"))?;
    if len < 8 {
        return Err(bad("fins_length", "length below header"));
    }
    let n = len.checked_add(8).ok_or_else(|| overflow("fins_length"))?;
    need(b, n, "fins_body")?;
    Ok(Frame::new(n)
        .num("command", be32(b, 8), 8, 12)
        .num("error_code", be32(b, 12), 12, 16))
}
pub fn ads(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 38, "ams_tcp")?;
    if le16(b, 0) != 0 {
        return Err(bad("ams_tcp", "reserved field nonzero"));
    }
    let len = usize::try_from(le32(b, 2)).map_err(|_| overflow("ams_length"))?;
    if len < 32 {
        return Err(bad("ams_length", "length below AMS header"));
    }
    let n = len.checked_add(6).ok_or_else(|| overflow("ams_length"))?;
    need(b, n, "ams_body")?;
    if usize::try_from(le32(b, 26)).ok() != Some(n - 38) {
        return Err(bad("ams_data_length", "payload length disagrees"));
    }
    if !(1..=9).contains(&le16(b, 22)) {
        return Err(bad("ams_command", "command outside subset"));
    }
    Ok(Frame::new(n)
        .num("command", le16(b, 22), 22, 24)
        .num("state_flags", le16(b, 24), 24, 26)
        .num("error_code", le32(b, 30), 30, 34)
        .num("invoke_id", le32(b, 34), 34, 38))
}
pub fn melsec(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 11, "melsec_3e")?;
    if b[..2] != [0x50, 0] && b[..2] != [0xd0, 0] {
        return Err(bad("melsec_3e", "only binary 3E supported"));
    }
    let n = 9 + usize::from(le16(b, 7));
    need(b, n, "melsec_body")?;
    let req = b[0] == 0x50;
    if req {
        need(&b[..n], 15, "melsec_request")?;
    } else if n < 11 {
        return Err(bad("melsec_response", "missing end code"));
    }
    let d = Frame::new(n)
        .num("network", b[2], 2, 3)
        .num("station", b[6], 6, 7);
    Ok(if req {
        d.num("command", le16(b, 11), 11, 13)
            .num("subcommand", le16(b, 13), 13, 15)
    } else {
        d.num("end_code", le16(b, 9), 9, 11)
    })
}
pub fn phasor(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 16, "c37118")?;
    if b[0] != 0xaa || b[1] & 0x80 != 0 || b[1] & 15 == 0 {
        return Err(bad("c37118", "sync/version outside subset"));
    }
    let n = usize::from(be16(b, 2));
    if n < 16 {
        return Err(bad("c37118_length", "length below header and CRC"));
    }
    need(b, n, "c37118_frame")?;
    if crc16(&b[..n - 2], 0x1021, 0xffff, false, 0) != be16(b, n - 2) {
        return Err(Error::new(
            ErrorCode::Checksum,
            (n - 2) as u64,
            "c37118_crc",
            "CRC mismatch",
        ));
    }
    Ok(Frame::new(n)
        .num("frame_type", (b[1] >> 4) & 7, 1, 2)
        .num("version", b[1] & 15, 1, 2)
        .num("id_code", be16(b, 4), 4, 6)
        .num("seconds", be32(b, 6), 6, 10)
        .num("fraction_word", be32(b, 10), 10, 14))
}
