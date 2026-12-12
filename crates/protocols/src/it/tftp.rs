//! Stateless TFTP wire fields. An option offer and an OACK do not establish
//! a negotiated transfer without the peer's transport identifiers and reply.
use crate::framing::*;
use pcap_evidence_core::{sha256, Result};

const MAX_BLOCK: usize = 65464;
const MAX_OPTIONS: usize = 32;

fn string<'a>(b: &'a [u8], pos: &mut usize, field: &'static str) -> Result<&'a [u8]> {
    let tail = &b[*pos..];
    let end = tail
        .iter()
        .position(|v| *v == 0)
        .ok_or_else(|| bad(field, "missing string terminator"))?;
    if end == 0 {
        return Err(bad(field, "empty string"));
    }
    *pos += end + 1;
    Ok(&tail[..end])
}

fn decimal(value: &[u8]) -> Result<u64> {
    std::str::from_utf8(value)
        .ok()
        .filter(|s| s.as_bytes().iter().all(u8::is_ascii_digit))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("tftp_option", "expected an unsigned decimal value"))
}

fn options(b: &[u8], start: usize, opcode: u16, mut frame: Frame) -> Result<Frame> {
    let mut seen: Vec<&[u8]> = Vec::new();
    let mut pos = start;
    let mut opaque = 0u64;
    while pos < b.len() {
        if seen.len() == MAX_OPTIONS {
            return Err(over_bound("tftp_options", MAX_OPTIONS));
        }
        let key = string(b, &mut pos, "tftp_option_name")?;
        let offset = pos;
        let value = string(b, &mut pos, "tftp_option_value")?;
        if !key.is_ascii() || !value.is_ascii() {
            return Err(bad("tftp_options", "non-ASCII option"));
        }
        if seen.iter().any(|other| other.eq_ignore_ascii_case(key)) {
            return Err(bad("tftp_options", "duplicate option"));
        }
        seen.push(key);
        let (field, range) = match key {
            _ if key.eq_ignore_ascii_case(b"blksize") => ("block_size", 8..=MAX_BLOCK as u64),
            _ if key.eq_ignore_ascii_case(b"timeout") => ("timeout_seconds", 1..=255),
            _ if key.eq_ignore_ascii_case(b"windowsize") => ("window_size", 1..=65535),
            _ if key.eq_ignore_ascii_case(b"tsize") => {
                ("transfer_size", 0..=if opcode == 1 { 0 } else { u64::MAX })
            }
            _ => {
                opaque += 1;
                continue;
            }
        };
        let n = decimal(value)?;
        if !range.contains(&n) {
            return Err(bad(field, "option value outside permitted range"));
        }
        frame = frame.num(field, n, offset, pos - 1);
    }
    if opcode == 6 && seen.is_empty() {
        return Err(bad("tftp_oack", "missing options"));
    }
    if opaque != 0 {
        frame = frame.num("unknown_option_count", opaque, start, pos);
        frame.issues.push("unknown_options_not_interpreted");
    }
    Ok(frame.num("option_count", seen.len() as u64, start, pos))
}

pub fn tftp(b: &[u8]) -> Result<Frame> {
    admit(b)?;
    need(b, 2, "tftp")?;
    let opcode = be16(b, 0);
    let mut frame = Frame::new(b.len()).num("opcode", opcode, 0, 2);
    let kind = match opcode {
        1 | 2 => {
            if b.len() > 512 {
                return Err(over_bound("tftp_request", 512));
            }
            let mut pos = 2;
            let name = string(b, &mut pos, "tftp_filename")?;
            let start = pos;
            let raw_mode = string(b, &mut pos, "tftp_mode")?;
            let mode = ["netascii", "octet", "mail"]
                .into_iter()
                .find(|mode| raw_mode.eq_ignore_ascii_case(mode.as_bytes()))
                .ok_or_else(|| bad("tftp_mode", "unsupported transfer mode"))?;
            frame = frame
                .num("filename_length", name.len() as u64, 2, start - 1)
                .text(
                    "filename_sha256",
                    sha256::hex(&sha256::digest(name)),
                    2,
                    start - 1,
                )
                .text("mode", mode, start, pos - 1);
            frame = options(b, pos, opcode, frame)?;
            if opcode == 1 {
                "rrq"
            } else {
                "wrq"
            }
        }
        3 => {
            need(b, 4, "tftp_data")?;
            if b.len() - 4 > MAX_BLOCK {
                return Err(over_bound("tftp_data", MAX_BLOCK));
            }
            frame = frame.num("block", be16(b, 2), 2, 4).num(
                "data_length",
                (b.len() - 4) as u64,
                4,
                b.len(),
            );
            frame
                .issues
                .push("block_size_and_completion_require_negotiation_state");
            "data"
        }
        4 => {
            if b.len() != 4 {
                return Err(bad("tftp_ack", "ACK is exactly four octets"));
            }
            frame = frame.num("block", be16(b, 2), 2, 4);
            "ack"
        }
        5 => {
            need(b, 5, "tftp_error")?;
            if b[4..].iter().position(|&v| v == 0) != Some(b.len() - 5) {
                return Err(bad("tftp_error", "expected exactly one final terminator"));
            }
            frame = frame.num("error_code", be16(b, 2), 2, 4).num(
                "error_message_length",
                (b.len() - 5) as u64,
                4,
                b.len() - 1,
            );
            "error"
        }
        6 => {
            frame = options(b, 2, opcode, frame)?;
            frame.issues.push("options_not_negotiated");
            "oack"
        }
        _ => return Err(bad("tftp_opcode", "unsupported opcode")),
    };
    frame.support = "implemented-partial";
    Ok(frame.text("packet_kind", kind, 0, 2))
}
