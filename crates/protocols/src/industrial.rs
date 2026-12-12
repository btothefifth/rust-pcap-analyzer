//! Bounded industrial protocol observations. See docs/product/INDUSTRIAL_FIELDS.md.
//! The source bytes describe messages, never endpoint state.
use crate::framing::*;
use pcap_evidence_core::{sha256, Error, ErrorCode, Result};

mod ads;
mod fins;
mod hart;
mod melsec;

pub use ads::ads;
pub use fins::{fins_command, fins_tcp, fins_udp};
pub use hart::{hart, hart_signature};
pub use melsec::melsec;

fn overflow(field: &'static str) -> Error {
    bad(field, "length overflows the address space")
}

// An outer frame has already been received. No following frame can repair
// a missing field or inconsistent count inside its declared extent.
fn exact(bytes: &[u8], expected: usize, field: &'static str) -> Result<()> {
    if bytes.len() != expected {
        return Err(bad(field, "unexpected body size within complete frame"));
    }
    Ok(())
}

fn hashed(d: Frame, name: &'static str, bytes: &[u8], start: usize) -> Frame {
    if bytes.is_empty() {
        return d;
    }
    d.text(
        name,
        sha256::hex(&sha256::digest(bytes)),
        start,
        start + bytes.len(),
    )
}

fn opaque(mut d: Frame, issue: &'static str, bytes: &[u8], start: usize) -> Frame {
    d.issues.push(issue);
    hashed(d, "opaque_data_sha256", bytes, start)
}

fn partial(mut d: Frame) -> Frame {
    d.support = "implemented-partial";
    d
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
