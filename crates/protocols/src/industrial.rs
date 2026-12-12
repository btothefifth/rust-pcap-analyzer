//! Bounded industrial protocol observations. See docs/product/INDUSTRIAL_FIELDS.md.
//! The source bytes describe messages, never endpoint state.
use crate::framing::*;
use pcap_evidence_core::{sha256, Error, ErrorCode, Result};

mod ads;
mod fins;
mod hart;
mod melsec;
mod phasor;

pub use ads::ads;
pub use fins::{fins_command, fins_tcp, fins_udp};
pub use hart::{hart, hart_signature};
pub use melsec::melsec;
pub use phasor::{phasor, phasor_probe};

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
