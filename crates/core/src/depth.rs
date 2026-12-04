//! Budgets and byte readers shared by the protocol-depth decoders
//! (`pcap-evidence-product`'s `deep`) and the BGP crate. Both decode already
//! framed protocol units against the same bounded `Limits`.
use crate::{Error, ErrorCode, Result};

#[derive(Clone, Debug)]
pub struct Limits {
    pub input_bytes: usize,
    pub fields: usize,
    pub elements: usize,
    pub depth: usize,
    pub spans: usize,
    pub active: usize,
    pub retained_bytes: usize,
    pub work: usize,
    pub output_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            input_bytes: 1024 * 1024,
            fields: 4096,
            elements: 1024,
            depth: 32,
            spans: 4096,
            active: 128,
            retained_bytes: 16 * 1024 * 1024,
            work: 8 * 1024 * 1024,
            output_bytes: 8 * 1024 * 1024,
        }
    }
}
impl Limits {
    pub fn validate(&self) -> Result<()> {
        if [
            self.input_bytes,
            self.fields,
            self.elements,
            self.depth,
            self.spans,
            self.active,
            self.retained_bytes,
            self.work,
            self.output_bytes,
        ]
        .contains(&0)
            || self.depth > 64
            || self.input_bytes > 64 * 1024 * 1024
            || self.fields > 65536
            || self.active > 65536
        {
            return Err(Error::limit("depth_configuration"));
        }
        Ok(())
    }
}
pub fn bad(field: &'static str, offset: usize, detail: &'static str) -> Error {
    Error::new(ErrorCode::ProtocolFraming, offset as u64, field, detail)
}
/// The error for a field that runs past the end of `b`.
pub fn truncated(b: &[u8], field: &'static str) -> Error {
    Error::new(
        ErrorCode::Truncated,
        b.len() as u64,
        field,
        "incomplete field",
    )
}
pub fn need(b: &[u8], end: usize, field: &'static str) -> Result<()> {
    if end > b.len() {
        Err(truncated(b, field))
    } else {
        Ok(())
    }
}
pub fn be16(b: &[u8], p: usize) -> Result<u16> {
    need(
        b,
        p.checked_add(2).ok_or_else(|| Error::limit("offset"))?,
        "u16",
    )?;
    Ok(u16::from_be_bytes([b[p], b[p + 1]]))
}
pub fn be32(b: &[u8], p: usize) -> Result<u32> {
    need(
        b,
        p.checked_add(4).ok_or_else(|| Error::limit("offset"))?,
        "u32",
    )?;
    Ok(u32::from_be_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]]))
}
