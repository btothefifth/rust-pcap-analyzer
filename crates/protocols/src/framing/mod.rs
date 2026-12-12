//! The framing result model and the byte helpers shared by the framers.
pub(crate) mod item;
pub(crate) mod service;

use pcap_evidence_core::{json::Json, Error, ErrorCode, Result};

/// The largest unit a framer accepts.
pub const MAX_FRAME: usize = 65536;
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Field {
    pub name: &'static str,
    pub value: Json,
    pub start: usize,
    pub end: usize,
}
/// One framed unit: its extent, its fields with unit-relative ranges, and the
/// issues that stay open. It names no protocol; the caller selected one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frame {
    pub consumed: usize,
    pub fields: Vec<Field>,
    pub issues: Vec<&'static str>,
    /// Framing is decoded. Application/device/object semantics are not complete.
    pub support: &'static str,
}
impl Frame {
    pub fn new(consumed: usize) -> Self {
        Self {
            consumed,
            fields: Vec::new(),
            issues: Vec::new(),
            support: "metadata-only",
        }
    }
    pub fn num(mut self, name: &'static str, n: impl Into<u64>, start: usize, end: usize) -> Self {
        self.fields.push(Field {
            name,
            value: n.into().to_string().into(),
            start,
            end,
        });
        self
    }
    pub fn text(
        mut self,
        name: &'static str,
        value: impl Into<String>,
        start: usize,
        end: usize,
    ) -> Self {
        self.fields.push(Field {
            name,
            value: Json::String(value.into()),
            start,
            end,
        });
        self
    }
}
/// Every public whole-unit framer starts here: an empty unit is truncated and
/// one above [`MAX_FRAME`] exceeds the input budget, before any scan.
pub fn admit(b: &[u8]) -> Result<()> {
    if b.is_empty() {
        return Err(short("protocol", 1));
    }
    if b.len() > MAX_FRAME {
        return Err(Error::limit("protocol_input"));
    }
    Ok(())
}
/// A unit whose own content exceeds one of this decoder's fixed bounds. It is
/// a finding about that unit, like any malformed unit; only budgets consumed
/// across a run or window are `LimitExceeded`.
pub fn over_bound(field: &'static str, bound: usize) -> Error {
    Error::new(
        ErrorCode::ProtocolFraming,
        0,
        field,
        format!("exceeds the decoder's bound of {bound}"),
    )
}
pub fn bad(field: &'static str, detail: &'static str) -> Error {
    Error::new(ErrorCode::ProtocolFraming, 0, field, detail)
}
pub fn short(field: &'static str, need: usize) -> Error {
    Error::new(
        ErrorCode::Truncated,
        0,
        field,
        format!("need at least {need} contiguous octets"),
    )
}
/// The error [`need`] gives when fewer than `n` octets are available.
pub fn shortfall(f: &'static str, n: usize) -> Error {
    if n > MAX_FRAME {
        over_bound("protocol_frame", MAX_FRAME)
    } else {
        short(f, n)
    }
}
pub fn need(b: &[u8], n: usize, f: &'static str) -> Result<()> {
    if n > MAX_FRAME {
        return Err(over_bound("protocol_frame", MAX_FRAME));
    }
    if b.len() < n {
        Err(short(f, n))
    } else {
        Ok(())
    }
}
pub fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
pub fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
pub fn le16(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
pub fn le32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
pub fn crc16(b: &[u8], poly: u16, mut crc: u16, reflected: bool, xor: u16) -> u16 {
    for &x in b {
        if reflected {
            crc ^= u16::from(x);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ poly
                } else {
                    crc >> 1
                };
            }
        } else {
            crc ^= u16::from(x) << 8;
            for _ in 0..8 {
                crc = if crc & 0x8000 != 0 {
                    (crc << 1) ^ poly
                } else {
                    crc << 1
                };
            }
        }
    }
    crc ^ xor
}
