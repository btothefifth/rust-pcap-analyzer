//! EtherNet/IP and CIP. The encapsulation framer serves the continuation
//! parser, the envelope framer ([`frame`]) and the depth decoder ([`depth`]);
//! the common-packet-format item reader serves those two and the service
//! fields ([`service`]).
pub mod depth;
pub mod frame;
mod message;
pub mod service;

use crate::{Framer, Framing};
use std::convert::Infallible;
use std::ops::Range;

/// The fixed encapsulation header; its length field counts the data after it.
pub const ENCAPSULATION_LEN: usize = 24;

/// Encapsulation boundaries in a byte stream. Every 24-octet header frames a
/// unit; command and options are judged by the surfaces.
#[derive(Clone, Copy, Debug, Default)]
pub struct EncapsulationFramer;
impl Framer for EncapsulationFramer {
    type Defect = Infallible;
    fn frame(&self, b: &[u8]) -> Framing<Infallible> {
        if b.len() < ENCAPSULATION_LEN {
            return Framing::NeedMore {
                minimum_total: ENCAPSULATION_LEN,
            };
        }
        let length = ENCAPSULATION_LEN + usize::from(u16::from_le_bytes([b[2], b[3]]));
        if b.len() < length {
            Framing::NeedMore {
                minimum_total: length,
            }
        } else {
            Framing::Unit { length }
        }
    }
}

/// One common-packet-format item: type ID, length and data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CpfItem {
    pub type_id: u16,
    /// The item data; its four-octet header ends at `data.start`.
    pub data: Range<usize>,
}

/// The CPF rule an item at a position broke.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpfDefect {
    /// Fewer than four octets for the type ID and length.
    ShortHeader,
    /// The declared data runs to `end`, past the end of the bytes.
    ShortData { end: usize },
}

/// The CPF item whose header starts at `at` in `b`.
pub fn cpf_item(b: &[u8], at: usize) -> Result<CpfItem, CpfDefect> {
    if b.len() < at.saturating_add(4) {
        return Err(CpfDefect::ShortHeader);
    }
    let type_id = u16::from_le_bytes([b[at], b[at + 1]]);
    let start = at + 4;
    let end = start + usize::from(u16::from_le_bytes([b[at + 2], b[at + 3]]));
    if b.len() < end {
        return Err(CpfDefect::ShortData { end });
    }
    Ok(CpfItem {
        type_id,
        data: start..end,
    })
}
