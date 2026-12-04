//! The one Modbus/TCP MBAP framer. The snapshot decoder, the stream framer, the
//! product continuation parser and the field projection all find ADU boundaries
//! here; each still reports a defect in its own vocabulary.
use crate::{Framer, Framing};

/// Transaction identifier, protocol identifier and length.
pub const HEADER_LEN: usize = 6;
/// The length field counts the unit identifier and the PDU: at least a unit and
/// a function code, at most a unit and a 253-byte PDU.
pub const LENGTH_RANGE: std::ops::RangeInclusive<usize> = 2..=254;

/// The first MBAP rule a header breaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Defect {
    /// The protocol identifier is not zero.
    ProtocolId,
    /// The length field is outside [`LENGTH_RANGE`].
    Length,
}

/// Frames one ADU at the start of contiguous stream bytes. Fewer than
/// [`HEADER_LEN`] bytes always need more, whatever they contain.
#[derive(Clone, Copy, Debug, Default)]
pub struct Mbap;

impl Framer for Mbap {
    type Defect = Defect;
    fn frame(&self, bytes: &[u8]) -> Framing<Defect> {
        frame(bytes)
    }
}

/// [`Mbap::frame`] without a framer value.
pub fn frame(bytes: &[u8]) -> Framing<Defect> {
    if bytes.len() < HEADER_LEN {
        return Framing::NeedMore {
            minimum_total: HEADER_LEN,
        };
    }
    if bytes[2..4] != [0, 0] {
        return Framing::Invalid(Defect::ProtocolId);
    }
    let length = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    if !LENGTH_RANGE.contains(&length) {
        return Framing::Invalid(Defect::Length);
    }
    let total = HEADER_LEN + length;
    if bytes.len() < total {
        Framing::NeedMore {
            minimum_total: total,
        }
    } else {
        Framing::Unit { length: total }
    }
}
