//! RFC 1006 TPKT, ISO 8073 COTP, S7 and MMS. The TPKT framer serves the
//! continuation parser, the envelope framer ([`frame`]) and the depth decoder
//! ([`depth`]); the S7 header reader serves the last two.
pub(crate) mod continuation;
mod control;
pub mod depth;
pub mod frame;
mod mms;
mod presentation;
mod service;

use crate::{Framer, Framing};

/// TPKT version, reserved octet and the 16-bit length.
pub const TPKT_HEADER_LEN: usize = 4;
/// TPKT header, COTP length indicator and the two-octet class-0 DT header.
pub const TPKT_MIN_LEN: usize = 7;

/// The TPKT rule a stream position broke.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TpktDefect {
    /// Version other than 3 or a nonzero reserved octet.
    Header,
    /// A length below [`TPKT_MIN_LEN`].
    Short,
}

/// TPKT boundaries in a byte stream. The length counts the TPKT header.
#[derive(Clone, Copy, Debug, Default)]
pub struct TpktFramer;
impl Framer for TpktFramer {
    type Defect = TpktDefect;
    fn frame(&self, b: &[u8]) -> Framing<TpktDefect> {
        if b.len() < TPKT_HEADER_LEN {
            return Framing::NeedMore {
                minimum_total: TPKT_HEADER_LEN,
            };
        }
        if b[0] != 3 || b[1] != 0 {
            return Framing::Invalid(TpktDefect::Header);
        }
        let length = usize::from(u16::from_be_bytes([b[2], b[3]]));
        if length < TPKT_MIN_LEN {
            Framing::Invalid(TpktDefect::Short)
        } else if b.len() < length {
            Framing::NeedMore {
                minimum_total: length,
            }
        } else {
            Framing::Unit { length }
        }
    }
}

/// The fixed S7 header: protocol ID 0x32, ROSCTR, reference, parameter and
/// data lengths, and for ROSCTR 2 and 3 the error class and code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct S7Header {
    pub rosctr: u8,
    pub reference: u16,
    /// Header octets: 12 for ROSCTR 2 and 3, otherwise 10.
    pub length: usize,
    pub parameter_length: usize,
    pub data_length: usize,
}
impl S7Header {
    /// Header, parameter and data octets together.
    pub fn total(&self) -> usize {
        self.length + self.parameter_length + self.data_length
    }
}

/// The S7 header rule a TSDU broke.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum S7Defect {
    /// Fewer than `need` octets.
    Short { need: usize },
    /// A first octet other than 0x32.
    ProtocolId,
}

/// The S7 header at the start of `b`.
pub fn s7_header(b: &[u8]) -> Result<S7Header, S7Defect> {
    if b.len() < 10 {
        return Err(S7Defect::Short { need: 10 });
    }
    if b[0] != 0x32 {
        return Err(S7Defect::ProtocolId);
    }
    let rosctr = b[1];
    let length = if matches!(rosctr, 2 | 3) { 12 } else { 10 };
    if b.len() < length {
        return Err(S7Defect::Short { need: length });
    }
    let be16 = |at: usize| u16::from_be_bytes([b[at], b[at + 1]]);
    Ok(S7Header {
        rosctr,
        reference: be16(4),
        length,
        parameter_length: usize::from(be16(6)),
        data_length: usize::from(be16(8)),
    })
}
