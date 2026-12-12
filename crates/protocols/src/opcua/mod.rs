//! OPC UA TCP (UA Binary over UA TCP). The chunk framer serves the
//! continuation parser, the envelope framer ([`frame`]) and the depth decoder
//! ([`depth`]).
pub(crate) mod continuation;
pub use continuation::Session;
pub mod depth;
pub mod frame;
mod names;
mod transport;

use crate::{Framer, Framing};

/// Message type, chunk type and the 32-bit message size.
pub const HEADER_LEN: usize = 8;

/// The chunk-header rule a stream position broke.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChunkDefect {
    /// A message size below [`HEADER_LEN`].
    Short,
    /// A message size this platform cannot address.
    Unaddressable,
}

/// UA TCP chunk boundaries in a byte stream. The message size counts the
/// header. The framer does not judge the message or chunk type.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChunkFramer;
impl Framer for ChunkFramer {
    type Defect = ChunkDefect;
    fn frame(&self, b: &[u8]) -> Framing<ChunkDefect> {
        if b.len() < HEADER_LEN {
            return Framing::NeedMore {
                minimum_total: HEADER_LEN,
            };
        }
        let Ok(length) = usize::try_from(u32::from_le_bytes([b[4], b[5], b[6], b[7]])) else {
            return Framing::Invalid(ChunkDefect::Unaddressable);
        };
        if length < HEADER_LEN {
            Framing::Invalid(ChunkDefect::Short)
        } else if b.len() < length {
            Framing::NeedMore {
                minimum_total: length,
            }
        } else {
            Framing::Unit { length }
        }
    }
}
