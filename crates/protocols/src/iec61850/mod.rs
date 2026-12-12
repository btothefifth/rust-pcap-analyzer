//! IEC 61850 GOOSE and sampled values over Ethernet. One APDU header reader
//! serves the envelope framer ([`frame`]) and the depth decoder ([`depth`]);
//! both read the BER body with [`crate::ber`].
pub mod depth;
pub mod frame;

/// APPID, length, and the two reserved (security/extension) words.
pub const HEADER_LEN: usize = 8;
/// The header and the smallest BER envelope.
pub const MIN_APDU_LEN: usize = 10;

/// The fixed APDU header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub app_id: u16,
    /// Declared APDU length, counting the header.
    pub length: usize,
    pub reserved: [u16; 2],
}

/// The header at the start of `b`, or `None` before [`HEADER_LEN`] octets.
pub fn header(b: &[u8]) -> Option<Header> {
    let b = b.get(..HEADER_LEN)?;
    let be16 = |at: usize| u16::from_be_bytes([b[at], b[at + 1]]);
    Some(Header {
        app_id: be16(0),
        length: usize::from(be16(2)),
        reserved: [be16(4), be16(6)],
    })
}

mod schema;
#[cfg(test)]
mod tests;

impl Header {
    fn simulated(self) -> bool {
        self.reserved[0] & 0x8000 != 0
    }

    fn has_extension(self) -> bool {
        self.reserved[0] & 0x7fff != 0 || self.reserved[1] != 0
    }
}
