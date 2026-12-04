//! EtherCAT, PROFINET RT/DCP and POWERLINK. The EtherCAT frame-header and
//! datagram readers serve the envelope framer ([`frame`]) and the depth
//! decoder ([`depth`]).
pub mod depth;
pub mod frame;

use std::ops::Range;

/// The two-octet EtherCAT frame header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EthercatHeader {
    /// 1 carries datagrams.
    pub frame_type: u8,
    pub reserved_bit: bool,
    /// Header and declared payload octets.
    pub length: usize,
}

/// The frame header at the start of `b`, or `None` before two octets.
pub fn ethercat_header(b: &[u8]) -> Option<EthercatHeader> {
    let word = u16::from_le_bytes([*b.first()?, *b.get(1)?]);
    Some(EthercatHeader {
        frame_type: (word >> 12) as u8,
        reserved_bit: word & 0x0800 != 0,
        length: 2 + usize::from(word & 0x7ff),
    })
}

/// One EtherCAT datagram: ten header octets, data and a working counter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Datagram {
    pub command: u8,
    /// Length (low 11 bits), reserved bits, circulating (0x4000), more (0x8000).
    pub length_word: u16,
    pub data: Range<usize>,
    /// The end of the working counter.
    pub end: usize,
}
impl Datagram {
    /// Another datagram follows.
    pub fn more(&self) -> bool {
        self.length_word & 0x8000 != 0
    }
}

/// The datagram rule a position broke.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatagramDefect {
    /// Fewer than ten header octets.
    ShortHeader,
    /// Data and working counter run to `end`, past the end of the bytes.
    ShortData { end: usize },
}

/// The datagram whose header starts at `at` in `b` (the framed unit).
pub fn ethercat_datagram(b: &[u8], at: usize) -> Result<Datagram, DatagramDefect> {
    // `at <= b.len()` first: a slice is at most isize::MAX octets, so the
    // offsets below cannot overflow once `at` is inside `b`.
    if at > b.len() || b.len() - at < 10 {
        return Err(DatagramDefect::ShortHeader);
    }
    let length_word = u16::from_le_bytes([b[at + 6], b[at + 7]]);
    let size = usize::from(length_word & 0x7ff);
    let end = at + 12 + size;
    if b.len() < end {
        return Err(DatagramDefect::ShortData { end });
    }
    Ok(Datagram {
        command: b[at],
        length_word,
        data: at + 10..at + 10 + size,
        end,
    })
}
