//! BACnet/IP and MS/TP. One NPDU walker and one APDU header table serve the
//! envelope framer ([`frame`]), the service fields ([`service`]) and the depth
//! decoder ([`depth`]).
pub mod depth;
pub mod frame;
mod mstp;
pub mod service;
mod value;

use std::ops::Range;

/// The NPDU part a length check guards.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NpduPart {
    /// Version and control octets.
    Header,
    /// DNET, DLEN and DADR.
    Destination,
    /// SNET, SLEN and SADR.
    Source,
    /// Hop count.
    Hop,
}

/// The NPDU rule broken; offsets are those of the offending octet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NpduDefect {
    /// `part` needs `need` octets.
    Short { part: NpduPart, need: usize },
    /// A protocol version other than 1.
    Version { at: usize },
    /// Reserved control bits 0x50 set.
    ReservedBits { at: usize },
    /// A source specifier with SLEN 0.
    EmptySource { at: usize },
}

/// The network layer header inside a BACnet/IP or BACnet MS/TP unit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Npdu {
    pub control: u8,
    /// DNET, DLEN and DADR, when present.
    pub destination: Option<Range<usize>>,
    /// SNET, SLEN and SADR, when present.
    pub source: Option<Range<usize>>,
    /// The first octet after the header (network message or APDU).
    pub payload: usize,
}
impl Npdu {
    /// A network-layer message rather than an APDU.
    pub fn network_message(&self) -> bool {
        self.control & 0x80 != 0
    }
}

/// The NPDU that starts at `at` in `b`, bounded at the end of the NPDU.
pub fn npdu(b: &[u8], mut at: usize) -> Result<Npdu, NpduDefect> {
    let short = |part, need: usize| {
        if b.len() < need {
            Err(NpduDefect::Short { part, need })
        } else {
            Ok(())
        }
    };
    // A slice is at most isize::MAX octets, so once `at` is inside `b` the
    // offsets below (at most 2 + 2 * 258 + 1 octets further) cannot overflow.
    if at > b.len() {
        return Err(NpduDefect::Short {
            part: NpduPart::Header,
            need: at.saturating_add(2),
        });
    }
    short(NpduPart::Header, at + 2)?;
    if b[at] != 1 {
        return Err(NpduDefect::Version { at });
    }
    let control = b[at + 1];
    if control & 0x50 != 0 {
        return Err(NpduDefect::ReservedBits { at: at + 1 });
    }
    at += 2;
    let mut destination = None;
    if control & 0x20 != 0 {
        short(NpduPart::Destination, at + 3)?;
        let end = at + 3 + usize::from(b[at + 2]);
        short(NpduPart::Destination, end)?;
        destination = Some(at..end);
        at = end;
    }
    let mut source = None;
    if control & 0x08 != 0 {
        short(NpduPart::Source, at + 3)?;
        let length = usize::from(b[at + 2]);
        if length == 0 {
            return Err(NpduDefect::EmptySource { at });
        }
        let end = at + 3 + length;
        short(NpduPart::Source, end)?;
        source = Some(at..end);
        at = end;
    }
    if control & 0x20 != 0 {
        short(NpduPart::Hop, at + 1)?;
        at += 1;
    }
    Ok(Npdu {
        control,
        destination,
        source,
        payload: at,
    })
}

/// The fixed APDU header length for the first APDU octet (PDU type in the
/// high nibble, segmented flag 0x08), or `None` for an unknown PDU type.
pub fn apdu_header_len(first: u8) -> Option<usize> {
    let segmented = first & 8 != 0;
    Some(match first >> 4 {
        0 => {
            if segmented {
                6
            } else {
                4
            }
        }
        1 => 2,
        2 | 5 | 6 | 7 => 3,
        3 => {
            if segmented {
                5
            } else {
                3
            }
        }
        4 => 4,
        _ => return None,
    })
}
