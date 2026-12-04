//! IEC 60870-5-104. One APCI grammar serves the stream framer
//! ([`ApduFramer`], used by the continuation parser), the envelope framer
//! ([`frame`]), the depth decoder ([`depth`]) and its session.
pub mod depth;
pub mod frame;

use crate::{Framer, Framing};

/// The start octet of every APDU.
pub const START: u8 = 0x68;
/// Start octet, length octet and four control octets.
pub const APCI_LEN: usize = 6;
/// The U-format functions: STARTDT, STOPDT and TESTFR acts and confirmations.
const U_FUNCTIONS: [u8; 6] = [7, 11, 19, 35, 67, 131];

/// The control field of one APDU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    I { send: u16, receive: u16 },
    S { receive: u16 },
    U { function: u8 },
}

/// The first two octets cannot start an APDU: a start octet other than 0x68,
/// or a length outside 4..=253.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LostBoundary;

/// APDU boundaries in a byte stream. The length octet counts the four control
/// octets and the ASDU.
#[derive(Clone, Copy, Debug, Default)]
pub struct ApduFramer;
impl Framer for ApduFramer {
    type Defect = LostBoundary;
    fn frame(&self, b: &[u8]) -> Framing<LostBoundary> {
        if b.len() < 2 {
            return Framing::NeedMore { minimum_total: 2 };
        }
        if b[0] != START || !(4..=253).contains(&b[1]) {
            return Framing::Invalid(LostBoundary);
        }
        let length = usize::from(b[1]) + 2;
        if b.len() < length {
            Framing::NeedMore {
                minimum_total: length,
            }
        } else {
            Framing::Unit { length }
        }
    }
}

/// The control-field rule an APDU broke.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlDefect {
    /// I-format with the low bit of the receive sequence set.
    OddReceive,
    /// S-format with other control bits set or an ASDU.
    SFormat,
    /// U-format with an unknown function, other control bits set or an ASDU.
    UFormat,
}

/// The control field of one complete APDU: `apdu` is exactly a unit
/// [`ApduFramer`] accepted, so at least [`APCI_LEN`] octets. Crate-private
/// because it indexes under that precondition; [`frame::iec104`] and
/// [`depth::control`] frame first.
pub(crate) fn control(apdu: &[u8]) -> Result<Control, ControlDefect> {
    let b = apdu;
    debug_assert!(b.len() >= APCI_LEN);
    let le16 = |at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
    if b[2] & 1 == 0 {
        if b[4] & 1 != 0 {
            return Err(ControlDefect::OddReceive);
        }
        Ok(Control::I {
            send: le16(2) >> 1,
            receive: le16(4) >> 1,
        })
    } else if b[2] & 3 == 1 {
        if b.len() != APCI_LEN || b[2] != 1 || b[3] != 0 || b[4] & 1 != 0 {
            return Err(ControlDefect::SFormat);
        }
        Ok(Control::S {
            receive: le16(4) >> 1,
        })
    } else {
        if b.len() != APCI_LEN || !U_FUNCTIONS.contains(&b[2]) || b[3..6] != [0, 0, 0] {
            return Err(ControlDefect::UFormat);
        }
        Ok(Control::U { function: b[2] })
    }
}
