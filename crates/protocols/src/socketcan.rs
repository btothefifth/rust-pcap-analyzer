//! LINKTYPE_CAN_SOCKETCAN (227) capture headers. Payload and padding stay opaque.
use crate::framing::{admit, be32, le16, over_bound, Frame};
use pcap_evidence_core::{
    depth::{bad, need},
    Result,
};

const EXTENDED: u32 = 0x8000_0000;
const REMOTE: u32 = 0x4000_0000;
const ERROR: u32 = 0x2000_0000;
const ID_MASK: u32 = 0x1fff_ffff;
const FDF: u8 = 0x04;

// XL has a different header. Validate only its extent before reporting the
// format marker, even if its total length coincides with a CAN FD frame.
fn xl(bytes: &[u8]) -> Result<Frame> {
    if bytes.len() > 12 + 2048 {
        return Err(over_bound("can_xl_frame", 12 + 2048));
    }
    need(bytes, 12, "can_xl_header")?;
    let length = usize::from(le16(bytes, 6));
    if !(1..=2048).contains(&length) {
        return Err(bad("can_xl_length", 6, "invalid CAN XL payload length"));
    }
    need(bytes, 12 + length, "can_xl_payload")?;
    let mut frame = Frame::new(bytes.len()).num("xl_flags", bytes[4], 4, 5);
    frame.issues.push("can_xl_unsupported");
    Ok(frame)
}

/// Decode one *complete* capture record. The original length identifies
/// older 72-byte CAN FD records that lack the explicit FDF marker.
pub fn decode(bytes: &[u8]) -> Result<Frame> {
    admit(bytes)?;
    need(bytes, 8, "socketcan_header")?;
    let length = bytes[4];
    if length & 0x80 != 0 {
        return xl(bytes);
    }
    let flags = bytes[5];
    let fd = bytes.len() == 72 || flags & FDF != 0;
    let maximum = if fd { 64 } else { 8 };
    if bytes.len() > 8 + maximum {
        return Err(over_bound("socketcan_frame", 8 + maximum));
    }
    if usize::from(length) > maximum {
        return Err(bad(
            "can_length",
            4,
            "payload length exceeds frame capacity",
        ));
    }
    if flags & !0x07 != 0 || (!fd && flags != 0) {
        return Err(bad("can_fd_flags", 5, "invalid flags for frame format"));
    }
    if bytes[6] != 0 || (fd && bytes[7] != 0) {
        return Err(bad(
            "can_reserved",
            if bytes[6] != 0 { 6 } else { 7 },
            "nonzero reserved byte",
        ));
    }
    let word = be32(bytes, 0);
    let id = word & ID_MASK;
    let extended = word & EXTENDED != 0;
    let remote = word & REMOTE != 0;
    let error = word & ERROR != 0;
    if (fd && (remote || error)) || (error && (remote || extended)) {
        return Err(bad("can_id_flags", 0, "incompatible frame flags"));
    }
    if error && length != 8 {
        return Err(bad("can_length", 4, "error frame requires eight octets"));
    }
    if !error && !extended && id > 0x7ff {
        return Err(bad("can_id", 0, "standard identifier exceeds eleven bits"));
    }
    // A remote request can specify a length without carrying any data.
    if !remote {
        need(bytes, 8 + usize::from(length), "can_payload")?;
    }
    let mut frame = Frame::new(bytes.len())
        .num("can_id_flags", word, 0, 4)
        .num("extended", u8::from(extended), 0, 1)
        .num("remote_request", u8::from(remote), 0, 1)
        .num("error_frame", u8::from(error), 0, 1)
        .num(
            if remote {
                "requested_length"
            } else {
                "data_length"
            },
            length,
            4,
            5,
        );
    if error {
        frame.issues.push("can_error_details_opaque");
        return Ok(frame.num("error_class", id, 0, 4));
    }
    frame = frame.num("can_id", id, if extended { 0 } else { 2 }, 4);
    if fd {
        frame = frame
            .num("fd_flags", flags, 5, 6)
            .num("bit_rate_switch", flags & 1, 5, 6)
            .num("error_state_indicator", (flags >> 1) & 1, 5, 6)
            .num("fdf", (flags >> 2) & 1, 5, 6);
    } else if length == 8 && bytes[7] != 0 {
        if !(9..=15).contains(&bytes[7]) {
            return Err(bad("can_len8_dlc", 7, "invalid Classical CAN length code"));
        }
        frame = frame.num("len8_dlc", bytes[7], 7, 8);
    }
    frame.support = "implemented-partial";
    Ok(frame)
}
