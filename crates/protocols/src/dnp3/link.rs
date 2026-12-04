//! DNP3 data link layer: the 0x05 0x64 frame, its header and data-block CRCs and
//! the control octet. A frame is accepted only when every CRC in it checks.
use crate::provenance::EvidenceBytes;
use crate::{Error, ErrorCode, Result};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkControl {
    pub direction: bool,
    pub primary: bool,
    pub fcb: Option<bool>,
    pub fcv: Option<bool>,
    pub dfc: Option<bool>,
    pub reserved: Option<bool>,
    pub function: u8,
    pub function_name: &'static str,
}

pub fn link_control(control: u8) -> LinkControl {
    let primary = control & 0x40 != 0;
    let function = control & 0x0f;
    let function_name = if primary {
        match function {
            0 => "reset_link_states",
            1 => "reset_user_process",
            2 => "test_link_states",
            3 => "confirmed_user_data",
            4 => "unconfirmed_user_data",
            9 => "request_link_status",
            _ => "primary_unknown",
        }
    } else {
        match function {
            0 => "ack",
            1 => "nack",
            11 => "link_status",
            14 => "link_service_not_functioning",
            15 => "link_service_not_implemented",
            _ => "secondary_unknown",
        }
    };
    LinkControl {
        direction: control & 0x80 != 0,
        primary,
        fcb: primary.then_some(control & 0x20 != 0),
        fcv: primary.then_some(control & 0x10 != 0),
        dfc: (!primary).then_some(control & 0x10 != 0),
        reserved: (!primary).then_some(control & 0x20 != 0),
        function,
        function_name,
    }
}

/// One link frame whose header and data-block CRCs checked. Only [`parse_link`]
/// constructs it, so every field agrees with `raw`.
#[derive(Clone, Debug)]
pub struct LinkFrame {
    stream_offset: i64,
    control: u8,
    link_control: LinkControl,
    source: u16,
    destination: u16,
    broadcast: bool,
    user_data: EvidenceBytes,
    raw: EvidenceBytes,
}
impl LinkFrame {
    pub fn stream_offset(&self) -> i64 {
        self.stream_offset
    }
    pub fn control(&self) -> u8 {
        self.control
    }
    pub fn link_control(&self) -> LinkControl {
        self.link_control
    }
    pub fn source(&self) -> u16 {
        self.source
    }
    pub fn destination(&self) -> u16 {
        self.destination
    }
    pub fn broadcast(&self) -> bool {
        self.broadcast
    }
    pub fn user_data(&self) -> &EvidenceBytes {
        &self.user_data
    }
    pub fn raw(&self) -> &EvidenceBytes {
        &self.raw
    }
}

/// A failed link boundary retained exactly as captured. A validated header can
/// provide a declared length even when the payload is truncated or has bad CRC.
#[derive(Clone, Debug)]
pub struct RejectedLinkRange {
    pub(super) stream_offset: i64,
    pub(super) declared_length: Option<usize>,
    pub(super) code: &'static str,
    pub(super) incomplete: bool,
    pub(super) raw: EvidenceBytes,
}
impl RejectedLinkRange {
    pub fn stream_offset(&self) -> i64 {
        self.stream_offset
    }
    pub fn declared_length(&self) -> Option<usize> {
        self.declared_length
    }
    pub fn code(&self) -> &'static str {
        self.code
    }
    pub fn incomplete(&self) -> bool {
        self.incomplete
    }
    pub fn raw(&self) -> &EvidenceBytes {
        &self.raw
    }
}

pub fn crc16_dnp(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for byte in data {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa6bc
            } else {
                crc >> 1
            };
        }
    }
    !crc
}
pub(crate) fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

/// Octets a frame occupies on the wire for a LENGTH octet of `length`: the
/// 10-octet header plus user data with one CRC per 16-octet block. None when
/// LENGTH is below 5, the header's own share.
pub fn frame_length(length: u8) -> Option<usize> {
    let data = usize::from(length).checked_sub(5)?;
    Some(10 + data + 2 * data.div_ceil(16))
}

/// The declared frame length when `bytes` starts with a header whose LENGTH is at
/// least 5 and whose header CRC checks; the magic octets are not examined.
pub fn declared_length(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 10 || crc16_dnp(&bytes[..8]) != le16(&bytes[8..10]) {
        return None;
    }
    frame_length(bytes[2])
}

/// The first rule a link header breaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkDefect {
    /// The frame does not start with 0x05 0x64.
    Start,
    /// LENGTH is below 5.
    Length,
    /// The header CRC does not check.
    HeaderCrc,
}

/// Frames one link frame from its checked header. Data-block CRCs are checked
/// by [`parse_link`], not here: a framer only finds the boundary.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinkFramer;

impl crate::Framer for LinkFramer {
    type Defect = LinkDefect;
    fn frame(&self, bytes: &[u8]) -> crate::Framing<LinkDefect> {
        use crate::Framing;
        if bytes.len() < 10 {
            return Framing::NeedMore { minimum_total: 10 };
        }
        if bytes[..2] != [0x05, 0x64] {
            return Framing::Invalid(LinkDefect::Start);
        }
        if bytes[2] < 5 {
            return Framing::Invalid(LinkDefect::Length);
        }
        match declared_length(bytes) {
            None => Framing::Invalid(LinkDefect::HeaderCrc),
            Some(total) if bytes.len() < total => Framing::NeedMore {
                minimum_total: total,
            },
            Some(total) => Framing::Unit { length: total },
        }
    }
}

pub fn parse_link(
    bytes: &EvidenceBytes,
    offset: usize,
    stream_base: i64,
) -> Result<(LinkFrame, usize)> {
    let stream_offset = stream_base
        .checked_add(i64::try_from(offset).map_err(|_| Error::limit("stream_offset"))?)
        .ok_or_else(|| Error::limit("stream_offset"))?;

    let input = bytes
        .data()
        .get(offset..)
        .ok_or_else(|| Error::new(ErrorCode::Truncated, 0, "dnp3", "offset beyond input"))?;
    if input.len() < 10 {
        return Err(Error::new(
            ErrorCode::Truncated,
            0,
            "dnp3_header",
            "need 10 octets",
        ));
    }
    if input[..2] != [0x05, 0x64] {
        return Err(Error::new(
            ErrorCode::ProtocolFraming,
            0,
            "dnp3_magic",
            "not a DNP3 link frame",
        ));
    }
    if input[2] < 5 {
        return Err(Error::new(
            ErrorCode::InvalidLength,
            0,
            "dnp3_length",
            "length must include five fixed link octets",
        ));
    }
    if crc16_dnp(&input[..8]) != le16(&input[8..10]) {
        return Err(Error::new(
            ErrorCode::Checksum,
            0,
            "dnp3_header_crc",
            "header CRC mismatch",
        ));
    }
    let data_len = usize::from(input[2]) - 5;
    let total = 10 + data_len + 2 * data_len.div_ceil(16);
    if input.len() < total {
        return Err(Error::new(
            ErrorCode::Truncated,
            0,
            "dnp3_frame",
            "frame extends beyond contiguous captured bytes",
        ));
    }
    let mut user_data = EvidenceBytes::default();
    let mut p = 10;
    let mut remaining = data_len;
    while remaining > 0 {
        let n = remaining.min(16);
        if crc16_dnp(&input[p..p + n]) != le16(&input[p + n..p + n + 2]) {
            return Err(Error::new(
                ErrorCode::Checksum,
                0,
                "dnp3_data_crc",
                "data block CRC mismatch",
            ));
        }
        user_data.append(&bytes.slice(offset + p..offset + p + n)?, 250)?;
        p += n + 2;
        remaining -= n;
    }
    Ok((
        LinkFrame {
            stream_offset,
            control: input[3],
            link_control: link_control(input[3]),
            source: le16(&input[6..8]),
            destination: le16(&input[4..6]),
            broadcast: super::workflow::is_broadcast(le16(&input[4..6])),
            user_data,
            raw: bytes.slice(offset..offset + total)?,
        },
        total,
    ))
}
