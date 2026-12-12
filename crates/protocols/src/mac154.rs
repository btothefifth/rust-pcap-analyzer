//! IEEE 802.15.4-2003/2006 general MAC header, through the addressing fields.
//! The capture link type selects whether a two-octet FCS is present.
use crate::{
    depth::model::{hex, uint, Report, Status},
    framing::{admit, crc16, le16, over_bound, Frame},
};
use pcap_evidence_core::{
    depth::{bad, need},
    Error, ErrorCode, Result,
};
use std::ops::Range;

const OTHER_FORMAT: &str = "ieee802154_unsupported_frame_type";
const NEW_LAYOUT: &str = "ieee802154_2015_or_ie_sequence_suppression";
const PROTECTED: &str = "mac_security_payload_opaque";

struct Address {
    pan: Option<usize>,
    range: Range<usize>,
}

enum Header {
    Other,
    Unsupported(u16),
    Classic {
        control: u16,
        destination: Option<Address>,
        source: Option<Address>,
        payload_at: usize,
    },
}

fn address(
    b: &[u8],
    at: &mut usize,
    mode: u16,
    with_pan: bool,
    pan_field: &'static str,
    address_field: &'static str,
) -> Result<Option<Address>> {
    if mode == 0 {
        return Ok(None);
    }
    let pan = with_pan.then_some(*at);
    if with_pan {
        need(b, *at + 2, pan_field)?;
        *at += 2;
    }
    let start = *at;
    *at += if mode == 2 { 2 } else { 8 };
    need(b, *at, address_field)?;
    Ok(Some(Address {
        pan,
        range: start..*at,
    }))
}

// The returned extent excludes the FCS. Never borrow the trailer to complete
// a short address or pass it into an upper-layer decoder.
fn read(full: &[u8], fcs_present: bool) -> Result<(Header, usize)> {
    let maximum = if fcs_present { 127 } else { 125 };
    if full.len() > maximum {
        return Err(over_bound("mac_frame", maximum));
    }
    let b = if fcs_present {
        need(full, 3, "mac_fcs")?;
        let end = full.len() - 2;
        // Reflected CRC-16/KERMIT.
        if crc16(&full[..end], 0x8408, 0, true, 0) != le16(full, end) {
            return Err(Error::new(
                ErrorCode::Checksum,
                end as u64,
                "mac_fcs",
                "FCS mismatch",
            ));
        }
        &full[..end]
    } else {
        full
    };
    need(b, 1, "mac_header")?;
    if b[0] & 7 > 3 {
        // Other formats can have a one-octet frame control field.
        return Ok((Header::Other, b.len()));
    }
    need(b, 2, "mac_header")?;
    let control = le16(b, 0);
    let destination = (control >> 10) & 3;
    let source = control >> 14;
    if (control >> 12) & 3 > 1 || control & 0x0300 != 0 {
        return Ok((Header::Unsupported(control), b.len()));
    }
    if destination == 1 || source == 1 {
        return Err(bad("mac_address_mode", 0, "reserved addressing mode"));
    }
    if control & 0x80 != 0 {
        return Err(bad("mac_frame_control", 0, "reserved frame control bit"));
    }
    let compressed = control & 0x40 != 0;
    if compressed && (source == 0 || destination == 0) {
        return Err(bad(
            "pan_compression",
            0,
            "compression requires both addresses",
        ));
    }
    need(b, 3, "mac_header")?;
    let mut at = 3;
    let destination = address(b, &mut at, destination, true, "dest_pan", "dest_address")?;
    let source = address(
        b,
        &mut at,
        source,
        !compressed,
        "source_pan",
        "source_address",
    )?;
    Ok((
        Header::Classic {
            control,
            destination,
            source,
            payload_at: at,
        },
        b.len(),
    ))
}

/// Decode a captured MAC frame. The product view stops at the MAC boundary,
/// including when unprotected data happens to resemble a Zigbee header.
pub fn decode(bytes: &[u8], fcs_present: bool) -> Result<Frame> {
    admit(bytes)?;
    let (header, end) = read(bytes, fcs_present)?;
    let mut frame = Frame::new(bytes.len()).num("frame_type", bytes[0] & 7, 0, 1);
    match header {
        Header::Other => frame.issues.push(OTHER_FORMAT),
        Header::Unsupported(fc) => {
            frame = frame.num("mac_frame_control", fc, 0, 2);
            frame.issues.push(NEW_LAYOUT);
        }
        Header::Classic {
            control: fc,
            destination,
            source,
            ..
        } => {
            frame = frame
                .num("mac_frame_control", fc, 0, 2)
                .num("security_enabled", (fc >> 3) & 1, 0, 1)
                .num("frame_pending", (fc >> 4) & 1, 0, 1)
                .num("ack_request", (fc >> 5) & 1, 0, 1)
                .num("pan_compression", (fc >> 6) & 1, 0, 1)
                .num("destination_address_mode", (fc >> 10) & 3, 1, 2)
                .num("frame_version", (fc >> 12) & 3, 1, 2)
                .num("source_address_mode", fc >> 14, 1, 2)
                .num("mac_sequence", bytes[2], 2, 3);
            for (side, pan, name) in [
                (destination, "destination_pan", "destination_address"),
                (source, "source_pan", "source_address"),
            ] {
                if let Some(Address { pan: id, range }) = side {
                    if let Some(at) = id {
                        frame = frame.num(pan, le16(bytes, at), at, at + 2);
                    }
                    frame = frame.num(
                        name,
                        uint(&bytes[range.clone()], true)?,
                        range.start,
                        range.end,
                    );
                }
            }
            if fc & 8 != 0 {
                frame.issues.push(PROTECTED);
            }
            frame.support = "implemented-partial";
        }
    }
    if fcs_present {
        frame = frame.num("fcs", le16(bytes, end), end, bytes.len());
    }
    Ok(frame)
}

/// Preserve the depth report's wire-order MAC address representation.
pub(crate) fn zigbee_payload(
    r: &mut Report,
    bytes: &[u8],
    fcs_present: bool,
) -> Result<Option<Range<usize>>> {
    let (header, end) = match read(bytes, fcs_present) {
        Err(e) if e.code == ErrorCode::Checksum => {
            r.note(
                Status::Rejected,
                "ieee802154_fcs_mismatch",
                e.offset as usize,
                bytes.len(),
            )?;
            return Ok(None);
        }
        other => other?,
    };
    match header {
        Header::Other => r.note(Status::Unsupported, OTHER_FORMAT, 0, end)?,
        Header::Unsupported(fc) => {
            r.u("mac_frame_control", u64::from(fc), 0..2)?;
            r.note(Status::Unsupported, NEW_LAYOUT, 0, end)?;
        }
        Header::Classic {
            control,
            destination,
            source,
            payload_at,
        } => {
            r.u("mac_frame_control", u64::from(control), 0..2)?;
            r.u("mac_sequence", u64::from(bytes[2]), 2..3)?;
            for (side, pan, name) in [
                (destination, "destination_pan", "destination_mac"),
                (source, "source_pan", "source_mac"),
            ] {
                if let Some(Address { pan: id, range }) = side {
                    if let Some(at) = id {
                        r.u(pan, u64::from(le16(bytes, at)), at..at + 2)?;
                    }
                    r.add(
                        name,
                        hex(&bytes[range.clone()]),
                        range,
                        "little_endian_address_bytes",
                    )?;
                }
            }
            if control & 8 != 0 {
                r.note(Status::Unsupported, PROTECTED, payload_at, end)?;
            } else if control & 7 != 1 {
                r.note(Status::Unsupported, "not_mac_data_frame", payload_at, end)?;
            } else {
                return Ok(Some(payload_at..end));
            }
        }
    }
    Ok(None)
}

/// MAC-only depth selection. An upper layer requires an explicit Zigbee hypothesis.
pub fn depth(
    bytes: &pcap_evidence_core::provenance::EvidenceBytes,
    fcs_present: bool,
    l: &crate::depth::Limits,
) -> Result<Report> {
    let mut r = Report::new("ieee802154", bytes, l)?;
    r.charge(bytes.len())?;
    let frame = match decode(bytes.data(), fcs_present) {
        Err(e) if e.code == ErrorCode::Checksum => {
            r.note(
                Status::Rejected,
                "ieee802154_fcs_mismatch",
                e.offset as usize,
                bytes.len(),
            )?;
            return Ok(r);
        }
        other => other?,
    };
    let mut payload_at = 0;
    let end = bytes.len() - if fcs_present { 2 } else { 0 };
    for f in frame.fields {
        if f.name != "fcs" {
            payload_at = payload_at.max(f.end);
        }
        r.add(f.name, f.value, f.start..f.end, "ieee802154_mac_header")?;
    }
    for issue in frame.issues {
        r.note(
            Status::Unsupported,
            issue,
            if issue == PROTECTED { payload_at } else { 0 },
            end,
        )?;
    }
    Ok(r)
}
