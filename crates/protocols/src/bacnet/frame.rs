//! BACnet/IP and MS/TP envelope framing. Recognition never establishes device semantics.
use super::{apdu_header_len, npdu, NpduDefect, NpduPart};
use crate::framing::*;
use pcap_evidence_core::Result;
pub fn bacnet_ip(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 4, "bvlc")?;
    if b[0] != 0x81 || b[1] > 11 {
        return Err(bad("bvlc", "unsupported BVLC type/function"));
    }
    let n = usize::from(be16(b, 2));
    if n < 4 {
        return Err(bad("bvlc", "length below header"));
    }
    need(b, n, "bvlc")?;
    let mut d = Frame::new(n)
        .num("bvlc_function", b[1], 1, 2)
        .num("bvlc_length", n as u64, 2, 4);
    let mut at = match b[1] {
        4 => {
            need(&b[..n], 10, "bvlc_forwarded")?;
            10
        }
        9..=11 => 4,
        _ => {
            d.issues.push("bvlc_management_payload_opaque");
            return Ok(d);
        }
    };
    let net = npdu(&b[..n], at).map_err(|defect| match defect {
        NpduDefect::Short { part, need } => shortfall(
            match part {
                NpduPart::Header => "npdu",
                NpduPart::Destination => "npdu_destination",
                NpduPart::Source => "npdu_source",
                NpduPart::Hop => "npdu_hop",
            },
            need,
        ),
        NpduDefect::Version { .. } => bad("npdu", "version outside subset"),
        NpduDefect::ReservedBits { .. } => bad("npdu", "reserved control bits"),
        NpduDefect::EmptySource { .. } => bad("npdu_source", "empty source address"),
    })?;
    d = d.num("npdu_control", net.control, at + 1, at + 2);
    at = net.payload;
    need(&b[..n], at + 1, "npdu_payload")?;
    if net.network_message() {
        d = d.num("network_message_type", b[at], at, at + 1);
        if b[at] >= 0x80 {
            need(&b[..n], at + 3, "npdu_vendor")?;
        }
        d.issues.push("network_message_body_opaque");
    } else {
        let ty = b[at] >> 4;
        let header = apdu_header_len(b[at]).ok_or_else(|| bad("apdu", "unknown PDU type"))?;
        need(&b[..n], at + header, "apdu")?;
        d = d.num("apdu_type", ty, at, at + 1);
        d.issues.push("bacnet_service_and_object_semantics_opaque");
    }
    Ok(d)
}

/// Product projection of a complete captured legacy MS/TP unit.
pub fn mstp(b: &[u8]) -> Result<Frame> {
    let message = super::mstp::read(b)?;
    let mut frame = Frame::new(b.len());
    frame
        .fields
        .extend(message.fields.into_iter().map(Field::from));
    frame
        .issues
        .extend(message.notes.into_iter().map(|note| note.code));
    if let Some(a) = message.apdu {
        frame = frame.num("apdu_type", a.kind, a.at, a.at + 1);
        frame
            .issues
            .push("bacnet_service_and_object_semantics_opaque");
        super::service::extend_service(&b[..a.payload.end], &a, &mut frame)?;
    }
    Ok(frame)
}
