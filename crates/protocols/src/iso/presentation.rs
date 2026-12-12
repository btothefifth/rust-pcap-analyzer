//! ISO 8823 normal mode. A context number is local to an association.
//! Only a single fully encoded PDV carrying one explicit ASN.1 value is
//! projected, and its abstract syntax remains a candidate.
use super::frame::TransportFrame;
use crate::{
    ber::{self, Element},
    framing::Frame,
};
use pcap_evidence_core::{ErrorCode, Result};

const DATA_TRANSFER: &[u8] = &[1, 0, 1, 0];
const BER: &[u8] = &[0x51, 1]; // 2.1.1
const MMS_V1: &[u8] = &[0x28, 0xca, 0x22, 2, 1]; // 1.0.9506.2.1

pub(super) struct Data<'a> {
    pub context: u8,
    pub id: &'a Element,
    pub pdu: &'a Element,
}

fn context_id(b: &[u8], id: &Element) -> Option<u8> {
    match &b[id.content.clone()] {
        [n @ 1..=127] if id.identifier == 2 => Some(*n),
        _ => None,
    }
}

pub(super) fn single_pdv<'a>(b: &[u8], outer: &'a Element) -> Option<Data<'a>> {
    if outer.identifier != 0x61 || outer.end != b.len() {
        return None;
    }
    let [seq] = outer.children.as_slice() else {
        return None;
    };
    if seq.identifier != 0x30 {
        return None;
    }
    let (id, wrapper) = match seq.children.as_slice() {
        [id, wrapper] => (id, wrapper),
        [oid, id, wrapper] if oid.identifier == 6 && &b[oid.content.clone()] == BER => {
            (id, wrapper)
        }
        _ => return None,
    };
    let context = context_id(b, id)?;
    if wrapper.identifier != 0xa0 {
        return None;
    }
    let [pdu] = wrapper.children.as_slice() else {
        return None;
    };
    if !matches!(pdu.identifier, 0xa0 | 0xa1) {
        return None;
    }
    Some(Data { context, id, pdu })
}

// Narrow CP form: normal mode, one proposed context, one transfer syntax.
// This records only the offer and cannot bind later traffic to that syntax.
fn proposed<'a>(b: &[u8], outer: &'a Element) -> Option<(&'a Element, &'a Element)> {
    let [mode, normal] = outer.children.as_slice() else {
        return None;
    };
    if outer.identifier != 0x31
        || outer.end != b.len()
        || mode.identifier != 0xa0
        || b[mode.content.clone()] != [0x80, 1, 1]
        || normal.identifier != 0xa2
    {
        return None;
    }
    let [list] = normal.children.as_slice() else {
        return None;
    };
    let [sequence] = list.children.as_slice() else {
        return None;
    };
    let [id, oid, syntaxes] = sequence.children.as_slice() else {
        return None;
    };
    let [syntax] = syntaxes.children.as_slice() else {
        return None;
    };
    (list.identifier == 0xa4
        && sequence.identifier == 0x30
        && context_id(b, id).is_some()
        && oid.identifier == 6
        && &b[oid.content.clone()] == MMS_V1
        && syntaxes.identifier == 0x30
        && syntax.identifier == 6
        && &b[syntax.content.clone()] == BER)
        .then_some((id, oid))
}

fn opaque(mut d: Frame, reason: &'static str) -> TransportFrame {
    d.issues.push(reason);
    TransportFrame::Cotp(d)
}

pub(super) fn project(d: Frame, tk: &[u8], offset: usize) -> Result<TransportFrame> {
    let user = &tk[offset..d.consumed];
    let start = if user.starts_with(DATA_TRANSFER) {
        DATA_TRANSFER.len()
    } else if user.first() == Some(&0x0d) {
        match super::depth::session_connect_user_data(user, 128) {
            Ok(Some((start, end))) if end == user.len() => start,
            Err(_) => return Ok(opaque(d, "presentation_session_parameter_limit")),
            _ => return Ok(opaque(d, "cotp_upper_payload_opaque")),
        }
    } else {
        return Ok(opaque(d, "cotp_upper_payload_opaque"));
    };
    let b = &user[start..];
    let base = offset + start;
    let outer = match ber::envelope(b) {
        Ok(e) => e,
        Err(e) if e.code == ErrorCode::LimitExceeded => return Err(e),
        Err(_) => return Ok(opaque(d, "presentation_outside_subset")),
    };
    if user[0] == 0x0d {
        let Some((id, oid)) = proposed(b, &outer) else {
            return Ok(opaque(d, "presentation_outside_subset"));
        };
        let mut d = d
            .num("session_spdu_type", user[0], offset, offset + 1)
            .num(
                "proposed_mms_context_id",
                b[id.content.start],
                base + id.content.start,
                base + id.end,
            )
            .text(
                "proposed_abstract_syntax",
                "1.0.9506.2.1",
                base + oid.content.start,
                base + oid.end,
            );
        d.support = "implemented-partial";
        d.issues.push("presentation_proposal_only");
        return Ok(TransportFrame::Cotp(d));
    }
    let Some(data) = single_pdv(b, &outer) else {
        return Ok(opaque(d, "presentation_outside_subset"));
    };
    let mut d = d
        .num(
            "presentation_context_id",
            data.context,
            base + data.id.content.start,
            base + data.id.end,
        )
        .num("session_spdu_type", 1u8, offset + 2, offset + 3);
    d.issues.push("presentation_context_unverified");
    // The carrier is complete even if the proposed interpretation is invalid.
    // Never let such a rejection consume the following TPKT.
    let candidate = Frame::new(d.consumed);
    match super::mms::project(candidate, b, data.pdu, base) {
        Ok(mms) => {
            d.fields.extend(mms.fields);
            d.issues.extend(mms.issues);
            d.support = mms.support;
            Ok(TransportFrame::Mms(d))
        }
        Err(e) if e.code == ErrorCode::LimitExceeded => Err(e),
        Err(_) => Ok(opaque(d, "presentation_value_outside_mms_subset")),
    }
}
