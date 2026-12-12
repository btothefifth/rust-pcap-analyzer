//! IEC 61850 GOOSE and sampled-value Ethernet frames. The product view
//! reports metadata only for identifiers, dataset values and extensions.
use super::{
    header,
    schema::{self, Value},
    HEADER_LEN, MIN_APDU_LEN,
};
use crate::{ber, framing::*};
use pcap_evidence_core::{json::Json, Error, ErrorCode, Result};

/// GOOSE (`goose`) or sampled values. Stop before any Ethernet padding.
pub fn iec61850(goose: bool, b: &[u8]) -> Result<Frame> {
    admit(b)?;
    let Some(h) = header(b) else {
        return Err(shortfall("iec61850_header", HEADER_LEN));
    };
    let n = h.length;
    if n < MIN_APDU_LEN {
        return Err(bad("iec61850_length", "length below BER envelope"));
    }
    need(b, n, "iec61850_payload")?;
    if h.has_extension() {
        return Err(Error::new(
            ErrorCode::UnsupportedTransport,
            4,
            "iec61850_reserved",
            "security/extension words outside subset",
        ));
    }
    let body = &b[HEADER_LEN..n];
    let root = ber::envelope(body)?;
    let (fields, notes) = schema::read(goose, &root, body)?;
    let mut d = Frame::new(n)
        .num("app_id", h.app_id, 0, 2)
        .num("length", n as u64, 2, 4)
        .num("ber_children", root.children.len() as u64, HEADER_LEN, n)
        .num("header_simulation", u8::from(h.simulated()), 4, 5);
    for field in &fields {
        let e = field.element;
        let span = schema::content(e);
        match &field.value {
            Value::Number(value) => {
                let name = match (goose, e.tag) {
                    (true, 5) => "state_number",
                    (true, 6) => "sequence_number",
                    (true, 8) => "configuration_revision",
                    (false, 0) => "asdu_count",
                    _ => field.name,
                };
                if d.fields.iter().any(|f| f.name == name) {
                    return Err(bad("duplicate_field", "ambiguous IEC counter"));
                }
                d = d.num(name, *value, span.start, span.end);
            }
            Value::Data | Value::Asdus(_) => {
                let name = if goose {
                    "observed_dataset_entries"
                } else {
                    "observed_asdus"
                };
                if d.fields.iter().any(|f| f.name == name) {
                    return Err(bad("duplicate_field", "ambiguous IEC sequence"));
                }
                let range = schema::extent(e);
                d = d.num(name, e.children.len() as u64, range.start, range.end);
            }
            _ => {}
        }
    }
    service::add(
        &mut d,
        "iec61850_fields",
        records(&fields, body),
        HEADER_LEN,
        n,
    );
    d.issues
        .push("constrained_ber_envelope_not_complete_iec61850_semantics");
    for note in notes {
        if !d.issues.contains(&note.code) {
            d.issues.push(note.code);
        }
    }
    if fields.iter().any(|f| !matches!(f.value, Value::Unknown)) {
        d.support = "implemented-partial";
    }
    Ok(d)
}

fn records(fields: &[schema::Field<'_>], body: &[u8]) -> Json {
    Json::array(fields.iter().map(|field| {
        let e = field.element;
        let raw = &body[e.content.clone()];
        let value = match &field.value {
            Value::Number(n) => (*n).into(),
            Value::Flag(flag) => (*flag).into(),
            Value::Time => schema::time(raw),
            Value::Identifier | Value::Samples | Value::Unknown => schema::digest(raw),
            Value::Data => Json::array(
                e.children
                    .iter()
                    .map(|child| schema::data_summary(child, body)),
            ),
            Value::Asdus(asdus) => Json::array(
                e.children
                    .iter()
                    .zip(asdus)
                    .map(|(asdu, fields)| schema::record(asdu, "asdu", records(fields, body))),
            ),
        };
        schema::record(e, field.name, value)
    }))
}
