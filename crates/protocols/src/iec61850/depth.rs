//! Standalone and capture depth retain the original field names, including
//! reference octets used by the external GOOSE comparison.
use super::{
    header,
    schema::{self, Value},
    HEADER_LEN, MIN_APDU_LEN,
};
use crate::{ber, depth::model::*};
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, Result};

pub fn decode(protocol: &str, bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
    let b = bytes.data();
    let Some(h) = header(b) else {
        return Err(truncated(b, "iec61850_header"));
    };
    let n = h.length;
    if n < MIN_APDU_LEN {
        return Err(bad("iec61850_length", 2, "invalid declared APDU size"));
    }
    need(b, n, "iec61850_payload")?;
    let goose = protocol == "goose";
    let mut r = Report::new(if goose { "goose" } else { "sampled_values" }, bytes, l)?;
    r.u("app_id", u64::from(h.app_id), 0..2)?;
    r.u("length", n as u64, 2..4)?;
    r.flag("header_simulation", h.simulated(), 4..5)?;
    r.add(
        "reserved_or_security_fields",
        hex(&b[4..8]),
        4..8,
        "wire_header",
    )?;
    if n < b.len() {
        r.note(
            Status::Unsupported,
            "ethernet_tail_not_in_declared_apdu",
            n,
            b.len(),
        )?;
    }
    if h.has_extension() {
        r.note(Status::Unsupported, "iec61850_reserved", 4, 8)?;
        return Ok(r);
    }
    let body = &b[HEADER_LEN..n];
    r.charge(body.len())?;
    let tree = ber::parse(body, l)?;
    let [root] = tree.as_slice() else {
        return Err(bad("iec61850_ber", HEADER_LEN, "one root required"));
    };
    let (fields, notes) = schema::read(goose, root, body)?;
    for note in notes {
        r.note(note.status, note.code, note.range.start, note.range.end)?;
    }
    let mut asdu_index = 0;
    for field in &fields {
        let e = field.element;
        match &field.value {
            Value::Asdus(asdus) => {
                r.add(
                    "observed_asdus",
                    Json::int(asdus.len()),
                    schema::extent(e),
                    "sequence_count",
                )?;
                for asdu in asdus {
                    for child in asdu {
                        add(&mut r, child, Some(asdu_index), body, l)?;
                    }
                    asdu_index += 1;
                }
            }
            Value::Number(n) if !goose => r.u("no_asdu", u64::from(*n), schema::content(e))?,
            _ => add(&mut r, field, None, body, l)?,
        }
    }
    Ok(r)
}

fn add(
    r: &mut Report,
    field: &schema::Field<'_>,
    index: Option<usize>,
    body: &[u8],
    l: &Limits,
) -> Result<()> {
    let e = field.element;
    let raw = &body[e.content.clone()];
    let (name, basis) = match index {
        Some(i) => (format!("asdu[{i}].{}", field.name), "sv_schema_field"),
        None => (field.name.to_owned(), "goose_schema_field"),
    };
    let value = match &field.value {
        Value::Number(n) => n.to_string().into(),
        Value::Flag(flag) => (*flag).into(),
        Value::Time => {
            let span = schema::content(e);
            let q = span.start + 7;
            r.u(
                format!("{name}.seconds"),
                u64::from(be32(raw, 0)?),
                span.start..span.start + 4,
            )?;
            r.u(
                format!("{name}.fraction_24"),
                uint(&raw[4..7], false)?,
                span.start + 4..q,
            )?;
            r.u(format!("{name}.quality"), u64::from(raw[7]), q..q + 1)?;
            if index.is_some() {
                r.add(
                    format!("{name}.utc"),
                    schema::time(raw),
                    span,
                    "iec61850_utc_time",
                )?;
                hex(raw)
            } else {
                schema::time(raw)
            }
        }
        Value::Identifier => hex(raw),
        Value::Samples => {
            r.add(
                format!("{name}.summary"),
                schema::digest(raw),
                schema::content(e),
                "opaque_octets",
            )?;
            hex(raw)
        }
        Value::Unknown => {
            return r.add(
                name,
                schema::record(e, field.name, schema::digest(raw)),
                schema::extent(e),
                "unsupported_ber_field",
            );
        }
        Value::Data => {
            r.add(
                "observed_dataset_entries",
                Json::int(e.children.len()),
                schema::extent(e),
                "sequence_count",
            )?;
            Json::array(
                e.children
                    .iter()
                    .map(|child| {
                        ber::mms_data_at(child, body, l, HEADER_LEN, &|e| {
                            schema::data_kind(e, body)
                                .is_none()
                                .then(|| schema::data_summary(e, body))
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
            )
        }
        Value::Asdus(_) => unreachable!("ASDU lists handled by decode"),
    };
    r.add(name, value, schema::extent(e), basis)
}
