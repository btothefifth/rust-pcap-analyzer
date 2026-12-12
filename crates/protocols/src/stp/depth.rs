//! Spanning-tree BPDU depth: configuration, RSTP and MSTP fields.
use super::{Bpdu, Message, Value};
use crate::depth::model::{hex, Limits, Report, Status};
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, Error, Result};

pub fn decode(bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
    let message = Message::read(bytes.data())?;
    let mut r = Report::new("stp", bytes, l)?;
    if message.count > l.elements {
        return Err(Error::limit("mstp_instances"));
    }
    message.fields(|name, field, range| match field {
        Value::Unsigned(value) => r.u(name, value.into(), range),
        Value::InstanceCount(value) => r.add(
            name,
            value.to_string().into(),
            range,
            "derived_from_version3_length",
        ),
        Value::Flag(set) => r.flag(name, set, range),
        Value::Timer(_, ticks) => r.add(
            name,
            Json::object([("ticks", ticks.into()), ("ticks_per_second", "256".into())]),
            range,
            "bpdu_fixed_point_timer",
        ),
        Value::Bridge(id) => r.add(name, hex(id), range, "advertised_bridge_id"),
        Value::Name(value) => r.add(name, hex(value), range, "configuration_name_bytes"),
        Value::Digest(value) => r.add(
            name,
            hex(value),
            range,
            "advertised_configuration_digest_not_verified",
        ),
    })?;
    let Some(kind) = message.kind else {
        r.note(Status::Unsupported, "bpdu_version_type", 2, bytes.len())?;
        return Ok(r);
    };
    for (i, (range, value)) in message.instances().enumerate() {
        r.add(
            format!("msti[{i}]"),
            value,
            range,
            "mst_instance_advertisement",
        )?;
    }
    for (code, range) in message.issues() {
        r.note(Status::Ambiguous, code, range.start, range.end)?;
    }
    let end = message.bytes.len();
    if end < bytes.len() {
        r.note(Status::Unsupported, "trailing_bpdu_bytes", end, bytes.len())?;
    }
    if kind != Bpdu::TopologyChange {
        r.note(
            Status::Unsupported,
            "physical_topology_and_port_role_outcome_not_established",
            0,
            end,
        )?;
    }
    Ok(r)
}
