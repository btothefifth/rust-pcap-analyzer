//! Spanning-tree BPDU depth: configuration, RSTP and MSTP fields.
use super::Bpdu;
use crate::depth::model::*;
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, Error, Result};

pub fn decode(bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
    let b = bytes.data();
    need(b, 4, "bpdu")?;
    if be16(b, 0)? != 0 {
        return Err(bad("stp_protocol", 0, "nonzero protocol identifier"));
    }
    let (version, ty) = (b[2], b[3]);
    let mut r = Report::new("stp", bytes, l)?;
    r.u("version", u64::from(version), 2..3)?;
    r.u("bpdu_type", u64::from(ty), 3..4)?;
    let kind = match Bpdu::classify(version, ty) {
        Some(Bpdu::TopologyChange) => return Ok(r),
        Some(kind) => kind,
        None => {
            r.note(Status::Unsupported, "bpdu_version_type", 2, b.len())?;
            return Ok(r);
        }
    };
    need(b, Bpdu::Configuration.fixed_len(), "configuration_bpdu")?;
    r.u("flags", u64::from(b[4]), 4..5)?;
    r.add("root_id", hex(&b[5..13]), 5..13, "advertised_bridge_id")?;
    r.u("root_path_cost", u64::from(be32(b, 13)?), 13..17)?;
    r.add("bridge_id", hex(&b[17..25]), 17..25, "advertised_bridge_id")?;
    r.u("port_id", u64::from(be16(b, 25)?), 25..27)?;
    for (name, p) in [
        ("message_age", 27),
        ("max_age", 29),
        ("hello_time", 31),
        ("forward_delay", 33),
    ] {
        r.add(
            name,
            Json::object([
                ("ticks", be16(b, p)?.into()),
                ("ticks_per_second", "256".into()),
            ]),
            p..p + 2,
            "bpdu_fixed_point_timer",
        )?;
    }
    if be16(b, 27)? > be16(b, 29)? {
        r.note(Status::Ambiguous, "message_age_exceeds_max_age", 27, 31)?;
    }
    if kind != Bpdu::Configuration {
        need(b, Bpdu::Rapid.fixed_len(), "rstp_version1_length")?;
        if b[35] != 0 {
            return Err(bad("rstp_length", 35, "version1 length must be zero"));
        }
    }
    if kind == Bpdu::MultipleInstance {
        need(b, kind.fixed_len(), "mstp_fixed")?;
        let len = usize::from(be16(b, 36)?);
        if len < 64 || (len - 64) % 16 != 0 {
            return Err(bad("mstp_length", 36, "MSTI record alignment"));
        }
        let end = 38 + len;
        need(b, end, "mstp_records")?;
        let count = (len - 64) / 16;
        if count > l.elements {
            return Err(Error::limit("mstp_instances"));
        }
        r.u("mst_configuration_format", u64::from(b[38]), 38..39)?;
        r.add(
            "mst_configuration_name",
            hex(&b[39..71]),
            39..71,
            "configuration_name_bytes",
        )?;
        r.u("mst_revision", u64::from(be16(b, 71)?), 71..73)?;
        r.add(
            "mst_digest",
            hex(&b[73..89]),
            73..89,
            "advertised_configuration_digest_not_verified",
        )?;
        r.u(
            "cist_internal_root_path_cost",
            u64::from(be32(b, 89)?),
            89..93,
        )?;
        r.add("cist_bridge_id", hex(&b[93..101]), 93..101, "bridge_id")?;
        r.u("remaining_hops", u64::from(b[101]), 101..102)?;
        for i in 0..count {
            let p = 102 + i * 16;
            r.add(
                format!("msti[{i}]"),
                Json::object([
                    ("flags", b[p].into()),
                    ("regional_root_id", hex(&b[p + 1..p + 9])),
                    (
                        "internal_root_path_cost",
                        be32(b, p + 9)?.to_string().into(),
                    ),
                    ("bridge_priority", b[p + 13].into()),
                    ("port_priority", b[p + 14].into()),
                    ("remaining_hops", b[p + 15].into()),
                ]),
                p..p + 16,
                "mst_instance_advertisement",
            )?;
        }
    }
    r.note(
        Status::Unsupported,
        "physical_topology_and_port_role_outcome_not_established",
        0,
        b.len(),
    )?;
    Ok(r)
}
