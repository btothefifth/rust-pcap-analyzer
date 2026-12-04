//! The `pcap-evidence.bgp.adj-rib-in-candidate.v1` document of a native
//! Adj-RIB-In, as a tree and as a borrowed stream with the same bytes.
use crate::render::claims;
use crate::rib::adj_rib_in::{AdjRibIn, RibScope, VersionDisposition, SCHEMA};
use crate::rib::legacy::candidate_state::Prefix;
use crate::store::mrt_blob::output::Projection;
use pcap_evidence_core::{json::Json, Result};

// Stream the typed RIB directly. In particular, versions/attributes/witnesses
// are borrowed rather than collected into a potentially amplified JSON tree.
pub(crate) fn project_rib(
    rib: &AdjRibIn,
    session: Option<&str>,
    out: &mut Projection<'_>,
) -> Result<()> {
    macro_rules! text {
        ($key:literal, $value:expr, $first:expr) => {{
            out.field($key, $first)?;
            out.text($value)?;
        }};
    }
    macro_rules! value {
        ($key:literal, $value:expr, $first:expr) => {{
            out.field($key, $first)?;
            out.value($value)?;
        }};
    }
    let own = |scope: &RibScope| session.is_none_or(|session| scope.session == session);
    out.raw("{")?;
    text!("schema", SCHEMA, true);
    out.claims(&claims::ADJ_RIB_IN)?;
    out.field("end_of_rib", false)?;
    out.raw("[")?;
    for (index, marker) in rib
        .eors()
        .iter()
        .filter(|marker| own(&marker.scope))
        .enumerate()
    {
        if index != 0 {
            out.raw(",")?;
        }
        out.raw("{")?;
        text!("partition_id", &marker.scope.source.partition_id, true);
        text!("session", &marker.scope.session, false);
        text!("generation", &marker.scope.generation.to_string(), false);
        value!(
            "direction",
            marker.scope.direction.map_or(Json::Null, Json::from),
            false
        );
        value!("afi", marker.family.afi.into(), false);
        value!("safi", marker.family.safi.into(), false);
        text!("record_id", &marker.record_id, false);
        out.raw("}")?;
    }
    out.raw("]")?;
    out.field("entries", false)?;
    out.raw("[")?;
    for (index, entry) in rib
        .entries()
        .values()
        .filter(|entry| own(&entry.key.scope))
        .enumerate()
    {
        if index != 0 {
            out.raw(",")?;
        }
        out.raw("{")?;
        text!("source_id", &entry.key.scope.source.source_id, true);
        text!("partition_id", &entry.key.scope.source.partition_id, false);
        text!("session", &entry.key.scope.session, false);
        text!("generation", &entry.key.scope.generation.to_string(), false);
        value!(
            "direction",
            entry.key.scope.direction.map_or(Json::Null, Json::from),
            false
        );
        out.field("peer", false)?;
        if let Some(peer) = &entry.key.scope.peer {
            out.text(peer)?;
        } else {
            out.raw("null")?;
        }
        out.field("prefix", false)?;
        project_prefix(&entry.key.prefix, out)?;
        value!(
            "path_id",
            crate::model::path_id::key_json(entry.key.path_id),
            false
        );
        text!("status", entry.status.coarse_name(), false);
        text!("last_witness", &entry.last_witness, false);
        out.field("versions", false)?;
        out.raw("[")?;
        for (index, version) in entry.versions.iter().enumerate() {
            if index != 0 {
                out.raw(",")?;
            }
            out.raw("{")?;
            out.field("attributes", true)?;
            out.value_ref(&version.attributes)?;
            text!("attribute_identity", &version.attribute_identity, false);
            text!("disposition", version_status(version.disposition), false);
            out.field("witnesses", false)?;
            out.raw("[")?;
            for (index, witness) in version.witnesses.iter().enumerate() {
                if index != 0 {
                    out.raw(",")?;
                }
                out.text(witness)?;
            }
            out.raw("]}")?;
        }
        out.raw("]}")?;
    }
    out.raw("]")?;
    out.field("gaps", false)?;
    out.raw("[")?;
    for (index, (scope, record)) in rib
        .gaps()
        .iter()
        .filter(|(scope, _)| own(scope))
        .enumerate()
    {
        if index != 0 {
            out.raw(",")?;
        }
        out.raw("{")?;
        text!("partition_id", &scope.source.partition_id, true);
        text!("session", &scope.session, false);
        text!("generation", &scope.generation.to_string(), false);
        text!("record_id", record, false);
        out.raw("}")?;
    }
    out.raw("]")?;
    out.field("rejected_records", false)?;
    out.raw("[")?;
    for (index, item) in rib
        .rejections()
        .iter()
        .filter(|item| own(&item.key.scope))
        .enumerate()
    {
        if index != 0 {
            out.raw(",")?;
        }
        out.raw("{")?;
        text!("partition_id", &item.key.scope.source.partition_id, true);
        text!("session", &item.key.scope.session, false);
        text!("generation", &item.key.scope.generation.to_string(), false);
        out.field("prefix", false)?;
        project_prefix(&item.key.prefix, out)?;
        text!("record_id", &item.record_id, false);
        text!("reason", &item.reason, false);
        out.raw("}")?;
    }
    out.raw("]}")
}

fn project_prefix(prefix: &Prefix<String>, out: &mut Projection<'_>) -> Result<()> {
    out.raw("{")?;
    out.field("afi", true)?;
    out.value(prefix.afi.into())?;
    out.field("safi", false)?;
    out.value(prefix.safi.into())?;
    out.field("length", false)?;
    out.value(prefix.length.into())?;
    out.field("address", false)?;
    out.text(&prefix.address)?;
    out.raw("}")
}

fn version_status(status: VersionDisposition) -> &'static str {
    match status {
        VersionDisposition::Current => "current",
        VersionDisposition::Replaced => "replaced",
        VersionDisposition::Withdrawn => "withdrawn",
        VersionDisposition::Superseded => "superseded",
        VersionDisposition::Conflicting => "conflicting",
    }
}

/// The Adj-RIB-In document as a tree, optionally limited to one session.
pub(crate) fn rib_json(rib: &AdjRibIn, session: Option<&str>) -> Json {
    claims::object!([
        ("schema", SCHEMA.into()),
        ..claims::ADJ_RIB_IN,
        (
            "end_of_rib",
            Json::array(
                rib.eors()
                    .iter()
                    .filter(|marker| session.is_none_or(|session| marker.scope.session == session))
                    .map(|marker| {
                        Json::object([
                            (
                                "partition_id",
                                marker.scope.source.partition_id.clone().into(),
                            ),
                            ("session", marker.scope.session.clone().into()),
                            ("generation", marker.scope.generation.to_string().into()),
                            (
                                "direction",
                                marker.scope.direction.map_or(Json::Null, Json::from),
                            ),
                            ("afi", marker.family.afi.into()),
                            ("safi", marker.family.safi.into()),
                            ("record_id", marker.record_id.clone().into()),
                        ])
                    }),
            ),
        ),
        (
            "entries",
            Json::array(
                rib.entries()
                    .values()
                    .filter(|entry| {
                        session.is_none_or(|session| entry.key.scope.session == session)
                    })
                    .map(|entry| {
                        Json::object([
                            ("source_id", entry.key.scope.source.source_id.clone().into()),
                            (
                                "partition_id",
                                entry.key.scope.source.partition_id.clone().into(),
                            ),
                            ("session", entry.key.scope.session.clone().into()),
                            ("generation", entry.key.scope.generation.to_string().into()),
                            (
                                "direction",
                                entry.key.scope.direction.map_or(Json::Null, Json::from),
                            ),
                            (
                                "peer",
                                entry.key.scope.peer.clone().map_or(Json::Null, Json::from),
                            ),
                            ("prefix", entry.key.prefix.json()),
                            (
                                "path_id",
                                crate::model::path_id::key_json(entry.key.path_id),
                            ),
                            ("status", entry.status.coarse_name().into()),
                            ("last_witness", entry.last_witness.clone().into()),
                            (
                                "versions",
                                Json::array(entry.versions.iter().map(|version| {
                                    Json::object([
                                        ("attributes", version.attributes.clone()),
                                        (
                                            "attribute_identity",
                                            version.attribute_identity.clone().into(),
                                        ),
                                        ("disposition", version_status(version.disposition).into()),
                                        (
                                            "witnesses",
                                            Json::array(
                                                version.witnesses.iter().cloned().map(Json::from),
                                            ),
                                        ),
                                    ])
                                })),
                            ),
                        ])
                    }),
            ),
        ),
        (
            "gaps",
            Json::array(
                rib.gaps()
                    .iter()
                    .filter(|(scope, _)| session.is_none_or(|session| scope.session == session))
                    .map(|(scope, record)| {
                        Json::object([
                            ("partition_id", scope.source.partition_id.clone().into()),
                            ("session", scope.session.clone().into()),
                            ("generation", scope.generation.to_string().into()),
                            ("record_id", record.clone().into()),
                        ])
                    }),
            ),
        ),
        (
            "rejected_records",
            Json::array(
                rib.rejections()
                    .iter()
                    .filter(|item| session.is_none_or(|session| item.key.scope.session == session))
                    .map(|item| {
                        Json::object([
                            (
                                "partition_id",
                                item.key.scope.source.partition_id.clone().into(),
                            ),
                            ("session", item.key.scope.session.clone().into()),
                            ("generation", item.key.scope.generation.to_string().into()),
                            ("prefix", item.key.prefix.json()),
                            ("record_id", item.record_id.clone().into()),
                            ("reason", item.reason.clone().into()),
                        ])
                    }),
            ),
        ),
    ])
}
