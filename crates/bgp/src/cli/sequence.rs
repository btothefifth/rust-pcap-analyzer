//! `bgp chronology STORE …` and `bgp window STORE …`: export the evidence
//! sequence of one or more PCBMRT02 stores, whole or within a window.
use super::stream::{new_file, publish_link, validate_storage, write_json, MAX_EXPORT_BYTES};
use super::{parse_peer_relationship, parse_session_context, Flags};
use crate::budget::Profile;
use pcap_evidence_core::depth::Limits;
use pcap_evidence_core::{Error, Result};
use std::{
    fs,
    io::{BufWriter, Write},
    path::PathBuf,
};

pub(super) fn run(v: &[String], usage: fn() -> Error) -> Result<()> {
    use crate::persisted::evidence::{
        AsnRole, AsnSelector, ClockScope, ComparisonFields, EvidenceLimits, TimeBasis, WindowQuery,
    };
    let mut paths = vec![PathBuf::from(v.get(2).ok_or_else(usage)?)];
    let mut workspace = None;
    let mut stream = Profile::default().stream;
    let mut evidence = EvidenceLimits {
        output_bytes: 64 * 1024 * 1024,
        evidence_layout: crate::store::mrt_blob::EvidenceLayout::SharedV3,
        ..EvidenceLimits::default()
    };
    let mut relationship = None;
    let mut session_context = Default::default();
    // Per-record decoder field budget (`Limits::fields`). The default keeps
    // `Limits::default()`; an explicit value may raise it up to the
    // whole-batch import profile's 65,536, never beyond.
    let mut record_fields = Limits::default().fields;
    let mut asn = None;
    let mut role = None;
    let mut basis = None;
    let mut scope = None;
    let mut source_scope = None;
    let mut start = None;
    let mut end = None;
    let mut flags = Flags::after(v, 3, usage).repeatable("--with-store");
    while let Some((flag, value)) = flags.next()? {
        match flag.as_str() {
            "--workspace" => workspace = Some(PathBuf::from(value)),
            "--with-store" => {
                if paths.len() >= evidence.checkpoints {
                    return Err(Error::limit("bgp_evidence_checkpoints"));
                }
                paths.push(PathBuf::from(value));
            }
            "--peer-relationship" => relationship = Some(parse_peer_relationship(&value, usage)?),
            "--session-context" => session_context = parse_session_context(&value, usage)?,
            "--comparison-fields" => {
                evidence.comparison_fields = match value.as_str() {
                    "legacy-v1" => ComparisonFields::Legacy,
                    "per-field-v2" => ComparisonFields::PerFieldV2,
                    _ => return Err(usage()),
                }
            }
            "--evidence-format" => {
                evidence.evidence_layout = match value.as_str() {
                    "legacy-v2" => crate::store::mrt_blob::EvidenceLayout::LegacyV2,
                    "shared-v3" => crate::store::mrt_blob::EvidenceLayout::SharedV3,
                    _ => return Err(usage()),
                }
            }
            "--max-source-bytes" => stream.source_bytes = value.parse().map_err(|_| usage())?,
            "--max-store-bytes" => stream.store_bytes = value.parse().map_err(|_| usage())?,
            "--max-record-bytes" => stream.record_bytes = value.parse().map_err(|_| usage())?,
            "--max-records" => stream.records = value.parse().map_err(|_| usage())?,
            "--max-rows" => {
                evidence.rows = value.parse().map_err(|_| usage())?;
                if !(1..=100_000_000).contains(&evidence.rows) {
                    return Err(usage());
                }
            }
            "--max-work" => stream.work = value.parse().map_err(|_| usage())?,
            "--max-record-fields" => {
                record_fields = value.parse().map_err(|_| usage())?;
                if !(1..=crate::budget::STATE_FIELDS).contains(&record_fields) {
                    return Err(usage());
                }
            }
            "--max-output-bytes" => {
                stream.output_bytes = value.parse().map_err(|_| usage())?;
                evidence.output_bytes =
                    usize::try_from(stream.output_bytes).map_err(|_| usage())?;
            }
            "--asn" => asn = Some(value.parse::<u32>().map_err(|_| usage())?),
            "--asn-role" => {
                role = Some(match value.as_str() {
                    "origin" => AsnRole::Origin,
                    "path-member" => AsnRole::PathMember,
                    _ => return Err(usage()),
                })
            }
            "--time-basis" => {
                basis = Some(match value.as_str() {
                    "mrt-record" => TimeBasis::MrtRecordTime,
                    "rib-originated" => TimeBasis::RibOriginatedTime,
                    "observation" => TimeBasis::ObservationTime,
                    _ => return Err(usage()),
                })
            }
            "--clock-scope" => scope = Some(value),
            "--clock-source" => source_scope = Some(value),
            "--start-ns" => start = Some(value.parse::<i128>().map_err(|_| usage())?),
            "--end-ns" => end = Some(value.parse::<i128>().map_err(|_| usage())?),
            _ => return Err(usage()),
        }
    }
    validate_storage(&stream, usage)?;
    evidence.source_bytes = stream.source_bytes;
    evidence.store_bytes = stream.store_bytes;
    evidence.work = stream.work;
    if evidence.output_bytes == 0 || evidence.output_bytes as u64 > MAX_EXPORT_BYTES {
        return Err(usage());
    }
    let selector = if v[1] == "window" {
        let clock_scope = match (scope, source_scope) {
            (Some(value), None) if !value.trim().is_empty() => {
                if value == crate::persisted::evidence::ALL_SOURCE_CLOCKS {
                    ClockScope::AllSourceClocks
                } else {
                    ClockScope::Source(value)
                }
            }
            (None, Some(value)) if !value.trim().is_empty() => ClockScope::Source(value),
            _ => return Err(usage()),
        };
        let start_ns = start.ok_or_else(usage)?;
        let end_ns = end.ok_or_else(usage)?;
        if start_ns >= end_ns {
            return Err(usage());
        }
        Some(WindowQuery {
            asn: Some(AsnSelector {
                asn: asn.ok_or_else(usage)?,
                role: role.ok_or_else(usage)?,
            }),
            time_basis: basis.ok_or_else(usage)?,
            clock_scope,
            start_ns,
            end_ns,
        })
    } else {
        if asn.is_some()
            || role.is_some()
            || basis.is_some()
            || scope.is_some()
            || source_scope.is_some()
            || start.is_some()
            || end.is_some()
        {
            return Err(usage());
        }
        None
    };
    let workspace = workspace.ok_or_else(usage)?;
    fs::create_dir(&workspace)?;
    let mut output = BufWriter::with_capacity(
        256 * 1024,
        new_file(&workspace.join("evidence.ndjson.partial"))?,
    );
    let limits = Limits {
        input_bytes: stream.record_bytes,
        fields: record_fields,
        active: stream.sessions,
        ..Limits::default()
    };
    let manifest = crate::persisted::evidence::export_sequence(
        &paths,
        &stream,
        &limits,
        &evidence,
        &crate::store::mrt_blob::MrtReplayOptions {
            peer_relationship: relationship,
            session_context,
            evidence_layout: evidence.evidence_layout,
        },
        selector.as_ref(),
        &mut output,
    )?;
    output.flush()?;
    output.get_ref().sync_all()?;
    write_json(
        &workspace.join("sequence.json.partial"),
        manifest.sequence.json(),
    )?;
    write_json(&workspace.join("manifest.json.partial"), manifest.json())?;
    publish_link(&workspace, "evidence.ndjson")?;
    publish_link(&workspace, "sequence.json")?;
    publish_link(&workspace, "manifest.json")?;
    Ok(())
}
