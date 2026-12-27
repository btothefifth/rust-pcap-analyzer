//! Replay is a fresh snapshot over the selected packets. Admission uses
//! logical interfaces and epochs. Only the projection uses origin offsets.
pub mod input;
mod translate;
use crate::{bad, writer::Format, Digest, Limits};
use pcap_evidence::{
    engine::{analyze_observing, Replay, ReplayFrame},
    report,
};
use pcap_evidence_core::{hex, json::Json as J, sha256, Error, Result};
use std::{collections::BTreeMap, path::Path};

fn digest(bytes: &[u8]) -> String {
    hex::encode(&sha256::digest(bytes))
}

fn property<'a>(row: &'a J, key: &str) -> Result<&'a J> {
    if let J::Object(fields) = row {
        if let Some((_, v)) = fields.iter().find(|(k, _)| *k == key) {
            return Ok(v);
        }
    }
    Err(bad("replay_projection"))
}

/// A snapshot-bound export can only be replayed under the same snapshot.
/// A standalone export takes None. Use a trusted manifest and verify the
/// returned manifest digest when resolving a stored result.
pub fn replay_session(dir: &Path, snapshot: Option<Digest>, limits: &Limits) -> Result<J> {
    let input = input::read(dir, snapshot, limits)?;
    let scopes = input.scopes();
    let replay = input.replay(&scopes);
    let analysis = analyze_observing(
        &input.bytes,
        input.ports.config()?,
        Some(replay),
        |_, _, _, _| Ok(()),
    )?;
    if analysis.packets.len() != input.frames.len()
        || analysis
            .packets
            .iter()
            .zip(&input.frames)
            .any(|(p, f)| p.metadata.interface != f.physical)
    {
        return Err(bad("manifest_export_interface"));
    }
    let mut tree = report::bounded_analysis(&analysis, limits.max_document_bytes)?;
    let profile = digest(property(&tree, "config")?.encode().as_bytes());
    let engine = property(&tree, "implementation_version")?.clone();
    translate::project(&input, &analysis, &mut tree, limits)?;
    let mut scope = sha256::Sha256::new();
    let mut candidates = sha256::Sha256::new();
    for (i, f) in input.frames.iter().enumerate() {
        scope.update(&f.scope);
        scope.update(&f.replay.section.to_be_bytes());
        scope.update(&f.replay.interface.to_be_bytes());
        scope.update(&f.physical.to_be_bytes());
        if f.candidate {
            candidates.update(&(i as u64 + 1).to_be_bytes());
        }
    }
    let boundaries = J::array(input.boundaries.into_iter().map(|b| b.row));
    let ends = analysis.flows().iter().filter_map(|flow| {
        let end = flow.end?.as_str().into();
        Some(J::object([("flow", J::int(flow.id)), ("end", end)]))
    });
    let doc = J::object([
        ("schema", "pcap-evidence.session-replay.v1".into()),
        ("analysis_scope", "session_replay".into()),
        ("manifest_sha256", input.manifest.into()),
        ("engine_version", engine),
        ("format_revision", 1u32.into()),
        ("profile_sha256", profile.into()),
        ("scope_map_sha256", hex::encode(&scope.finalize()).into()),
        (
            "boundaries_sha256",
            digest(boundaries.encode().as_bytes()).into(),
        ),
        (
            "candidate_only_sha256",
            hex::encode(&candidates.finalize()).into(),
        ),
        ("applied_boundaries", boundaries),
        ("connection_ends", J::array(ends)),
        ("analysis", tree),
    ]);
    doc.encoded_len_bounded(limits.max_document_bytes)?;
    Ok(doc)
}
