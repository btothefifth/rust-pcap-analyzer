//! `bgp import-mrt MRT --workspace NEW_DIR --source-id ID --checkpoint ID
//! [--peer-relationship R] [--max-mrt-bytes N] [--max-journal-bytes N]`:
//! seal an MRT source into `NEW_DIR/bgp.mrt` with `NEW_DIR/receipt.json`.
use super::{parse_peer_relationship, Flags};
use crate::budget::{Profile, MAX_SOURCE_BYTES};
use crate::import::mrt::container::MrtSource;
use crate::store::mrt_blob::{self, MrtReplayOptions};
use crate::wire::PeerRelationship;
use pcap_evidence_core::json::Json;
use pcap_evidence_core::{Error, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

pub(super) fn run(v: &[String], usage: fn() -> Error) -> Result<()> {
    if v.len() < 9 || v[0] != "bgp" || v[1] != "import-mrt" {
        return Err(usage());
    }
    let input = PathBuf::from(&v[2]);
    let mut workspace = None;
    let mut source_id = None;
    let mut checkpoint_id = None;
    let mut peer_relationship = None;
    let mut max_mrt = MAX_SOURCE_BYTES as u64;
    let mut max_store = 128u64 * 1024 * 1024;
    let mut flags = Flags::after(v, 3, usage);
    while let Some((flag, value)) = flags.next()? {
        match flag.as_str() {
            "--workspace" => workspace = Some(PathBuf::from(value)),
            "--source-id" => source_id = Some(value),
            "--checkpoint" => checkpoint_id = Some(value),
            "--peer-relationship" => {
                peer_relationship = Some(parse_peer_relationship(&value, usage)?)
            }
            "--max-mrt-bytes" => max_mrt = value.parse().map_err(|_| usage())?,
            "--max-journal-bytes" => max_store = value.parse().map_err(|_| usage())?,
            _ => return Err(usage()),
        }
    }
    let workspace = workspace.ok_or_else(usage)?;
    let source_id = source_id.ok_or_else(usage)?;
    let checkpoint_id = checkpoint_id.ok_or_else(usage)?;
    let profile = Profile::for_source(max_mrt).ok_or_else(usage)?;
    let (mrt_limits, limits) = (profile.mrt()?, profile.state()?);
    if max_store < 128 {
        return Err(usage());
    }
    let bytes = mrt_blob::read_source(&input, max_mrt)?;
    let prepared = mrt_blob::prepare(
        &bytes,
        MrtSource {
            source_id,
            checkpoint_id,
        },
        max_store,
        mrt_limits,
        limits,
        MrtReplayOptions { peer_relationship },
    )?;
    fs::create_dir(&workspace)?;
    let partial = workspace.join("bgp.mrt.partial");
    let archive = prepared.write_new(&partial)?;
    let receipt = Json::object([
        ("schema", "pcap-evidence.bgp.mrt-import-receipt.v2".into()),
        ("store", archive.receipt.json()),
        (
            "collector_candidates",
            archive.candidates.len().to_string().into(),
        ),
        (
            "bgp4mp_route_candidates",
            archive.bgp4mp_candidates.len().to_string().into(),
        ),
        (
            "bgp4mp_events",
            archive.bgp4mp_events.len().to_string().into(),
        ),
        (
            "bgp4mp_peer_relationship",
            peer_relationship
                .map_or("unknown", PeerRelationship::as_str)
                .into(),
        ),
        (
            "bgp4mp_peer_relationship_basis",
            if peer_relationship.is_some() {
                "explicit_configuration"
            } else {
                "default_unknown"
            }
            .into(),
        ),
        (
            "unsupported_rib_entries",
            archive.unsupported_rib_entries.to_string().into(),
        ),
        ("source_authenticated", false.into()),
        ("endpoint_state_claimed", false.into()),
    ]);
    let receipt_partial = workspace.join("receipt.json.partial");
    let mut receipt_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&receipt_partial)?;
    receipt_file.write_all(receipt.encode_bounded(1024 * 1024)?.as_bytes())?;
    receipt_file.sync_all()?;
    fs::hard_link(&partial, workspace.join("bgp.mrt"))?;
    fs::remove_file(partial)?;
    fs::hard_link(&receipt_partial, workspace.join("receipt.json"))?;
    fs::remove_file(receipt_partial)?;
    Ok(())
}
