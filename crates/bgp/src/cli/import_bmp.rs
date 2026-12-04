//! `bgp import-bmp BMP --workspace NEW_DIR --source-id ID --checkpoint ID
//! [--peer-relationship R] [--max-bmp-bytes N] [--max-journal-bytes N]`:
//! seal a BMP source into `NEW_DIR/bgp.bmp` with `NEW_DIR/receipt.json`.
use super::{parse_peer_relationship, Flags};
use crate::budget::Profile;
use crate::import::bmp::container::BmpSource;
use crate::store::bmp_blob::{self, BmpReplayOptions};
use pcap_evidence_core::json::Json;
use pcap_evidence_core::{Error, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

pub(super) fn run(v: &[String], usage: fn() -> Error) -> Result<()> {
    if v.len() < 9 {
        return Err(usage());
    }
    let input = PathBuf::from(&v[2]);
    let mut workspace = None;
    let mut source_id = None;
    let mut checkpoint = None;
    let mut peer_relationship = None;
    let mut max_bmp = 8 * 1024 * 1024;
    let mut max_store = 128 * 1024 * 1024;
    let mut flags = Flags::after(v, 3, usage);
    while let Some((flag, value)) = flags.next()? {
        match flag.as_str() {
            "--workspace" => workspace = Some(PathBuf::from(value)),
            "--source-id" => source_id = Some(value),
            "--checkpoint" => checkpoint = Some(value),
            "--peer-relationship" => {
                peer_relationship = Some(parse_peer_relationship(&value, usage)?)
            }
            "--max-bmp-bytes" => max_bmp = value.parse().map_err(|_| usage())?,
            "--max-journal-bytes" => max_store = value.parse().map_err(|_| usage())?,
            _ => return Err(usage()),
        }
    }
    let workspace = workspace.ok_or_else(usage)?;
    let source = BmpSource {
        source_id: source_id.ok_or_else(usage)?,
        checkpoint_id: checkpoint.ok_or_else(usage)?,
    };
    let profile = Profile::for_source(max_bmp).ok_or_else(usage)?;
    let (bmp_limits, limits) = (profile.bmp()?, profile.state()?);
    let bytes = bmp_blob::read_source(&input, max_bmp)?;
    let prepared = bmp_blob::prepare(
        &bytes,
        source,
        max_store,
        bmp_limits,
        limits.clone(),
        BmpReplayOptions { peer_relationship },
    )?;
    fs::create_dir(&workspace)?;
    let partial = workspace.join("bgp.bmp.partial");
    let archive = prepared.write_new(&partial)?;
    let receipt = Json::object([
        ("schema", "pcap-evidence.bgp.bmp-import-receipt.v1".into()),
        ("store", archive.receipt.json()),
        ("source_authenticated", false.into()),
        ("endpoint_state_claimed", false.into()),
    ])
    .encode_bounded(limits.output_bytes)?;
    let receipt_partial = workspace.join("receipt.json.partial");
    let mut receipt_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&receipt_partial)?;
    receipt_file.write_all(receipt.as_bytes())?;
    receipt_file.sync_all()?;
    fs::hard_link(&partial, workspace.join("bgp.bmp"))?;
    fs::remove_file(partial)?;
    fs::hard_link(&receipt_partial, workspace.join("receipt.json"))?;
    fs::remove_file(receipt_partial)?;
    Ok(())
}
