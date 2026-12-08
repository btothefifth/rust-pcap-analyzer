//! `bgp import-bmp BMP --workspace NEW_DIR --source-id ID --checkpoint ID
//! [--peer-relationship R] [--max-bmp-bytes N] [--max-journal-bytes N]`:
//! seal a BMP source into `NEW_DIR/bgp.bmp` with `NEW_DIR/receipt.json`.
use super::{parse_peer_relationship, Flags};
use crate::budget::Profile;
use crate::import::bmp::container::BmpSource;
use crate::store::bmp_blob::{self, BmpReplayOptions};
use pcap_evidence_core::publish::Staged;
use pcap_evidence_core::{Error, Result};
use std::fs;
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
    // The receipt, staged last, is the workspace's commit marker.
    let mut staged = Staged::new(&workspace)?;
    let archive = prepared.write_new(&staged.reserve("bgp.bmp")?)?;
    let receipt =
        crate::render::import::bmp_import_receipt(&archive).encode_bounded(limits.output_bytes)?;
    staged.write("receipt.json", receipt.as_bytes())?;
    staged.publish()?;
    Ok(())
}
