//! `bgp import-mrt-stream MRT --workspace NEW_DIR --source-id ID --checkpoint ID
//! [STREAM_LIMITS]`: write a PCBMRT02 record stream while parsing the source.
use super::stream::{new_file, publish_link, validate_storage, write_json};
use super::Flags;
use crate::budget::Profile;
use crate::import::mrt::container::MrtSource;
use pcap_evidence_core::{Error, Result};
use std::{
    fs::{self, File},
    io::{BufReader, BufWriter, Write},
    path::PathBuf,
};

pub(super) fn run(v: &[String], usage: fn() -> Error) -> Result<()> {
    let input = PathBuf::from(v.get(2).ok_or_else(usage)?);
    let mut workspace = None;
    let mut source_id = None;
    let mut checkpoint_id = None;
    let mut limits = Profile::default().stream;
    let mut flags = Flags::after(v, 3, usage);
    while let Some((flag, value)) = flags.next()? {
        match flag.as_str() {
            "--workspace" => workspace = Some(PathBuf::from(value)),
            "--source-id" => source_id = Some(value),
            "--checkpoint" => checkpoint_id = Some(value),
            "--max-source-bytes" => limits.source_bytes = value.parse().map_err(|_| usage())?,
            "--max-store-bytes" => limits.store_bytes = value.parse().map_err(|_| usage())?,
            "--max-record-bytes" => limits.record_bytes = value.parse().map_err(|_| usage())?,
            "--max-records" => limits.records = value.parse().map_err(|_| usage())?,
            "--max-work" => limits.work = value.parse().map_err(|_| usage())?,
            _ => return Err(usage()),
        }
    }
    validate_storage(&limits, usage)?;
    let source = MrtSource {
        source_id: source_id.ok_or_else(usage)?,
        checkpoint_id: checkpoint_id.ok_or_else(usage)?,
    };
    let workspace = workspace.ok_or_else(usage)?;
    let file = File::open(input)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > limits.source_bytes {
        return Err(Error::limit("mrt_stream_source"));
    }
    fs::create_dir(&workspace)?;
    let output = new_file(&workspace.join("bgp.mrt-stream.partial"))?;
    let mut output = BufWriter::new(output);
    let receipt = crate::store::mrt_stream::write_stream(
        &mut BufReader::new(file),
        &mut output,
        metadata.len(),
        source,
        &limits,
    )?;
    output.flush()?;
    output.get_ref().sync_all()?;
    write_json(&workspace.join("receipt.json.partial"), receipt.json())?;
    publish_link(&workspace, "bgp.mrt-stream")?;
    publish_link(&workspace, "receipt.json")?;
    Ok(())
}
