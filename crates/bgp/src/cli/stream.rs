//! Files and admission shared by the PCBMRT02 stream commands.
use crate::store::mrt_stream::MrtStreamLimits;
use pcap_evidence_core::{json::Json, Error, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::Path,
};

pub(super) fn new_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

pub(super) fn write_json(path: &Path, value: Json) -> Result<()> {
    let mut file = new_file(path)?;
    file.write_all(value.encode_bounded_line(1024 * 1024)?.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn publish_link(workspace: &Path, name: &str) -> Result<()> {
    // Retain both links monotonically. They share storage, and publication
    // never deletes a pathname or turns a completed manifest into an unlink
    // error. Inspection/retirement remains an explicit workspace-owner action.
    let partial = workspace.join(format!("{name}.partial"));
    fs::hard_link(&partial, workspace.join(name))?;
    Ok(())
}

/// The largest `--max-output-bytes` an export admits. Exports are written as they
/// are produced, so this bounds disk use, not memory.
pub(super) const MAX_EXPORT_BYTES: u64 = 16 * 1024 * 1024 * 1024;

pub(super) fn validate_storage(limits: &MrtStreamLimits, usage: fn() -> Error) -> Result<()> {
    limits.validate()?;
    // Explicit admission for this command family, including input/store and
    // bounded export coexistence. This is not a filesystem quota.
    if limits.source_bytes == 0
        || limits.source_bytes > 8 * 1024 * 1024 * 1024
        || limits.store_bytes == 0
        || limits.store_bytes > 16 * 1024 * 1024 * 1024
        || limits.records == 0
        || limits.records > 10_000_000
        || limits.record_bytes == 0
        || limits.record_bytes > 16 * 1024 * 1024
        || limits.work == 0
        || limits.work > 1024 * 1024 * 1024 * 1024
        || limits.output_bytes == 0
        || limits.output_bytes > MAX_EXPORT_BYTES
    {
        return Err(usage());
    }
    Ok(())
}
