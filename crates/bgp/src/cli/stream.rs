//! Files and admission shared by the PCBMRT02 stream commands.
use crate::store::mrt_stream::MrtStreamLimits;
use pcap_evidence_core::publish::Staged;
use pcap_evidence_core::{json::Json, Error, Result};
use std::path::Path;

/// Stage files for a new stream workspace. The file staged last is the commit
/// marker. Partial files are never removed: after publication they share
/// storage with the published names, and after a failure they remain as
/// evidence of how far the command got.
pub(super) fn stage(workspace: &Path) -> Result<Staged> {
    Ok(Staged::new(workspace)?.keep_partials())
}

pub(super) fn write_json(staged: &mut Staged, name: &str, value: Json) -> Result<()> {
    staged.write(name, value.encode_bounded_line(1024 * 1024)?.as_bytes())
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
