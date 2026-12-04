//! Publication of one `--output` file through [`core::publish`]: written to a
//! private temporary within the byte budget, synced, hard-linked to `<path>`
//! (never replacing it) and the directory synced. Nothing is left behind on a
//! failure before the link.
//!
//! [`core::publish`]: pcap_evidence_core::publish
use pcap_evidence_core::{publish::write_new_with, Result};
use std::io::Write;
use std::path::Path;

pub(super) fn publish(
    path: &Path,
    maximum: u64,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    write_new_with(path, maximum, write).map(drop)
}
