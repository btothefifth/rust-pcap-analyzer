//! No-clobber publication of one `--output` file: write `<path>.partial`
//! within a byte budget, sync it, hard-link it to `<path>` and remove the
//! partial. A failure before the link leaves the partial for inspection.
use pcap_evidence_core::{Error, ErrorCode, Result};
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

pub(super) fn publish(
    path: &Path,
    maximum: u64,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let partial = partial_path(path);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)?;
    let mut writer = Budgeted {
        inner: BufWriter::new(file),
        remaining: maximum,
    };
    write(&mut writer)?;
    writer.flush()?;
    writer.inner.get_ref().sync_all()?;
    fs::hard_link(&partial, path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            Error::new(
                ErrorCode::OutputExists,
                0,
                "bgp_output",
                "output already exists",
            )
        } else {
            Error::io(error)
        }
    })?;
    fs::remove_file(partial)?;
    Ok(())
}

fn partial_path(path: &Path) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(".partial");
    PathBuf::from(value)
}

/// Refuses any write that would take the output past `remaining` bytes.
struct Budgeted<W: Write> {
    inner: W,
    remaining: u64,
}

impl<W: Write> Write for Budgeted<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(std::io::Error::other("output byte budget exceeded"));
        }
        let written = self.inner.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
