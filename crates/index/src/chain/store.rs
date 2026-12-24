//! Immutable local cursor generations. The hard link of generation N+1 is
//! the compare-and-swap. Readers can find the last generation in O(log N)
//! file probes and never depend on an advisory "latest" file.
use super::cursor::{Key, Store, MAX_RECORD_BYTES};
use super::{bad, Digest};
use crate::{build::create_durable, Error, ErrorCode, Result};
use pcap_evidence_core::{hex, publish, sha256};
use std::path::{Path, PathBuf};

pub struct Local {
    dir: PathBuf,
    generation: Option<u64>,
}
#[derive(Clone, Eq, PartialEq)]
pub struct Token(u64, Digest);

impl Local {
    pub(super) fn new(root: &Path, point: &str, epoch: Digest) -> Result<Self> {
        let dir = root
            .join("chains")
            .join(hex::encode(&sha256::digest(point.as_bytes())))
            .join(hex::encode(&epoch));
        Ok(Self {
            dir,
            generation: None,
        })
    }

    /// An immutable past cursor. Nothing can be committed through it.
    pub(super) fn at(&self, sequence: u64) -> Self {
        Self {
            dir: self.dir.clone(),
            generation: Some(sequence),
        }
    }

    fn slot(&self, n: u64) -> PathBuf {
        self.dir.join(format!("cursor-{n:020}"))
    }

    fn object(&self, key: Key) -> PathBuf {
        self.dir.join(match key {
            Key::Page(r, p) => format!("r{r}-page-{p}"),
            Key::Revision(r, digest) => format!("r{r}-base-{}", hex::encode(&digest)),
            Key::End(r) => format!("r{r}-end"),
        })
    }

    fn last(&self) -> Result<u64> {
        let (mut left, mut right) = (0, 1u64);
        while self.slot(right).try_exists()? {
            left = right;
            right = right
                .checked_mul(2)
                .ok_or_else(|| Error::limit("cursor_generations"))?;
        }
        while right - left > 1 {
            let mid = left + (right - left) / 2;
            if self.slot(mid).try_exists()? {
                left = mid;
            } else {
                right = mid;
            }
        }
        Ok(left)
    }
}

fn link(path: &Path, bytes: &[u8]) -> Result<bool> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(Error::limit("chain_record"));
    }
    match publish::write_new(path, bytes) {
        Ok(_) => Ok(true),
        Err(e) if e.code == ErrorCode::OutputExists => Ok(false),
        Err(e) => Err(e),
    }
}

impl Store for Local {
    type Token = Token;
    fn read_cursor(&self) -> Result<Option<(Token, Vec<u8>)>> {
        let n = match self.generation {
            Some(n) => n,
            None => self.last()?,
        };
        if n == 0 {
            return Ok(None);
        }
        let bytes = publish::read_bounded(&self.slot(n), MAX_RECORD_BYTES)?;
        Ok(Some((Token(n, sha256::digest(&bytes)), bytes)))
    }
    fn compare_and_swap(&self, expected: Option<&Token>, bytes: &[u8]) -> Result<bool> {
        if self.generation.is_some() {
            return Err(bad("cursor_fixed"));
        }
        create_durable(&self.dir)?;
        let next = match expected {
            None => 1,
            Some(Token(n, hash)) => {
                let old = publish::read_bounded(&self.slot(*n), MAX_RECORD_BYTES)?;
                if sha256::digest(&old) != *hash {
                    return Err(bad("cursor_changed"));
                }
                n.checked_add(1)
                    .ok_or_else(|| Error::limit("cursor_generations"))?
            }
        };
        link(&self.slot(next), bytes)
    }
    fn read(&self, key: Key) -> Result<Vec<u8>> {
        publish::read_bounded(&self.object(key), MAX_RECORD_BYTES)
    }
    fn create(&self, key: Key, bytes: &[u8]) -> Result<()> {
        create_durable(&self.dir)?;
        if !link(&self.object(key), bytes)? {
            if self.read(key)? != bytes {
                return Err(bad("history_conflict"));
            }
            publish::sync_directory(&self.dir)?;
        }
        Ok(())
    }
}
