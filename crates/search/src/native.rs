//! Native projection storage for a trusted local filesystem on one host.
//! Immutable objects, mutable records, the read alias and disposable search
//! data use separate namespaces. Only the catalog can address staged indices.
mod documents;
mod generation;
#[cfg(test)]
mod tests;

use crate::{bad, hash, name, Digest, Documents, Limits};
use generation::Log;
use pcap_evidence_core::{publish, Error, ErrorCode, Result};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

/// Compare for equality only. Even replacing a value with identical bytes
/// changes its token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token(Digest);

/// Immutable keys use create/read. Versioned keys use current/swap.
pub trait ObjectSink {
    fn create(&self, key: &str, bytes: &[u8]) -> Result<()>;
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn current(&self, key: &str) -> Result<Option<(Token, Vec<u8>)>>;
    fn swap(&self, key: &str, expected: Option<&Token>, bytes: &[u8]) -> Result<()>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Alias {
    pub(crate) sequence: u64,
    pub(crate) manifest: Digest,
    pub(crate) indices: BTreeSet<Digest>,
    token: Token,
}

pub(crate) trait DocumentSink {
    fn stage(&self, id: Digest) -> Result<()>;
    fn bulk(&self, id: Digest, docs: &Documents) -> Result<Vec<Result<()>>>;
    fn refresh(&self, id: Digest) -> Result<()>;
    fn documents(&self, id: Digest) -> Result<Documents>;
    fn read_alias(&self) -> Result<Option<Alias>>;
    fn update_alias(
        &self,
        expected: Option<&Alias>,
        remove: &[Digest],
        add: &[Digest],
        next_manifest: Digest,
    ) -> Result<Alias>;
    fn indices(&self) -> Result<Vec<Digest>>;
    /// Offline collection requires stopped writers. The catalog also protects
    /// staging indices needed by committed but not yet visible members.
    fn remove_index(&self, id: Digest, grace_seconds: u64) -> Result<bool>;
}

#[derive(Clone)]
pub struct Native {
    root: PathBuf,
    limits: Limits,
    #[cfg(test)]
    fault: std::sync::Arc<std::sync::Mutex<Option<tests::Fault>>>,
}

fn sync(path: &Path) -> Result<()> {
    if !publish::sync_directory(path)? {
        return Err(bad("directory_sync_unavailable"));
    }
    Ok(())
}

fn check_key(key: &str) -> Result<()> {
    if key.len() > 4096
        || key.split('/').any(|s| {
            s.is_empty()
                || s.len() > 255
                || s.starts_with('.')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    {
        return Err(bad("object_key"));
    }
    Ok(())
}

// A competing writer may have created the directory but stopped before
// syncing the parent. Include that sync in every successful retry.
fn directory(path: &Path) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(e)
            if e.kind() == std::io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(path)?.is_dir() => {}
        Err(e) => return Err(e.into()),
    }
    sync(path.parent().ok_or_else(|| bad("native_parent"))?)
}

impl Native {
    pub fn open(root: &Path, limits: Limits) -> Result<Self> {
        fs::create_dir_all(root)?;
        let root = root.canonicalize()?;
        for ancestor in root.ancestors().skip(1) {
            sync(ancestor)?;
        }
        for folder in ["objects", "generations", "visibility", "indices"] {
            directory(&root.join(folder))?;
        }
        Ok(Self {
            root,
            limits,
            #[cfg(test)]
            fault: Default::default(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    fn record(&self, key: &str) -> Result<Log> {
        check_key(key)?;
        let id = hash(key.as_bytes());
        Ok(Log::new(
            self.root.join("generations").join(name(&id)),
            b"object",
            &id,
            self.limits.max_projection_bytes,
        ))
    }
}

impl ObjectSink for Native {
    fn create(&self, key: &str, bytes: &[u8]) -> Result<()> {
        check_key(key)?;
        if bytes.len() > self.limits.max_projection_bytes {
            return Err(Error::limit("projection_bytes"));
        }
        let mut dir = self.root.join("objects");
        let mut parts = key.split('/');
        let file = parts.next_back().ok_or_else(|| bad("object_key"))?;
        for part in parts {
            dir.push(part);
            directory(&dir)?;
        }
        match publish::write_new(&dir.join(file), bytes) {
            Ok(_) => Ok(()),
            Err(e) if e.code == ErrorCode::OutputExists => {
                if self.read(key)?.as_deref() != Some(bytes) {
                    return Err(crate::conflict("object_conflict"));
                }
                sync(&dir)
            }
            Err(e) => Err(e),
        }
    }

    fn read(&self, key: &str) -> Result<Option<Vec<u8>>> {
        check_key(key)?;
        let mut path = self.root.join("objects");
        let mut parts = key.split('/').peekable();
        while let Some(part) = parts.next() {
            path.push(part);
            let metadata = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            let valid = if parts.peek().is_none() {
                metadata.is_file()
            } else {
                metadata.is_dir()
            };
            if !valid {
                return Err(bad("object_entry"));
            }
        }
        Ok(Some(publish::read_bounded(
            &path,
            self.limits.max_projection_bytes,
        )?))
    }

    fn current(&self, key: &str) -> Result<Option<(Token, Vec<u8>)>> {
        let log = self.record(key)?;
        log.read(log.last()?)
    }

    fn swap(&self, key: &str, expected: Option<&Token>, bytes: &[u8]) -> Result<()> {
        let log = self.record(key)?;
        directory(&log.dir)?;
        let last = log.last()?;
        if log.read(last)?.as_ref().map(|(t, _)| t) != expected
            || log.append(last, bytes)?.is_none()
        {
            return Err(bad("generation_conflict"));
        }
        Ok(())
    }
}
