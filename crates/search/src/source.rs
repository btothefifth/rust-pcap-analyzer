//! Version-pinned local evidence. Registered files belong to the operator and
//! must remain immutable. Only the private registration records contain paths.
//! A migration registers an already copied file and switches the locator after
//! verifying its bytes. Older locations remain readable by pinned exports.
mod record;
#[cfg(test)]
mod tests;
mod transfer;

use crate::native::{Native, ObjectSink};
use crate::{bad, hash, name, Digest, Limits};
use pcap_evidence_core::{json::Json, Error, ErrorCode, Result};
use pcap_evidence_export::source::{Location, Store};
use pcap_evidence_index::{Built, IndexConfig, ObjectIdentity};
use record::{key, Version};
use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub bytes: u64,
    pub sha256: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checksum {
    pub kind: &'static str,
    pub value: String,
}

/// Store-supplied SHA-256 over the concatenation of the raw SHA-256 digests
/// of each original upload part, in order. The version binding always uses
/// the ordinary SHA-256 of the source bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompositeSha256 {
    pub part_lengths: Vec<u64>,
    pub sha256: Digest,
}

impl CompositeSha256 {
    const MAX_PARTS: usize = 10_000;

    fn validate(&self, total: u64) -> Result<()> {
        if !(1..=Self::MAX_PARTS).contains(&self.part_lengths.len())
            || self.part_lengths.contains(&0)
            || self
                .part_lengths
                .iter()
                .try_fold(0u64, |n, &part| n.checked_add(part))
                != Some(total)
        {
            return Err(Error::new(
                ErrorCode::SourceMismatch,
                0,
                "checksum_parts",
                "part lengths do not cover the source",
            ));
        }
        Ok(())
    }
}

/// Store supplies exact-version range reads and quarantine. A streaming
/// consumer must discard its staged output if the final check fails.
pub trait ObjectSource: Store {
    fn binding(&self, original: &ObjectIdentity) -> Result<Binding>;
    fn checksum(&self, original: &ObjectIdentity) -> Result<Checksum>;
    fn composite(&self, original: &ObjectIdentity) -> Result<Option<CompositeSha256>>;
    fn stream(&self, original: &ObjectIdentity, sink: &mut dyn Write) -> Result<Binding>;
}

pub struct Objects {
    db: Native,
    limits: Limits,
    /// The version read last and its file, until something is located again.
    open: Mutex<Option<(Location, Version, File)>>,
}

fn mismatch() -> Error {
    Error::new(
        ErrorCode::SourceMismatch,
        0,
        "object_version",
        "source length or digest differs from the version binding",
    )
}

impl Objects {
    pub fn open(root: &Path, limits: Limits) -> Result<Self> {
        // Individual source records are bounded independently of bulk data.
        let mut metadata = limits.clone();
        metadata.max_projection_bytes = limits.max_document_bytes.min(limits.max_projection_bytes);
        Ok(Self {
            db: Native::open(&root.join("sources"), metadata)?,
            limits,
            open: None.into(),
        })
    }

    fn last_read(&self) -> MutexGuard<'_, Option<(Location, Version, File)>> {
        // It is only taken or replaced as a whole, so a panic cannot leave half of it.
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Register without duplicating the capture. The version and capture-point
    /// declaration, including an absent declaration, are create-only.
    pub fn import(
        &self,
        original: &ObjectIdentity,
        path: &Path,
        capture_point: Option<&str>,
    ) -> Result<Binding> {
        self.import_with_composite(original, path, capture_point, None)
    }

    /// Verify an optional store checksum in the same pass as the full digest.
    pub fn import_with_composite(
        &self,
        original: &ObjectIdentity,
        path: &Path,
        capture_point: Option<&str>,
        composite: Option<&CompositeSha256>,
    ) -> Result<Binding> {
        self.import_expected(original, path, capture_point, composite, None)
    }

    pub(crate) fn import_expected(
        &self,
        original: &ObjectIdentity,
        path: &Path,
        capture_point: Option<&str>,
        composite: Option<&CompositeSha256>,
        expected: Option<Digest>,
    ) -> Result<Binding> {
        let id = key(original)?;
        if capture_point.is_some_and(|s| s.is_empty() || s.len() > 4096) {
            return Err(bad("capture_point"));
        }
        let version = self.inspect(original, id, path, capture_point, composite)?;
        if expected.is_some_and(|digest| digest != version.binding.sha256) {
            return Err(mismatch());
        }
        self.register(&version)?;
        Ok(version.binding)
    }

    /// Record a specific delete-marker version. Other versions of this key
    /// remain available. No operation ever resolves an unversioned key.
    pub fn delete_marker(&self, object: &ObjectIdentity) -> Result<()> {
        self.db
            .create(&format!("pins/{}", name(&key(object)?)), b"deleted")
    }

    fn original(&self, object: &ObjectIdentity) -> Result<Version> {
        let version = self.version(object)?;
        if version.original != key(object)? {
            return Err(bad("original_object"));
        }
        Ok(version)
    }

    pub(crate) fn registered(&self, original: &ObjectIdentity) -> Result<bool> {
        Ok(self
            .db
            .read(&format!("pins/{}", name(&key(original)?)))?
            .is_some())
    }

    pub fn binding(&self, original: &ObjectIdentity) -> Result<Binding> {
        Ok(self.original(original)?.binding)
    }

    pub fn checksum(&self, original: &ObjectIdentity) -> Result<Checksum> {
        Ok(self.original(original)?.checksum)
    }

    pub fn composite(&self, original: &ObjectIdentity) -> Result<Option<CompositeSha256>> {
        Ok(self.original(original)?.composite)
    }

    /// The original is always the authority, even on a subsequent migration.
    /// The CAS binds one immutable, content-addressed migration manifest.
    pub fn migrate(
        &self,
        original: &ObjectIdentity,
        copy: &ObjectIdentity,
        path: &Path,
    ) -> Result<Location> {
        if key(original)? == key(copy)? {
            return Err(bad("migration_destination"));
        }
        let source = self.original(original)?;
        let locator = source.locator();
        let before = self.db.current(&locator)?;
        let next = self.inspect(
            copy,
            source.original,
            path,
            source.point.as_deref(),
            source.composite.as_ref(),
        )?;
        source.check_copy(&next)?;
        let manifest = source.manifest(copy)?;
        let digest = hash(&manifest);
        // Refuse an unreportable migration before making the new pin visible.
        self.mapping_row(original, &next, &digest)?;
        self.register(&next)?;
        self.db
            .create(&format!("migrations/{}", name(&digest)), &manifest)?;
        if before.as_ref().is_none_or(|(_, old)| old != &digest) {
            self.db
                .swap(&locator, before.as_ref().map(|(token, _)| token), &digest)?;
        }
        next.location()
    }

    pub fn locator_json(&self, original: &ObjectIdentity) -> Result<Json> {
        let (destination, digest) = self.mapped(original)?;
        self.mapping_row(
            original,
            &destination,
            &digest.ok_or_else(|| bad("locator_missing"))?,
        )
    }

    fn mapping_row(
        &self,
        original: &ObjectIdentity,
        destination: &Version,
        digest: &Digest,
    ) -> Result<Json> {
        let row = Json::object([
            ("schema", "pcap-evidence.locator-mapping.v1".into()),
            ("original", original.json()),
            ("destination", destination.object.json()),
            ("bytes", Json::int(destination.binding.bytes)),
            ("source_sha256", name(&destination.binding.sha256).into()),
            ("migration_manifest_sha256", name(digest).into()),
        ]);
        row.encoded_len_bounded(self.limits.max_document_bytes)?;
        Ok(row)
    }

    /// For a caller verifying bytes during its own pass. This checks the
    /// registration and mapping, without opening the source file.
    pub fn registered_path(
        &self,
        original: &ObjectIdentity,
        capture_point: Option<&str>,
    ) -> Result<PathBuf> {
        Ok(self.for_index(original, capture_point)?.path)
    }

    fn for_index(&self, original: &ObjectIdentity, point: Option<&str>) -> Result<Version> {
        self.available(original)?;
        let version = self.resolve(original)?;
        if version.point.as_deref() != point {
            return Err(bad("capture_point"));
        }
        Ok(version)
    }

    pub fn verified_path(
        &self,
        original: &ObjectIdentity,
        capture_point: Option<&str>,
    ) -> Result<PathBuf> {
        let version = self.for_index(original, capture_point)?;
        self.verify(&version, &mut io::sink())?;
        Ok(version.path)
    }

    pub fn reindex(&self, root: &Path, config: &IndexConfig) -> Result<Built> {
        let version = self.for_index(&config.object, config.capture_point.as_deref())?;
        let mut bounded = config.clone();
        bounded.max_source_bytes = bounded.max_source_bytes.min(self.limits.max_source_bytes);
        match pcap_evidence_index::build::build_expected(
            &version.path,
            root,
            &bounded,
            &mut |_| Ok(()),
            Some(version.binding.sha256),
        ) {
            Err(e) if e.code == ErrorCode::SourceMismatch => {
                let error = mismatch();
                self.mark(&version.object, &error)?;
                Err(error)
            }
            result => result,
        }
    }

    fn available(&self, original: &ObjectIdentity) -> Result<()> {
        if self.quarantined(original)? {
            return Err(bad("source_quarantined"));
        }
        Ok(())
    }
}

impl ObjectSource for Objects {
    fn binding(&self, original: &ObjectIdentity) -> Result<Binding> {
        self.binding(original)
    }

    fn checksum(&self, original: &ObjectIdentity) -> Result<Checksum> {
        self.checksum(original)
    }

    fn composite(&self, original: &ObjectIdentity) -> Result<Option<CompositeSha256>> {
        self.composite(original)
    }

    fn stream(&self, original: &ObjectIdentity, sink: &mut dyn Write) -> Result<Binding> {
        self.available(original)?;
        let version = self.resolve(original)?;
        self.verify(&version, sink)?;
        Ok(version.binding)
    }
}
