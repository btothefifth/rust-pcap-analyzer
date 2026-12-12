//! The pin commits a registration after the separate #6 binding and native
//! checksum are durable. Readers never repair a damaged committed record.
use super::*;
use pcap_evidence_core::{codec::Decoder, sealed};
use pcap_evidence_index::config::{IndexCodec, IndexEncoder};

pub(super) const KIND: &str = "FULL_OBJECT_CRC32";
const COMPOSITE: &str = "COMPOSITE_SHA256";

pub(super) fn key(object: &ObjectIdentity) -> Result<Digest> {
    object.validate()?;
    if object.version.trim().is_empty() || object.version == "null" || object.version.len() > 1024 {
        return Err(Error::new(
            ErrorCode::Usage,
            0,
            "object_version",
            "expected a non-null version ID of 1 to 1024 bytes",
        ));
    }
    let mut encoded = IndexEncoder::default();
    object.encode(&mut encoded)?;
    Ok(hash(&encoded.0))
}

pub(super) struct Version {
    pub object: ObjectIdentity,
    pub original: Digest,
    pub point: Option<String>,
    pub path: PathBuf,
    pub binding: Binding,
    pub checksum: Checksum,
    pub composite: Option<CompositeSha256>,
}

impl Version {
    pub(super) fn location(&self) -> Result<Location> {
        let tag = sealed::digest(&[
            b"native-if-match-v1\0",
            &key(&self.object)?,
            &self.binding.sha256,
        ]);
        Ok(Location {
            object: self.object.clone(),
            validator: name(&tag),
        })
    }

    pub(super) fn locator(&self) -> String {
        format!("locator/{}", name(&self.original))
    }

    pub(super) fn check_copy(&self, copy: &Self) -> Result<()> {
        if copy.original != self.original {
            return Err(bad("original_object"));
        }
        if self.point != copy.point {
            return Err(bad("capture_point"));
        }
        if self.binding != copy.binding {
            return Err(mismatch());
        }
        if self.checksum != copy.checksum || self.composite != copy.composite {
            return Err(bad("object_checksum"));
        }
        Ok(())
    }

    pub(super) fn manifest(&self, copy: &ObjectIdentity) -> Result<Vec<u8>> {
        let mut e = IndexEncoder::default();
        e.text("pcap-evidence.native-migration.v1")?;
        self.object.encode(&mut e)?;
        copy.encode(&mut e)?;
        e.u64(self.binding.bytes);
        e.hash(&self.binding.sha256);
        Ok(e.0)
    }

    fn pin(&self, id: &Digest, binding: &[u8], checksum: &[u8]) -> Result<Vec<u8>> {
        let mut e = IndexEncoder::default();
        e.hash(&self.original);
        e.text(self.point.as_deref().unwrap_or_default())?;
        e.text(self.path.to_str().ok_or_else(|| bad("source_path"))?)?;
        e.hash(&hash(binding));
        e.hash(&hash(checksum));
        e.hash(&seal(id, &e.0));
        Ok(e.0)
    }
}

fn seal(id: &Digest, body: &[u8]) -> Digest {
    sealed::digest(&[b"pcap-evidence.source-pin.v1\0", id, body])
}

impl Objects {
    pub(super) fn register(&self, version: &Version) -> Result<()> {
        let id = key(&version.object)?;
        let pin = format!("pins/{}", name(&id));
        if self.db.read(&pin)?.is_some() {
            let previous = self.version(&version.object)?;
            previous.check_copy(version)?;
        }
        let mut binding = IndexEncoder::default();
        binding.u64(version.binding.bytes);
        binding.hash(&version.binding.sha256);
        let mut checksum = IndexEncoder::default();
        checksum.text(KIND)?;
        checksum.text(&version.checksum.value)?;
        if let Some(parts) = &version.composite {
            checksum.text(COMPOSITE)?;
            checksum.hash(&parts.sha256);
            checksum.u32(parts.part_lengths.len() as u32);
            for &len in &parts.part_lengths {
                checksum.u64(len);
            }
        }
        if checksum.0.len() > self.db.limits().max_projection_bytes {
            return Err(Error::limit("object_checksum"));
        }
        let marker = version.pin(&id, &binding.0, &checksum.0)?;
        if marker.len() > self.db.limits().max_projection_bytes {
            return Err(Error::limit("source_pin"));
        }
        let binding_key = format!("versions/{}", name(&id));
        self.db.create(&binding_key, &binding.0).map_err(|e| {
            if e.code == ErrorCode::OutputExists {
                mismatch()
            } else {
                e
            }
        })?;
        self.db
            .create(&format!("checksums/{}", name(&id)), &checksum.0)?;
        self.db.create(&pin, &marker)
    }

    pub(super) fn version(&self, object: &ObjectIdentity) -> Result<Version> {
        let id = key(object)?;
        let pin = self
            .db
            .read(&format!("pins/{}", name(&id)))?
            .ok_or_else(|| bad("missing_key"))?;
        if pin == b"deleted" {
            return Err(bad("delete_marker"));
        }
        let len = pin.len().checked_sub(32).ok_or_else(|| bad("source_pin"))?;
        let (body, tag) = pin.split_at(len);
        if tag != seal(&id, body) {
            return Err(bad("source_pin"));
        }
        let mut d = Decoder::<IndexCodec>::new(body);
        let original = d.hash()?;
        let point = d.text(4096)?;
        let path = PathBuf::from(d.text(self.limits.max_document_bytes)?);
        let bound = d.hash()?;
        let check = d.hash()?;
        d.finish()?;
        let binding = self
            .db
            .read(&format!("versions/{}", name(&id)))?
            .filter(|bytes| bytes.len() == 40 && hash(bytes) == bound)
            .ok_or_else(|| bad("object_version_binding"))?;
        let mut d = Decoder::<IndexCodec>::new(&binding);
        let binding = Binding {
            bytes: d.u64()?,
            sha256: d.hash()?,
        };
        if binding.bytes > self.limits.max_source_bytes {
            return Err(Error::limit("source_bytes"));
        }
        let checksum = self
            .db
            .read(&format!("checksums/{}", name(&id)))?
            .filter(|bytes| hash(bytes) == check)
            .ok_or_else(|| bad("object_checksum"))?;
        let mut d = Decoder::<IndexCodec>::new(&checksum);
        if d.text(KIND.len())? != KIND {
            return Err(bad("object_checksum"));
        }
        let native = Checksum {
            kind: KIND,
            value: d.text(8)?,
        };
        let composite = if d.position() < checksum.len() {
            if d.text(COMPOSITE.len())? != COMPOSITE {
                return Err(bad("object_checksum"));
            }
            let sha256 = d.hash()?;
            let count = d.u32()? as usize;
            if count > CompositeSha256::MAX_PARTS || checksum.len() - d.position() != count * 8 {
                return Err(bad("checksum_parts"));
            }
            let part_lengths = (0..count).map(|_| d.u64()).collect::<Result<_>>()?;
            let parts = CompositeSha256 {
                part_lengths,
                sha256,
            };
            parts.validate(binding.bytes)?;
            Some(parts)
        } else {
            None
        };
        d.finish()?;
        Ok(Version {
            object: object.clone(),
            original,
            point: (!point.is_empty()).then_some(point),
            path,
            binding,
            checksum: native,
            composite,
        })
    }

    pub(super) fn resolve(&self, original: &ObjectIdentity) -> Result<Version> {
        Ok(self.mapped(original)?.0)
    }

    pub(super) fn mapped(&self, original: &ObjectIdentity) -> Result<(Version, Option<Digest>)> {
        let source = self.original(original)?;
        let Some((_, pointer)) = self.db.current(&source.locator())? else {
            return Ok((source, None));
        };
        let digest: Digest = pointer.try_into().map_err(|_| bad("locator_mapping"))?;
        let manifest = self
            .db
            .read(&format!("migrations/{}", name(&digest)))?
            .filter(|bytes| hash(bytes) == digest)
            .ok_or_else(|| bad("migration_manifest"))?;
        let mut d = Decoder::<IndexCodec>::new(&manifest);
        if d.text(128)? != "pcap-evidence.native-migration.v1" || read_object(&mut d)? != *original
        {
            return Err(bad("locator_mapping"));
        }
        let copy = read_object(&mut d)?;
        if copy == *original
            || d.u64()? != source.binding.bytes
            || d.hash()? != source.binding.sha256
        {
            return Err(bad("locator_mapping"));
        }
        d.finish()?;
        let version = self.version(&copy)?;
        source.check_copy(&version)?;
        Ok((version, Some(digest)))
    }
}

fn read_object(d: &mut Decoder<'_, IndexCodec>) -> Result<ObjectIdentity> {
    Ok(ObjectIdentity {
        store: d.text(4096)?,
        key: d.text(4096)?,
        version: d.text(1024)?,
    })
}
