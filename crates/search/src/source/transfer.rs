//! Bounded reads over immutable files. Local CRC-32/ISO-HDLC is a second
//! check over the whole stream. It never substitutes for SHA-256.
use super::*;
use pcap_evidence_core::sha256::Sha256;
use pcap_evidence_export::source::Response;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    ops::Range,
};

fn open(path: &Path, max: u64) -> Result<(File, u64)> {
    if !path.metadata()?.is_file() {
        return Err(bad("source_file"));
    }
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(bad("source_file"));
    }
    if meta.len() > max {
        return Err(Error::limit("source_bytes"));
    }
    Ok((file, meta.len()))
}

fn transfer(
    path: &Path,
    max: u64,
    sink: &mut dyn Write,
    composite: Option<&CompositeSha256>,
) -> Result<(Binding, Checksum)> {
    let (mut file, total) = open(path, max)?;
    if let Some(parts) = composite {
        parts.validate(total)?;
    }
    let mut lengths = composite
        .into_iter()
        .flat_map(|p| p.part_lengths.iter().copied());
    let mut remaining = lengths.next();
    let mut part = Sha256::new();
    let mut aggregate = Sha256::new();
    let mut sha = Sha256::new();
    let mut crc = !0u32;
    let mut bytes = 0u64;
    let mut buf = [0u8; 32 << 10];
    loop {
        // Bound each read to one upload part. Short reads and buffer
        // boundaries do not terminate a part.
        let capacity = (max - bytes)
            .saturating_add(1)
            .min(buf.len() as u64)
            .min(remaining.unwrap_or(u64::MAX)) as usize;
        let n = file.read(&mut buf[..capacity])?;
        if n == 0 {
            break;
        }
        bytes = bytes
            .checked_add(n as u64)
            .filter(|&size| size <= max)
            .ok_or_else(|| Error::limit("source_bytes"))?;
        let block = &buf[..n];
        sha.update(block);
        if let Some(left) = &mut remaining {
            part.update(block);
            *left -= n as u64;
            if *left == 0 {
                aggregate.update(&std::mem::take(&mut part).finalize());
                remaining = lengths.next();
            }
        }
        for &b in block {
            crc = (crc >> 8) ^ CRC[((crc as u8) ^ b) as usize];
        }
        sink.write_all(block)?;
    }
    if bytes != total {
        return Err(Error::new(
            ErrorCode::Io,
            bytes,
            "source_read_failed",
            "file length changed during read",
        ));
    }
    if composite.is_some_and(|expected| aggregate.finalize() != expected.sha256) {
        return Err(Error::new(
            ErrorCode::SourceMismatch,
            0,
            "composite_sha256",
            "ordered part digests differ from the store checksum",
        ));
    }
    Ok((
        Binding {
            bytes,
            sha256: sha.finalize(),
        },
        Checksum {
            kind: record::KIND,
            value: format!("{:08x}", !crc),
        },
    ))
}

const CRC: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut value = i as u32;
        let mut bit = 0;
        while bit < 8 {
            value = (value >> 1) ^ if value & 1 != 0 { 0xedb88320 } else { 0 };
            bit += 1;
        }
        table[i] = value;
        i += 1;
    }
    table
};

impl Objects {
    /// Name the exact registration whose file contradicted its binding.
    pub(super) fn mark(&self, object: &ObjectIdentity, cause: &Error) -> Result<()> {
        let record = Json::object([
            ("reason", cause.field.into()),
            ("offset", Json::int(cause.offset)),
        ]);
        let marker = format!("quarantine/{}", name(&key(object)?));
        match self.db.create(&marker, record.encode().as_bytes()) {
            Err(e) if e.code == ErrorCode::OutputExists => Ok(()),
            result => result,
        }
    }

    pub(super) fn inspect(
        &self,
        object: &ObjectIdentity,
        original: Digest,
        path: &Path,
        point: Option<&str>,
        composite: Option<&CompositeSha256>,
    ) -> Result<Version> {
        let path = path.canonicalize()?;
        let (binding, checksum) = transfer(
            &path,
            self.limits.max_source_bytes,
            &mut io::sink(),
            composite,
        )?;
        Ok(Version {
            object: object.clone(),
            original,
            path,
            point: point.map(str::to_owned),
            binding,
            checksum,
            composite: composite.cloned(),
        })
    }

    pub(super) fn verify(&self, version: &Version, sink: &mut dyn Write) -> Result<()> {
        let (binding, checksum) = match transfer(
            &version.path,
            self.limits.max_source_bytes,
            sink,
            version.composite.as_ref(),
        ) {
            Err(e) if e.code == ErrorCode::SourceMismatch => {
                let error = mismatch();
                self.mark(&version.object, &error)?;
                return Err(error);
            }
            other => other?,
        };
        if binding != version.binding {
            let error = mismatch();
            self.mark(&version.object, &error)?;
            return Err(error);
        }
        if checksum != version.checksum {
            return Err(bad("object_checksum"));
        }
        Ok(())
    }
}

impl Store for Objects {
    fn locate(&self, original: &ObjectIdentity) -> Result<Location> {
        self.last_read().take();
        self.resolve(original)?.location()
    }

    fn read(&self, location: &Location, range: Range<u64>) -> Result<Response> {
        let mut last = self.last_read();
        let (_, version, file) = match last.take().filter(|(known, ..)| known == location) {
            Some(same) => last.insert(same),
            None => {
                let version = self.version(&location.object)?;
                if version.location()? != *location {
                    return Err(bad("if_match"));
                }
                let (file, _) = open(&version.path, self.limits.max_source_bytes)?;
                last.insert((location.clone(), version, file))
            }
        };
        if range.start >= range.end || range.end > version.binding.bytes {
            return Err(bad("source_range"));
        }
        let total = file.metadata()?.len();
        if total != version.binding.bytes {
            // A stat on this open file confirms a length contradiction even
            // when EOF also makes the returned range shorter than requested.
            let error = Error::new(
                ErrorCode::SourceMismatch,
                range.start,
                "source_length_mismatch",
                "file length differs from the version binding",
            );
            self.mark(&version.object, &error)?;
        }
        // A shorter file cannot satisfy a range crossing EOF. Return the
        // actual extent, never a fabricated version or padded byte string.
        let served = range.start.min(total)..range.end.min(total);
        let n = usize::try_from(served.end - served.start)
            .ok()
            .filter(|&size| size <= self.limits.max_projection_bytes)
            .ok_or_else(|| Error::limit("source_range_bytes"))?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(n)
            .map_err(|_| Error::limit("source_range_bytes"))?;
        bytes.resize(n, 0);
        file.seek(SeekFrom::Start(served.start))?;
        file.read_exact(&mut bytes)?;
        Ok(Response {
            version: version.object.version.clone(),
            validator: location.validator.clone(),
            range: served,
            total,
            bytes,
        })
    }

    fn quarantined(&self, original: &ObjectIdentity) -> Result<bool> {
        // An unreadable registration fails on its own when it is located.
        let current = self.resolve(original).map(|version| version.object);
        let object = current.as_ref().unwrap_or(original);
        Ok(self
            .db
            .read(&format!("quarantine/{}", name(&key(object)?)))?
            .is_some())
    }

    fn quarantine(&self, location: &Location, cause: &Error) -> Result<()> {
        self.mark(&location.object, cause)
    }
}
