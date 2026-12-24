//! Version-pinned local reads. Only a verified response can contradict the
//! index. A transport failure leaves the original version eligible for retry.
use crate::{bad, Digest};
use pcap_evidence_core::{hex, json::Json, publish, sha256, Error, ErrorCode, Result};
use pcap_evidence_index::ObjectIdentity;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Location {
    pub object: ObjectIdentity,
    pub validator: String,
}

impl Location {
    pub fn json(&self) -> Json {
        Json::object([
            ("object", self.object.json()),
            ("if_match", self.validator.as_str().into()),
        ])
    }
}

pub struct Response {
    pub version: String,
    pub validator: String,
    pub range: Range<u64>,
    pub total: u64,
    pub bytes: Vec<u8>,
}

/// A locator names a readable copy. A quarantine names the exact object whose
/// bytes were wrong. A damaged copy says nothing about the original, and reads
/// resume once the original resolves to another verified copy.
pub trait Store {
    fn locate(&self, original: &ObjectIdentity) -> Result<Location>;
    fn read(&self, location: &Location, range: Range<u64>) -> Result<Response>;
    fn quarantined(&self, original: &ObjectIdentity) -> Result<bool>;
    fn quarantine(&self, location: &Location, cause: &Error) -> Result<()>;
}

fn key(object: &ObjectIdentity) -> String {
    hex::encode(&sha256::digest(object.json().encode().as_bytes()))
}

struct CopyAt {
    location: Location,
    path: PathBuf,
}

/// The operator supplies immutable file versions. A local validator is an
/// opaque version label, not a statement that every byte still matches.
pub struct Local {
    root: PathBuf,
    locations: BTreeMap<String, Location>,
    copies: BTreeMap<String, CopyAt>,
    /// The file read last. The ranges of one session mostly lie in one file.
    open: RefCell<Option<(Location, File)>>,
}

impl Local {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.join("quarantine"),
            copies: BTreeMap::new(),
            locations: BTreeMap::new(),
            open: None.into(),
        }
    }

    pub fn register(
        &mut self,
        original: &ObjectIdentity,
        copy: Location,
        path: &Path,
    ) -> Result<()> {
        original.validate()?;
        copy.object.validate()?;
        if copy.validator.is_empty() || copy.validator.len() > 4096 {
            return Err(bad("source_validator"));
        }
        let id = key(original);
        let name = key(&copy.object);
        if self.locations.contains_key(&id)
            || self
                .copies
                .get(&name)
                .is_some_and(|c| c.location != copy || c.path != path)
        {
            return Err(bad("locator_conflict"));
        }
        self.locations.insert(id, copy.clone());
        self.copies.insert(
            name,
            CopyAt {
                location: copy,
                path: path.into(),
            },
        );
        Ok(())
    }

    pub fn original(&mut self, object: &ObjectIdentity, path: &Path) -> Result<()> {
        self.register(
            object,
            Location {
                object: object.clone(),
                validator: object.version.clone(),
            },
            path,
        )
    }
}

impl Store for Local {
    fn locate(&self, original: &ObjectIdentity) -> Result<Location> {
        self.locations
            .get(&key(original))
            .cloned()
            .ok_or_else(|| bad("source_location"))
    }

    fn read(&self, location: &Location, range: Range<u64>) -> Result<Response> {
        let mut open = self.open.borrow_mut();
        let (_, file) = match open.take().filter(|(known, _)| known == location) {
            Some(same) => open.insert(same),
            None => {
                let copy = self
                    .copies
                    .get(&key(&location.object))
                    .filter(|c| &c.location == location)
                    .ok_or_else(|| bad("if_match"))?;
                open.insert((location.clone(), File::open(&copy.path)?))
            }
        };
        let total = file.metadata()?.len();
        let length = range
            .end
            .checked_sub(range.start)
            .ok_or_else(|| bad("source_range"))?;
        file.seek(SeekFrom::Start(range.start))?;
        let mut bytes = Vec::new();
        file.take(length).read_to_end(&mut bytes)?;
        Ok(Response {
            version: location.object.version.clone(),
            validator: location.validator.clone(),
            range,
            total,
            bytes,
        })
    }

    fn quarantined(&self, original: &ObjectIdentity) -> Result<bool> {
        let current = self.locations.get(&key(original));
        let object = current.map_or(original, |location| &location.object);
        Ok(self.root.join(key(object)).try_exists()?)
    }

    fn quarantine(&self, location: &Location, cause: &Error) -> Result<()> {
        std::fs::create_dir_all(&self.root)?;
        let row = Json::object([
            ("object", location.object.json()),
            ("reason", cause.field.into()),
            ("offset", Json::int(cause.offset)),
            ("detail", cause.detail.as_str().into()),
        ]);
        let marker = self.root.join(key(&location.object));
        match publish::write_new(&marker, row.encode().as_bytes()) {
            Ok(_) => Ok(()),
            Err(e) if e.code == ErrorCode::OutputExists => Ok(()),
            Err(e) => Err(e),
        }
    }
}

pub(crate) fn failed(offset: u64, cause: impl ToString) -> Error {
    Error::new(
        ErrorCode::Io,
        offset,
        "source_read_failed",
        cause.to_string(),
    )
}

pub(crate) fn mismatch(
    store: &impl Store,
    location: &Location,
    offset: u64,
    field: &'static str,
    detail: &'static str,
) -> Error {
    let error = Error::new(ErrorCode::SourceMismatch, offset, field, detail);
    match store.quarantine(location, &error) {
        Ok(()) => error,
        Err(e) => Error::new(
            ErrorCode::Io,
            offset,
            "quarantine_failed",
            format!("{error}: {e}"),
        ),
    }
}

pub(crate) fn read(
    store: &impl Store,
    location: &Location,
    total: u64,
    range: Range<u64>,
) -> Result<Vec<u8>> {
    let at = range.start;
    let response = store
        .read(location, range.clone())
        .map_err(|e| failed(at, e))?;
    if response.version != location.object.version {
        return Err(failed(at, "version"));
    }
    if response.validator != location.validator {
        return Err(failed(at, "if_match"));
    }
    if response.range != range {
        return Err(failed(at, "range"));
    }
    if response.total != total {
        return Err(mismatch(
            store,
            location,
            at,
            "source_length_mismatch",
            "store length differs from range index",
        ));
    }
    if response.bytes.len() as u64 != range.end - at {
        return Err(failed(at, "short_or_long_range"));
    }
    Ok(response.bytes)
}

/// Audit in bounded reads, including records outside a particular selection.
/// Success does not clear a quarantine. That requires an operator decision.
pub fn audit(
    store: &impl Store,
    original: &ObjectIdentity,
    length: u64,
    expected: Digest,
    max_source_bytes: u64,
) -> Result<Json> {
    if length > max_source_bytes {
        return Err(Error::limit("audit_source_bytes"));
    }
    let location = store.locate(original).map_err(|e| failed(0, e))?;
    let mut hash = sha256::Sha256::new();
    let mut offset = 0;
    while offset < length {
        let end = length.min(offset.saturating_add(1 << 20));
        hash.update(&read(store, &location, length, offset..end)?);
        offset = end;
    }
    if hash.finalize() != expected {
        return Err(mismatch(
            store,
            &location,
            0,
            "source_mismatch",
            "source_sha256",
        ));
    }
    Ok(Json::object([
        ("object", original.json()),
        ("bytes", Json::int(length)),
        ("audited_sha256", hex::encode(&expected).into()),
    ]))
}
