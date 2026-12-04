//! Append-only content-bound journal. Hash integrity is not semantic replay.
use crate::workspace::{regular, Quota};
use crate::{
    bad,
    codec::{Decoder, Encoder},
    model::{ReplayProfile, SourceIdentity},
    Error, ErrorCode, Result,
};
use pcap_evidence_core::sha256::{self, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
};

/// The history engine. It names the record layouts below, the notice and
/// reason codes, the key encoding and the state policy; any change to what a
/// build writes for the same capture and profile takes a new engine number.
/// A journal of another engine is refused, never migrated: rebuild it from
/// the original capture.
pub const ENGINE: u8 = 3;
/// `PCHIST` and the engine as two decimal digits.
pub const MAGIC: [u8; 8] = [
    b'P',
    b'C',
    b'H',
    b'I',
    b'S',
    b'T',
    b'0' + ENGINE / 10,
    b'0' + ENGINE % 10,
];
pub const DOMAIN: &[u8] = b"pcap-evidence/history-record/v1\0";
/// One capture packet: its index row, record length and digest, timestamp.
pub const PACKET: u8 = 1;
/// One TCP observation and the state decision it produced.
pub const TCP: u8 = 2;
/// A [`crate::notice::Notice`].
pub const NOTICE: u8 = 3;
/// The build stopped; the body is the error's [`crate::notice`] error code.
pub const ABORT: u8 = 254;
/// A [`crate::workspace::Seal`]; the journal is complete.
pub const SEAL: u8 = 255;
const KINDS: [u8; 5] = [PACKET, TCP, NOTICE, ABORT, SEAL];
const MAX_HEADER: usize = 4096;
#[derive(Clone, Debug)]
pub struct Header {
    pub source: SourceIdentity,
    pub profile: ReplayProfile,
    pub digest: [u8; 32],
    pub bytes: u64,
}
fn header_bytes(source: &SourceIdentity, profile: &ReplayProfile) -> Result<(Vec<u8>, [u8; 32])> {
    let mut body = Encoder::default();
    body.hash(&source.sha256);
    body.u64(source.bytes);
    body.bytes(&profile.encode()?)?;
    let mut out = Vec::from(MAGIC.as_slice());
    out.extend_from_slice(&(body.0.len() as u32).to_le_bytes());
    out.extend_from_slice(&body.0);
    let digest = sha256::digest(&out);
    out.extend_from_slice(&digest);
    Ok((out, digest))
}
pub struct Writer {
    file: BufWriter<File>,
    pub header: Header,
    pub count: u64,
    pub position: u64,
    pub previous: [u8; 32],
    pub quota: Quota,
    poisoned: bool,
    terminal: bool,
}
impl Writer {
    pub fn create(
        path: &Path,
        source: SourceIdentity,
        profile: ReplayProfile,
        quota: Quota,
    ) -> Result<Self> {
        let (bytes, digest) = header_bytes(&source, &profile)?;
        quota.borrow_mut().charge(bytes.len() as u64)?;
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        let size = bytes.len() as u64;
        Ok(Self {
            file: BufWriter::with_capacity(65536, file),
            header: Header {
                source,
                profile,
                digest,
                bytes: size,
            },
            count: 0,
            position: size,
            previous: digest,
            quota,
            poisoned: false,
            terminal: false,
        })
    }
    pub fn append(&mut self, kind: u8, body: &[u8]) -> Result<(u64, [u8; 32])> {
        if self.poisoned || self.terminal {
            return Err(bad("history_writer", "writer is failed or terminal"));
        }
        let result = self.write_record(kind, body);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn write_record(&mut self, kind: u8, body: &[u8]) -> Result<(u64, [u8; 32])> {
        if !KINDS.contains(&kind) {
            return Err(bad("history_kind", "unknown record type"));
        }
        let len = body
            .len()
            .checked_add(9)
            .ok_or_else(|| Error::limit("history_record"))?;
        let config = &self.header.profile.config;
        if len > config.max_record_bytes || self.count >= config.max_records {
            return Err(Error::limit("history_record"));
        }
        let seq = self
            .count
            .checked_add(1)
            .ok_or_else(|| Error::limit("history_sequence"))?;
        let length = (len as u32).to_le_bytes();
        let mut payload = Encoder::default();
        payload.u8(kind);
        payload.u64(seq);
        payload.0.extend_from_slice(body);
        let mut hash = Sha256::new();
        hash.update(DOMAIN);
        hash.update(&self.previous);
        hash.update(&length);
        hash.update(&payload.0);
        let digest = hash.finalize();
        let bytes = (len as u64)
            .checked_add(36)
            .ok_or_else(|| Error::limit("history_record"))?;
        self.quota.borrow_mut().charge(bytes)?;
        let offset = self.position;
        self.file.write_all(&length)?;
        self.file.write_all(&payload.0)?;
        self.file.write_all(&digest)?;
        self.position = self
            .position
            .checked_add(bytes)
            .ok_or_else(|| Error::limit("history_position"))?;
        self.count = seq;
        self.previous = digest;
        if [ABORT, SEAL].contains(&kind) {
            self.file.flush()?;
            self.file.get_ref().sync_all()?;
        }
        self.terminal = kind == ABORT || kind == SEAL;
        Ok((offset, digest))
    }
    pub fn sync(&mut self) -> Result<()> {
        if self.poisoned {
            return Err(bad("history_writer", "failed writer"));
        }
        let result = self
            .file
            .flush()
            .and_then(|_| self.file.get_ref().sync_all());
        if result.is_err() {
            self.poisoned = true;
        }
        result.map_err(Error::from)
    }
}
#[derive(Clone, Debug)]
pub struct Record {
    pub kind: u8,
    pub sequence: u64,
    pub body: Vec<u8>,
    pub offset: u64,
    pub digest: [u8; 32],
}
pub struct Reader {
    pub file: File,
    pub header: Header,
    pub count: u64,
    pub position: u64,
    pub previous: [u8; 32],
    pub sealed: bool,
    pub aborted: bool,
    ended: bool,
}
fn exact(f: &mut impl Read, n: usize) -> Result<Vec<u8>> {
    let mut b = vec![0; n];
    match f.read_exact(&mut b) {
        Ok(()) => Ok(b),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(Error::new(
            ErrorCode::Truncated,
            0,
            "history_record",
            "partial journal field",
        )),
        Err(e) => Err(e.into()),
    }
}
impl Reader {
    pub fn open(path: &Path) -> Result<Self> {
        regular(path)?;
        let mut file = File::open(path)?;
        let prefix = exact(&mut file, 12)?;
        if prefix[..8] != MAGIC {
            return Err(if prefix[..6] == MAGIC[..6] {
                bad(
                    "history_engine",
                    "journal of another history engine; rebuild a new workspace from the \
                     immutable original capture",
                )
            } else {
                bad("history_magic", "not a history journal")
            });
        }
        let len = u32::from_le_bytes([prefix[8], prefix[9], prefix[10], prefix[11]]) as usize;
        if len > MAX_HEADER {
            return Err(Error::limit("history_header"));
        }
        let body = exact(&mut file, len)?;
        let digest_bytes = exact(&mut file, 32)?;
        let mut all = prefix;
        all.extend_from_slice(&body);
        let digest = sha256::digest(&all);
        if digest.as_slice() != digest_bytes {
            return Err(bad("history_header", "header digest mismatch"));
        }
        let mut d = Decoder::new(&body);
        let source = SourceIdentity {
            sha256: d.hash()?,
            bytes: d.u64()?,
        };
        let profile = ReplayProfile::decode(d.bytes(MAX_HEADER)?)?;
        d.finish()?;
        if source.bytes > profile.config.max_source_bytes {
            return Err(Error::limit("source_bytes"));
        }
        let bytes = (12 + len + 32) as u64;
        Ok(Self {
            file,
            header: Header {
                source,
                profile,
                digest,
                bytes,
            },
            count: 0,
            position: bytes,
            previous: digest,
            sealed: false,
            aborted: false,
            ended: false,
        })
    }
    /// Reads the next record. Its chain hash, sequence and kind are checked,
    /// and its body must decode as that kind; a sealed or aborted journal with
    /// a malformed body is refused, not skipped.
    pub fn next_record(&mut self) -> Result<Option<Record>> {
        let result = self.read_record();
        if result.is_err() {
            self.ended = true;
        }
        result
    }
    fn read_record(&mut self) -> Result<Option<Record>> {
        if self.ended {
            return Ok(None);
        }
        let mut first = [0u8; 1];
        if self.file.read(&mut first)? == 0 {
            self.ended = true;
            return Ok(None);
        }
        if self.sealed || self.aborted {
            return Err(bad("history_terminal", "data after terminal record"));
        }
        let rest = exact(&mut self.file, 3)?;
        let length = [first[0], rest[0], rest[1], rest[2]];
        let len = u32::from_le_bytes(length) as usize;
        let config = &self.header.profile.config;
        if !(9..=config.max_record_bytes).contains(&len) || self.count >= config.max_records {
            return Err(Error::limit("history_record"));
        }
        let payload = exact(&mut self.file, len)?;
        let stored = exact(&mut self.file, 32)?;
        let mut hash = Sha256::new();
        hash.update(DOMAIN);
        hash.update(&self.previous);
        hash.update(&length);
        hash.update(&payload);
        let digest = hash.finalize();
        if digest.as_slice() != stored {
            return Err(bad("history_chain", "record hash mismatch"));
        }
        let mut d = Decoder::new(&payload);
        let kind = d.u8()?;
        let sequence = d.u64()?;
        if sequence != self.count + 1 || !KINDS.contains(&kind) {
            return Err(bad("history_sequence", "noncanonical record sequence/type"));
        }
        let body = d.take(len - 9)?.to_vec();
        d.finish()?;
        check_body(kind, &body, &self.header.profile.config)?;
        let offset = self.position;
        self.position = self
            .position
            .checked_add(len as u64 + 36)
            .ok_or_else(|| Error::limit("history_position"))?;
        self.count = sequence;
        self.previous = digest;
        self.sealed = kind == SEAL;
        self.aborted = kind == ABORT;
        Ok(Some(Record {
            kind,
            sequence,
            body,
            offset,
            digest,
        }))
    }
    /// Read an indexed record with its committed digest. Caller must first verify
    /// the journal chain and index digest; a self-hash does not establish semantics.
    pub fn indexed(&mut self, offset: u64, digest: [u8; 32]) -> Result<Record> {
        if offset < self.header.bytes {
            return Err(bad("history_index", "offset inside header"));
        }
        self.file.seek(SeekFrom::Start(offset - 32))?;
        let previous = exact(&mut self.file, 32)?;
        let length = exact(&mut self.file, 4)?;
        let len = u32::from_le_bytes([length[0], length[1], length[2], length[3]]) as usize;
        if !(9..=self.header.profile.config.max_record_bytes).contains(&len) {
            return Err(Error::limit("history_record"));
        }
        let payload = exact(&mut self.file, len)?;
        let stored = exact(&mut self.file, 32)?;
        if stored != digest {
            return Err(bad(
                "history_index",
                "record digest does not match verified index",
            ));
        }
        let mut hash = Sha256::new();
        hash.update(DOMAIN);
        hash.update(&previous);
        hash.update(&length);
        hash.update(&payload);
        if hash.finalize() != digest {
            return Err(bad("history_index", "indexed payload or predecessor drift"));
        }
        let mut d = Decoder::new(&payload);
        let kind = d.u8()?;
        let sequence = d.u64()?;
        let body = d.take(len - 9)?.to_vec();
        Ok(Record {
            kind,
            sequence,
            body,
            offset,
            digest,
        })
    }
}

/// The body of a record of `kind` decodes under the engine's layout for it.
/// Hashing binds bytes, not meaning, so every reader also checks structure.
fn check_body(kind: u8, body: &[u8], config: &crate::model::Config) -> Result<()> {
    match kind {
        PACKET => {
            let mut d = Decoder::new(body);
            crate::pipeline::PacketRow::decode(d.take(crate::pipeline::PacketRow::WIDTH)?)?;
            d.u64()?;
            d.hash()?;
            if d.boolean()? {
                d.u64()?;
                d.u8()?;
                d.i64()?;
            }
            d.finish()
        }
        TCP => crate::pipeline::decode_tcp_record(body, config).map(drop),
        NOTICE => crate::notice::Notice::decode(body).map(drop),
        ABORT => match body {
            [code] => crate::notice::error_from_code(*code).map(drop),
            _ => Err(bad("history_abort", "abort body is one error code")),
        },
        SEAL => crate::workspace::Seal::decode(body).map(drop),
        _ => Err(bad("history_sequence", "noncanonical record sequence/type")),
    }
}
