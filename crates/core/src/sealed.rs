//! Sealed stores: one source blob framed and closed by a domain-separated
//! SHA-256 seal, and the digest helper that record chains share.
//!
//! A blob store is, with every integer little-endian:
//!
//! ```text
//! magic[8] | version u16 | label u32+bytes | label u32+bytes |
//! source length u64 | SHA-256(source)[32] | source | terminal[32]
//! ```
//!
//! where `terminal = SHA-256(domain || every preceding byte)`. A format names
//! its magic, version, domain and error vocabulary once, as a [`Format`]; the
//! bytes do not depend on the vocabulary. The seal is tamper evidence and
//! source identity, not a signature or an authenticity claim.
use crate::{sha256, Error, Result};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

/// Bytes in a SHA-256 digest, the source digest and the terminal seal.
pub const DIGEST_BYTES: usize = 32;
/// Bytes a blob store spends on everything except its labels and source.
pub const FRAME_BYTES: usize = 8 + 2 + 4 + 4 + 8 + DIGEST_BYTES + DIGEST_BYTES;
/// The smallest well-formed store: one-byte labels and a one-byte source.
pub const MINIMUM_BYTES: usize = FRAME_BYTES + 3;

/// SHA-256 over the concatenation of `parts`. A chained record digest passes
/// its NUL-terminated domain first and its predecessor among the parts.
pub fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = sha256::Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize()
}

/// Which of the two labels a fault concerns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Label {
    Source,
    Checkpoint,
}

/// The item a read ran out of bytes in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Part {
    Magic,
    Version,
    LabelLength(Label),
    Label(Label),
    SourceLength,
    SourceDigest,
    Source,
}

/// Everything that can go wrong; a [`Format`] maps each to its own error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    /// Shorter than [`MINIMUM_BYTES`].
    Short,
    /// A size computation overflowed.
    Size,
    /// The header buffer could not be reserved.
    Reserve,
    /// The terminal seal at `at` does not match.
    Seal {
        at: usize,
    },
    /// The bytes ended inside `part`, which starts at `at`.
    Truncated {
        part: Part,
        at: usize,
    },
    Magic,
    Version,
    /// A label length is zero or above the policy maximum.
    LabelLength(Label),
    /// A label is not UTF-8; `at` is the offset after it.
    LabelUtf8(Label, usize),
    /// A label is refused by its [`LabelPolicy`].
    LabelRejected(Label),
    /// The source length is zero or above the caller's bound.
    SourceLength,
    /// Bytes remain at `at` before the terminal seal.
    Trailing {
        at: usize,
    },
    /// The source does not match its stored digest.
    SourceDigest,
}

/// What a label must look like. Length is always checked; `printable`
/// additionally refuses control characters and labels that are only space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LabelPolicy {
    pub max_bytes: usize,
    pub printable: bool,
}

impl LabelPolicy {
    pub fn admits(&self, label: &str) -> bool {
        !label.is_empty()
            && label.len() <= self.max_bytes
            && (!self.printable
                || !(label.chars().any(char::is_control) || label.trim().is_empty()))
    }
}

/// Read-side bounds supplied by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bounds {
    pub label: LabelPolicy,
    pub source_bytes: usize,
}

/// One blob format: identity and error vocabulary.
#[derive(Clone, Copy)]
pub struct Format {
    pub magic: &'static [u8; 8],
    pub version: u16,
    pub domain: &'static [u8],
    pub error: fn(Fault) -> Error,
}

/// A verified store, borrowing its source from the bytes that were read.
#[derive(Debug, Eq, PartialEq)]
pub struct Opened<'a> {
    pub source_id: String,
    pub checkpoint_id: String,
    pub source: &'a [u8],
    pub terminal: [u8; 32],
}

/// A header and seal bound to the source they were computed over, ready to
/// be written. The source is borrowed, so the written bytes are always the
/// sealed ones.
pub struct Sealed<'a> {
    header: Vec<u8>,
    source: &'a [u8],
    terminal: [u8; 32],
}

impl Sealed<'_> {
    pub fn terminal(&self) -> [u8; 32] {
        self.terminal
    }
    /// Create `path` (which must not exist), write header, source and seal,
    /// and sync the file.
    pub fn write_new(&self, path: &Path) -> Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(&self.header)?;
        file.write_all(self.source)?;
        file.write_all(&self.terminal)?;
        file.sync_all()?;
        Ok(())
    }
}

impl Format {
    fn fail(&self, fault: Fault) -> Error {
        (self.error)(fault)
    }

    /// Exact store size for a source and two labels of the given lengths.
    pub fn encoded_size(&self, source: usize, label: usize, checkpoint: usize) -> Result<usize> {
        FRAME_BYTES
            .checked_add(label)
            .and_then(|n| n.checked_add(checkpoint))
            .and_then(|n| n.checked_add(source))
            .ok_or_else(|| self.fail(Fault::Size))
    }

    /// Largest store `bounds` can admit.
    pub fn envelope(&self, bounds: &Bounds) -> Result<usize> {
        self.encoded_size(
            bounds.source_bytes,
            bounds.label.max_bytes,
            bounds.label.max_bytes,
        )
    }

    /// Frame and seal `source`. Labels are written as given; callers check
    /// them against their policy first.
    pub fn seal<'a>(
        &self,
        source_id: &str,
        checkpoint_id: &str,
        source: &'a [u8],
    ) -> Result<Sealed<'a>> {
        let size = self.encoded_size(source.len(), source_id.len(), checkpoint_id.len())?;
        let mut header = Vec::new();
        header
            .try_reserve_exact(size - source.len() - DIGEST_BYTES)
            .map_err(|_| self.fail(Fault::Reserve))?;
        header.extend_from_slice(self.magic);
        header.extend_from_slice(&self.version.to_le_bytes());
        for (label, which) in [
            (source_id, Label::Source),
            (checkpoint_id, Label::Checkpoint),
        ] {
            let length =
                u32::try_from(label.len()).map_err(|_| self.fail(Fault::LabelLength(which)))?;
            header.extend_from_slice(&length.to_le_bytes());
            header.extend_from_slice(label.as_bytes());
        }
        header.extend_from_slice(&(source.len() as u64).to_le_bytes());
        header.extend_from_slice(&sha256::digest(source));
        let terminal = digest(&[self.domain, &header, source]);
        Ok(Sealed {
            header,
            source,
            terminal,
        })
    }

    /// Verify the seal, then the frame, then the source digest, in that order.
    pub fn open<'a>(&self, store: &'a [u8], bounds: &Bounds) -> Result<Opened<'a>> {
        if store.len() < MINIMUM_BYTES {
            return Err(self.fail(Fault::Short));
        }
        let seal_offset = store.len() - DIGEST_BYTES;
        let mut terminal = [0; DIGEST_BYTES];
        terminal.copy_from_slice(&store[seal_offset..]);
        if digest(&[self.domain, &store[..seal_offset]]) != terminal {
            return Err(self.fail(Fault::Seal { at: seal_offset }));
        }
        let mut cursor = Cursor {
            format: self,
            bytes: &store[..seal_offset],
            at: 0,
        };
        if cursor.take(8, Part::Magic)? != self.magic {
            return Err(self.fail(Fault::Magic));
        }
        if u16::from_le_bytes(cursor.array(Part::Version)?) != self.version {
            return Err(self.fail(Fault::Version));
        }
        let source_id = cursor.label(Label::Source, &bounds.label)?;
        let checkpoint_id = cursor.label(Label::Checkpoint, &bounds.label)?;
        let length = u64::from_le_bytes(cursor.array(Part::SourceLength)?);
        let length = usize::try_from(length)
            .ok()
            .filter(|n| *n != 0 && *n <= bounds.source_bytes)
            .ok_or_else(|| self.fail(Fault::SourceLength))?;
        let expected: [u8; DIGEST_BYTES] = cursor.array(Part::SourceDigest)?;
        let source = cursor.take(length, Part::Source)?;
        if cursor.at != seal_offset {
            return Err(self.fail(Fault::Trailing { at: cursor.at }));
        }
        if expected != sha256::digest(source) {
            return Err(self.fail(Fault::SourceDigest));
        }
        Ok(Opened {
            source_id,
            checkpoint_id,
            source,
            terminal,
        })
    }
}

struct Cursor<'a, 'f> {
    format: &'f Format,
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a, '_> {
    fn take(&mut self, length: usize, part: Part) -> Result<&'a [u8]> {
        let at = self.at;
        let value = at
            .checked_add(length)
            .and_then(|end| self.bytes.get(at..end))
            .ok_or_else(|| self.format.fail(Fault::Truncated { part, at }))?;
        self.at += length;
        Ok(value)
    }
    fn array<const N: usize>(&mut self, part: Part) -> Result<[u8; N]> {
        let mut value = [0; N];
        value.copy_from_slice(self.take(N, part)?);
        Ok(value)
    }
    fn label(&mut self, which: Label, policy: &LabelPolicy) -> Result<String> {
        let length = u32::from_le_bytes(self.array(Part::LabelLength(which))?) as usize;
        if length == 0 || length > policy.max_bytes {
            return Err(self.format.fail(Fault::LabelLength(which)));
        }
        let value = std::str::from_utf8(self.take(length, Part::Label(which))?)
            .map_err(|_| self.format.fail(Fault::LabelUtf8(which, self.at)))?;
        if !policy.admits(value) {
            return Err(self.format.fail(Fault::LabelRejected(which)));
        }
        Ok(value.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;

    fn error(fault: Fault) -> Error {
        let field = match fault {
            Fault::Short => "short",
            Fault::Size => "size",
            Fault::Reserve => "reserve",
            Fault::Seal { .. } => "seal",
            Fault::Truncated { .. } => "truncated",
            Fault::Magic => "magic",
            Fault::Version => "version",
            Fault::LabelLength(_) => "label_length",
            Fault::LabelUtf8(..) => "label_utf8",
            Fault::LabelRejected(_) => "label",
            Fault::SourceLength => "source_length",
            Fault::Trailing { .. } => "trailing",
            Fault::SourceDigest => "source_digest",
        };
        Error::new(ErrorCode::ProtocolFraming, 0, field, "test")
    }
    const TEST: Format = Format {
        magic: b"TESTBLOB",
        version: 3,
        domain: b"test/domain\0",
        error,
    };
    const BOUNDS: Bounds = Bounds {
        label: LabelPolicy {
            max_bytes: 16,
            printable: true,
        },
        source_bytes: 64,
    };

    fn store(source_id: &str, checkpoint_id: &str, source: &[u8]) -> Vec<u8> {
        let sealed = TEST.seal(source_id, checkpoint_id, source).unwrap();
        let mut bytes = sealed.header.clone();
        bytes.extend_from_slice(source);
        bytes.extend_from_slice(&sealed.terminal);
        bytes
    }
    fn reseal(mut bytes: Vec<u8>) -> Vec<u8> {
        let at = bytes.len() - DIGEST_BYTES;
        let terminal = digest(&[TEST.domain, &bytes[..at]]);
        bytes[at..].copy_from_slice(&terminal);
        bytes
    }
    fn field(bytes: &[u8]) -> &'static str {
        TEST.open(bytes, &BOUNDS).unwrap_err().field
    }

    #[test]
    fn layout_round_trips_and_has_the_documented_size() {
        let bytes = store("src", "cp", b"payload");
        assert_eq!(bytes.len(), TEST.encoded_size(7, 3, 2).unwrap());
        assert_eq!(bytes.len(), FRAME_BYTES + 12);
        assert_eq!(&bytes[..10], b"TESTBLOB\x03\x00");
        assert_eq!(
            bytes[bytes.len() - 32..],
            digest(&[b"test/domain\0", &bytes[..bytes.len() - 32]])
        );
        let opened = TEST.open(&bytes, &BOUNDS).unwrap();
        assert_eq!(opened.source_id, "src");
        assert_eq!(opened.checkpoint_id, "cp");
        assert_eq!(opened.source, b"payload");
        assert_eq!(MINIMUM_BYTES, store("a", "b", b"c").len());
        assert_eq!(TEST.envelope(&BOUNDS).unwrap(), FRAME_BYTES + 16 + 16 + 64);
        assert_eq!(
            TEST.encoded_size(usize::MAX, 1, 1).unwrap_err().field,
            "size"
        );
    }

    #[test]
    fn every_fault_is_reported_in_reading_order() {
        let good = store("src", "cp", b"payload");
        assert_eq!(field(&good[..MINIMUM_BYTES - 1]), "short");
        let mut tampered = good.clone();
        tampered[20] ^= 1;
        assert_eq!(field(&tampered), "seal");
        let mut magic = good.clone();
        magic[0] = b'X';
        assert_eq!(field(&reseal(magic)), "magic");
        let mut version = good.clone();
        version[8] = 4;
        assert_eq!(field(&reseal(version)), "version");
        let control = reseal(store("s\u{1}c", "cp", b"payload"));
        assert_eq!(field(&control), "label");
        assert_eq!(field(&reseal(store("   ", "cp", b"payload"))), "label");
        let lax = Bounds {
            label: LabelPolicy {
                printable: false,
                ..BOUNDS.label
            },
            ..BOUNDS
        };
        assert!(TEST.open(&control, &lax).is_ok());
        assert_eq!(
            field(&reseal(store(&"x".repeat(17), "cp", b"p"))),
            "label_length"
        );
        let mut utf8 = good.clone();
        utf8[14] = 0xff;
        assert_eq!(field(&reseal(utf8)), "label_utf8");
        assert_eq!(field(&store("s", "c", &[1; 65])), "source_length");
        let mut digest_mismatch = good.clone();
        let source_at = good.len() - 32 - 7;
        digest_mismatch[source_at] ^= 1;
        assert_eq!(field(&reseal(digest_mismatch)), "source_digest");
        let mut trailing = good.clone();
        trailing.insert(good.len() - 32, 0);
        assert_eq!(field(&reseal(trailing)), "trailing");
        let mut short_source = good.clone();
        short_source.remove(good.len() - 33);
        assert_eq!(field(&reseal(short_source)), "truncated");
    }
}
