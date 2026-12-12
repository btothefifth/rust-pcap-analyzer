//! Passive TLS record framing and cleartext hello metadata. The decoder
//! retains no randoms, session IDs, tickets, cookies, binders or key material.
//! It does not negotiate parameters or establish handshake completion.
mod extensions;
mod report;
pub use extensions::{Extension, Extensions};

use crate::{
    framing::{bad, be16},
    ProbeInput, ProbeResult, ProbeStrength, ProbeTransport, Reader, Result,
};

pub const RECORD_HEADER: usize = 5;
pub const HANDSHAKE_HEADER: usize = 4;
const TLS12: u16 = 0x0303;
const TLS13: u16 = 0x0304;

// RFC 8446 §4.1.3. This distinguishes an HRR from an ordinary ServerHello.
const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordType {
    ChangeCipherSpec = 20,
    Alert = 21,
    Handshake = 22,
    ApplicationData = 23,
    Heartbeat = 24,
}

#[derive(Clone, Copy, Debug)]
pub struct RecordHeader {
    pub kind: RecordType,
    pub legacy_version: u16,
    pub length: u16,
}

impl RecordHeader {
    pub fn wire_size(self) -> usize {
        RECORD_HEADER + usize::from(self.length)
    }

    /// Retain the broad record-layer bound, which includes TLS 1.2
    /// ciphertext overhead (RFC 5246 §6.2.3).
    pub fn read(b: &[u8]) -> Result<Self> {
        if b.len() < RECORD_HEADER {
            return Err(bad("tls", "short record header"));
        }
        let kind = match b[0] {
            20 => RecordType::ChangeCipherSpec,
            21 => RecordType::Alert,
            22 => RecordType::Handshake,
            23 => RecordType::ApplicationData,
            24 => RecordType::Heartbeat,
            _ => return Err(bad("tls", "unsupported record type")),
        };
        let legacy_version = be16(b, 1);
        let length = be16(b, 3);
        if !(0x0300..=TLS13).contains(&legacy_version) || length > 18432 {
            return Err(bad("tls", "invalid record header"));
        }
        Ok(Self {
            kind,
            legacy_version,
            length,
        })
    }

    pub fn check_plaintext_handshake(self) -> Result<()> {
        if self.kind != RecordType::Handshake || !(1..=16384).contains(&self.length) {
            return Err(bad(
                "tls_plaintext_length",
                "invalid plaintext handshake record",
            ));
        }
        Ok(())
    }
}

pub fn probe(input: &ProbeInput<'_>) -> ProbeResult {
    if input.transport != ProbeTransport::Tcp {
        ProbeResult::NoMatch
    } else if input.prefix.len() < RECORD_HEADER {
        ProbeResult::NeedMore {
            minimum_total: RECORD_HEADER,
        }
    } else if RecordHeader::read(input.prefix).is_ok() {
        ProbeResult::Match {
            protocol: "tls",
            strength: ProbeStrength::HeaderStructure,
            examined_bytes: RECORD_HEADER,
            reason: "bounded_structural_candidate_not_authenticated_identity",
        }
    } else {
        ProbeResult::NoMatch
    }
}

/// The required length including the handshake header. This 24-bit length
/// is independent of TLS record boundaries.
pub fn handshake_size(bytes: &[u8]) -> Option<usize> {
    let h = bytes.get(..HANDSHAKE_HEADER)?;
    Some(
        HANDSHAKE_HEADER + (usize::from(h[1]) << 16) + (usize::from(h[2]) << 8) + usize::from(h[3]),
    )
}

/// Accept exactly one framed handshake and decode only the visible hello types.
pub fn handshake_hello(bytes: &[u8]) -> Result<Option<Hello<'_>>> {
    if handshake_size(bytes) != Some(bytes.len()) {
        return Err(bad("tls_handshake", "handshake length mismatch"));
    }
    let body = &bytes[HANDSHAKE_HEADER..];
    match bytes[0] {
        1 => client_hello(body).map(Some),
        2 => server_hello(body).map(Some),
        _ => Ok(None),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HelloKind {
    Client,
    Server,
    Retry,
}
impl HelloKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client_hello",
            Self::Server => "server_hello",
            Self::Retry => "hello_retry_request",
        }
    }
}

#[derive(Debug)]
pub struct Hello<'a> {
    kind: HelloKind,
    legacy_version: u16,
    session_id_length: u8,
    suites: Vec<u16>,
    compression: &'a [u8],
    extensions: Extensions<'a>,
}

impl<'a> Hello<'a> {
    pub fn kind(&self) -> HelloKind {
        self.kind
    }
    pub fn legacy_version(&self) -> u16 {
        self.legacy_version
    }
    /// The version indicated by a ServerHello or HelloRetryRequest, never
    /// inferred from a client offer or the record header.
    pub fn selected_version(&self) -> Option<u16> {
        (self.kind != HelloKind::Client).then(|| {
            self.extensions
                .supported_versions
                .first()
                .copied()
                .unwrap_or(self.legacy_version)
        })
    }
    pub fn cipher_suites(&self) -> &[u16] {
        &self.suites
    }
    pub fn extensions(&self) -> &Extensions<'a> {
        &self.extensions
    }
    pub fn ends_cleartext(&self) -> bool {
        self.kind == HelloKind::Server && self.selected_version() == Some(TLS13)
    }
}

/// Decode a ClientHello body, excluding the handshake header.
pub fn client_hello(b: &[u8]) -> Result<Hello<'_>> {
    hello(b, HelloKind::Client)
}

/// Decode a ServerHello or HelloRetryRequest body, excluding the handshake header.
pub fn server_hello(b: &[u8]) -> Result<Hello<'_>> {
    hello(b, HelloKind::Server)
}

fn hello(b: &[u8], mut kind: HelloKind) -> Result<Hello<'_>> {
    let mut r = Reader::new(b);
    let fixed = r.take(34).map_err(|_| {
        bad(
            match kind {
                HelloKind::Client => "tls_client_hello",
                _ => "tls_server_hello",
            },
            "truncated hello",
        )
    })?;
    let legacy_version = be16(fixed, 0);
    if !(0x0300..=TLS12).contains(&legacy_version) {
        return Err(bad("tls_legacy_version", "unsupported hello version"));
    }
    if kind == HelloKind::Server && fixed[2..] == RETRY_RANDOM {
        kind = HelloKind::Retry;
    }
    let session_id_length = r
        .u8()
        .map_err(|_| bad("tls_session_id", "missing length"))?;
    if session_id_length > 32 || r.skip(usize::from(session_id_length)).is_err() {
        return Err(bad("tls_session_id", "invalid session ID length"));
    }
    let (suites, compression) = if kind == HelloKind::Client {
        let suites = codes(vector16(&mut r, "tls_cipher_suites")?, "tls_cipher_suites")?;
        let compression = vector8(&mut r, "tls_compression")?;
        if !compression.contains(&0) {
            return Err(bad("tls_compression", "missing null compression"));
        }
        (suites, compression)
    } else {
        let suite = r
            .be16()
            .map_err(|_| bad("tls_cipher_suite", "missing selection"))?;
        let compression = r
            .take(1)
            .map_err(|_| bad("tls_compression", "missing selection"))?;
        (vec![suite], compression)
    };
    let extensions = Extensions::read(&mut r, kind)?;
    if extensions.supported_versions.contains(&TLS13)
        && (legacy_version != TLS12 || compression != [0])
    {
        return Err(bad("tls_legacy_fields", "invalid TLS 1.3 legacy fields"));
    }
    Ok(Hello {
        kind,
        legacy_version,
        session_id_length,
        suites,
        compression,
        extensions,
    })
}

fn vector8<'a>(r: &mut Reader<'a>, field: &'static str) -> Result<&'a [u8]> {
    let n = r.u8().map_err(|_| bad(field, "missing vector length"))?;
    r.take(usize::from(n))
        .map_err(|_| bad(field, "truncated vector"))
}

fn vector16<'a>(r: &mut Reader<'a>, field: &'static str) -> Result<&'a [u8]> {
    let n = r.be16().map_err(|_| bad(field, "missing vector length"))?;
    r.take(usize::from(n))
        .map_err(|_| bad(field, "truncated vector"))
}

fn codes(b: &[u8], field: &'static str) -> Result<Vec<u16>> {
    if b.is_empty() || b.len() % 2 != 0 || b.len() > 4096 {
        return Err(bad(field, "invalid 16-bit vector length"));
    }
    Ok(b.chunks_exact(2).map(|pair| be16(pair, 0)).collect())
}
