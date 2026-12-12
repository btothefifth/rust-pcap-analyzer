//! Narrow, bounds-checked protocol metadata decoders. None decrypts traffic,
//! attributes attacks, decodes arbitrary application bodies, or infers device state.
use crate::{malformed, Result};
use pcap_evidence_core::json::Json;
use pcap_evidence_protocols::dns;
pub use pcap_evidence_protocols::dns::decode_name as dns_name;

fn need(b: &[u8], n: usize, field: &'static str) -> Result<()> {
    if b.len() < n {
        Err(malformed(field, "truncated structure"))
    } else {
        Ok(())
    }
}
pub(crate) fn be16(b: &[u8], p: usize) -> u16 {
    u16::from_be_bytes([b[p], b[p + 1]])
}
fn le16(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes([b[p], b[p + 1]])
}
fn le32(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]])
}
fn le64(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes([
        b[p],
        b[p + 1],
        b[p + 2],
        b[p + 3],
        b[p + 4],
        b[p + 5],
        b[p + 6],
        b[p + 7],
    ])
}
#[derive(Clone, Debug)]
pub struct DnsQuestion {
    pub name: String,
    pub kind: u16,
    pub class: u16,
}
#[derive(Clone, Debug)]
pub struct DnsMessage {
    pub id: u16,
    pub response: bool,
    pub truncated: bool,
    pub questions: Vec<DnsQuestion>,
    pub metadata: Json,
}

/// Compatibility projection. New callers can use `pcap_evidence_protocols::dns::decode`
/// for the typed records and their message-relative wire ranges.
pub fn dns(b: &[u8]) -> Result<DnsMessage> {
    dns::decode(b).map(|message| DnsMessage::from(&message))
}
impl From<&dns::Message<'_>> for DnsMessage {
    fn from(message: &dns::Message<'_>) -> Self {
        Self {
            id: message.id(),
            response: message.response(),
            truncated: message.truncated(),
            questions: message
                .questions()
                .iter()
                .map(|q| DnsQuestion {
                    name: q.name.text().to_owned(),
                    kind: q.kind,
                    class: q.class,
                })
                .collect(),
            metadata: message.json(),
        }
    }
}
pub fn dns_key(d: &DnsMessage) -> String {
    dns_question_key(
        d.id,
        d.questions
            .iter()
            .map(|q| (q.name.as_str(), q.kind, q.class)),
    )
}

pub(crate) fn dns_question_key<'a>(
    id: u16,
    questions: impl Iterator<Item = (&'a str, u16, u16)>,
) -> String {
    use std::fmt::Write;
    let mut key = id.to_string();
    for (name, kind, class) in questions {
        key.push('|');
        let start = key.len();
        key.push_str(name);
        key[start..].make_ascii_lowercase();
        write!(key, ":{kind}:{class}").expect("writing to String");
    }
    key
}

pub fn dhcp(b: &[u8]) -> Result<Json> {
    pcap_evidence_protocols::dhcp::decode_v4(b).map(|message| message.json())
}
pub fn dhcpv6(b: &[u8]) -> Result<Json> {
    pcap_evidence_protocols::dhcp::decode_v6(b).map(|message| message.json())
}

pub use pcap_evidence_protocols::quic::decode as quic;

/// Header-only compatibility projection. The stream adapter uses HTTP message framing.
pub fn http_header(b: &[u8]) -> Result<(Json, usize)> {
    let header = pcap_evidence_protocols::http::header(b)?
        .ok_or_else(|| malformed("http", "incomplete header"))?;
    Ok((header.json(), header.wire_size()))
}

/// TLS ClientHello body, without its four-byte handshake header.
pub fn tls_client_hello(b: &[u8]) -> Result<Json> {
    pcap_evidence_protocols::tls::client_hello(b).map(|hello| hello.json())
}

/// TLS ServerHello or HelloRetryRequest body, without its handshake header.
pub fn tls_server_hello(b: &[u8]) -> Result<Json> {
    pcap_evidence_protocols::tls::server_hello(b).map(|hello| hello.json())
}

pub fn smb2(b: &[u8]) -> Result<Json> {
    need(b, 4, "smb")?;
    if b[..4] == [0xfd, b'S', b'M', b'B'] || b[..4] == [0xfc, b'S', b'M', b'B'] {
        return Ok(Json::object([
            ("scope", "transform_header_only".into()),
            ("decrypted_or_decompressed", false.into()),
        ]));
    }
    need(b, 64, "smb2_header")?;
    if b[..4] != [0xfe, b'S', b'M', b'B'] || le16(b, 4) != 64 {
        return Err(malformed("smb2", "bad signature/header size"));
    }
    let next = le32(b, 20) as usize;
    if next != 0 && (next < 64 || next % 8 != 0 || next > b.len()) {
        return Err(malformed("smb2", "invalid next-command offset"));
    }
    Ok(Json::object([
        ("command", le16(b, 12).into()),
        ("flags", le32(b, 16).into()),
        ("message_id", le64(b, 24).to_string().into()),
        ("session_id", le64(b, 40).to_string().into()),
        ("next_command_offset", le32(b, 20).into()),
        ("compound_tail_decoded", false.into()),
        ("scope", "first_smb2_header_only".into()),
    ]))
}
