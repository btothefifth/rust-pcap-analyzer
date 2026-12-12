//! Narrow, bounds-checked protocol metadata decoders. None decrypts traffic,
//! attributes attacks, decodes arbitrary application bodies, or infers device state.
use crate::{malformed, Result};
use pcap_evidence_core::json::Json;
use pcap_evidence_protocols::dns;
pub use pcap_evidence_protocols::dns::decode_name as dns_name;

pub(crate) fn be16(b: &[u8], p: usize) -> u16 {
    u16::from_be_bytes([b[p], b[p + 1]])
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

/// One Direct TCP payload, excluding its four-byte transport prefix.
pub fn smb2(b: &[u8]) -> Result<Json> {
    pcap_evidence_protocols::smb2::decode(b).map(|message| message.json())
}
