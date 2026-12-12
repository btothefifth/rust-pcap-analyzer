use super::{charge, hash, location, MAX_OPTIONS};
use crate::{
    framing::{admit, bad, be16, be32, need, over_bound, MAX_FRAME},
    json::Json,
    ProbeInput, ProbeResult, ProbeStrength, ProbeTransport, Result,
};
use std::net::Ipv6Addr;

const MAX_NESTING: usize = 12;

pub struct Message<'a> {
    kind: u8,
    header: Header,
    options: Vec<OptionValue<'a>>,
}

enum Header {
    Transaction(u32),
    Relay {
        hops: u8,
        link: Ipv6Addr,
        peer: Ipv6Addr,
    },
}

struct OptionValue<'a> {
    code: u16,
    offset: usize,
    bytes: &'a [u8],
    value: Value<'a>,
}

enum Value<'a> {
    Opaque,
    Duid(u16),
    Elapsed(u16),
    Preference(u8),
    Status(u16),
    RapidCommit,
    Requested,
    Servers,
    Identity {
        id: u32,
        renew: u32,
        rebind: u32,
        children: Vec<OptionValue<'a>>,
    },
    Lease {
        address: Ipv6Addr,
        prefix: Option<u8>,
        preferred: u32,
        valid: u32,
        children: Vec<OptionValue<'a>>,
    },
    Relay(Message<'a>),
}

fn ip(b: &[u8]) -> Ipv6Addr {
    Ipv6Addr::from(<[u8; 16]>::try_from(&b[..16]).expect("address length checked"))
}

pub fn candidate(b: &[u8]) -> bool {
    candidate_prefix(b, false)
}

pub fn probe(input: &ProbeInput<'_>) -> ProbeResult {
    let service_port = [input.source_port, input.destination_port]
        .iter()
        .any(|port| matches!(port, 546 | 547));
    if input.transport != ProbeTransport::Udp || !candidate_prefix(input.prefix, service_port) {
        return ProbeResult::NoMatch;
    }
    ProbeResult::Match {
        protocol: "dhcpv6",
        strength: ProbeStrength::HeaderStructure,
        examined_bytes: input.prefix.len(),
        reason: "bounded_structural_candidate_not_authenticated_identity",
    }
}

// A four-byte transaction header alone commonly matches unrelated datagrams.
// On the service ports a complete option header can select the full decoder
// even if the bounded probe stops partway through its value or a later TLV.
fn candidate_prefix(b: &[u8], service_port: bool) -> bool {
    let offset = match b.first() {
        Some(1..=11) => 4,
        Some(12 | 13) => 34,
        _ => return false,
    };
    if b.len() < offset + 4 {
        return false;
    }
    let mut left = &b[offset..];
    let mut relay = false;
    for _ in 0..MAX_OPTIONS {
        if left.len() < 4 {
            return service_port;
        }
        let code = be16(left, 0);
        if code == 0 || (code == 9 && offset != 34) {
            return false;
        }
        relay |= code == 9;
        let extent = 4 + usize::from(be16(left, 2));
        let Some(tail) = left.get(extent..) else {
            return service_port && b.len() - left.len() + extent <= MAX_FRAME;
        };
        if tail.is_empty() {
            return offset != 34 || relay || service_port;
        }
        left = tail;
    }
    false
}

pub fn decode(b: &[u8]) -> Result<Message<'_>> {
    admit(b)?;
    let mut remaining = MAX_OPTIONS;
    message(b, 0, 0, &mut remaining)
}

fn message<'a>(b: &'a [u8], start: usize, depth: usize, left: &mut usize) -> Result<Message<'a>> {
    need(b, 4, "dhcpv6")?;
    let kind = b[0];
    let (header, n) = match kind {
        1..=11 => (Header::Transaction(be32(b, 0) & 0xff_ffff), 4),
        12 | 13 => {
            need(b, 34, "dhcpv6_relay")?;
            (
                Header::Relay {
                    hops: b[1],
                    link: ip(&b[2..]),
                    peer: ip(&b[18..]),
                },
                34,
            )
        }
        _ => return Err(bad("dhcpv6", "unsupported message type")),
    };
    let options = options(
        &b[n..],
        start + n,
        depth,
        left,
        if kind >= 12 {
            Scope::Relay(kind)
        } else {
            Scope::Message
        },
    )?;
    if kind >= 12 && options.iter().filter(|v| v.code == 9).count() != 1 {
        return Err(bad("dhcpv6_relay", "expected one relay message"));
    }
    Ok(Message {
        kind,
        header,
        options,
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Scope {
    Relay(u8),
    Message,
    Identity(u16),
    Lease,
}

fn options<'a>(
    mut b: &'a [u8],
    mut start: usize,
    depth: usize,
    left: &mut usize,
    scope: Scope,
) -> Result<Vec<OptionValue<'a>>> {
    if depth > MAX_NESTING {
        return Err(over_bound("dhcpv6_nesting", MAX_NESTING));
    }
    let mut result = Vec::new();
    while !b.is_empty() {
        charge(left)?;
        need(b, 4, "dhcpv6_option")?;
        let code = be16(b, 0);
        let size = usize::from(be16(b, 2));
        need(b, 4 + size, "dhcpv6_option")?;
        let data = &b[4..4 + size];
        let body = start + 4;
        let value = match code {
            1 | 2 if size >= 2 => Value::Duid(be16(data, 0)),
            3 | 25 if scope == Scope::Message && size >= 12 => Value::Identity {
                id: be32(data, 0),
                renew: be32(data, 4),
                rebind: be32(data, 8),
                children: options(
                    &data[12..],
                    body + 12,
                    depth + 1,
                    left,
                    Scope::Identity(code),
                )?,
            },
            5 if scope == Scope::Identity(3) && size >= 24 => Value::Lease {
                address: ip(data),
                prefix: None,
                preferred: be32(data, 16),
                valid: be32(data, 20),
                children: options(&data[24..], body + 24, depth + 1, left, Scope::Lease)?,
            },
            26 if scope == Scope::Identity(25) && size >= 25 && data[8] <= 128 => Value::Lease {
                address: ip(&data[9..]),
                prefix: Some(data[8]),
                preferred: be32(data, 0),
                valid: be32(data, 4),
                children: options(&data[25..], body + 25, depth + 1, left, Scope::Lease)?,
            },
            6 if size % 2 == 0 && size <= 2 * MAX_OPTIONS => Value::Requested,
            7 if size == 1 => Value::Preference(data[0]),
            8 if size == 2 => Value::Elapsed(be16(data, 0)),
            9 => {
                let Scope::Relay(outer) = scope else {
                    return Err(bad("dhcpv6_relay", "unexpected relay option"));
                };
                let inner = message(data, body, depth + 1, left)?;
                if inner.kind >= 12 && inner.kind != outer {
                    return Err(bad("dhcpv6_relay", "inconsistent relay direction"));
                }
                Value::Relay(inner)
            }
            13 if size >= 2 => Value::Status(be16(data, 0)),
            14 if size == 0 => Value::RapidCommit,
            23 if size > 0 && size % 16 == 0 && size <= 16 * MAX_OPTIONS => Value::Servers,
            0 | 1 | 2 | 3 | 5 | 6 | 7 | 8 | 13 | 14 | 23 | 25 | 26 => {
                return Err(bad("dhcpv6_option", "invalid option length or container"))
            }
            _ => Value::Opaque,
        };
        result.push(OptionValue {
            code,
            offset: body,
            bytes: data,
            value,
        });
        b = &b[4 + size..];
        start += 4 + size;
    }
    Ok(result)
}

fn render(options: &[OptionValue<'_>]) -> Json {
    Json::array(options.iter().map(OptionValue::json))
}

impl OptionValue<'_> {
    fn json(&self) -> Json {
        let b = self.bytes;
        let value = match &self.value {
            Value::Opaque => Json::Null,
            Value::Duid(kind) => Json::object([("duid_type", (*kind).into())]),
            Value::Elapsed(time) => Json::object([("elapsed_centiseconds", (*time).into())]),
            Value::Preference(p) => Json::object([("preference", (*p).into())]),
            Value::Status(code) => Json::object([("status_code", (*code).into())]),
            Value::RapidCommit => Json::object([("rapid_commit", true.into())]),
            Value::Requested => Json::object([(
                "requested_options",
                Json::array(b.chunks_exact(2).map(|c| be16(c, 0).into())),
            )]),
            Value::Servers => Json::object([(
                "dns_servers",
                Json::array(b.chunks_exact(16).map(|addr| ip(addr).to_string().into())),
            )]),
            Value::Identity {
                id,
                renew,
                rebind,
                children,
            } => Json::object([
                ("iaid", (*id).into()),
                ("renewal_seconds", (*renew).into()),
                ("rebinding_seconds", (*rebind).into()),
                ("timers_ordered", (*rebind == 0 || renew <= rebind).into()),
                ("options", render(children)),
            ]),
            Value::Lease {
                address,
                prefix,
                preferred,
                valid,
                children,
            } => Json::object([
                ("address", address.to_string().into()),
                ("prefix_length", Json::opt_int(*prefix)),
                ("preferred_seconds", (*preferred).into()),
                ("valid_seconds", (*valid).into()),
                ("lifetimes_ordered", (preferred <= valid).into()),
                ("options", render(children)),
            ]),
            Value::Relay(inner) => inner.json(),
        };
        Json::object([
            ("code", self.code.into()),
            ("length", Json::int(b.len() as u16)),
            ("value_range", location(self.offset, self.offset + b.len())),
            ("opaque_sha256", hash(b)),
            ("value", value),
        ])
    }
}

impl Message<'_> {
    pub fn kind(&self) -> u8 {
        self.kind
    }
    pub fn transaction_id(&self) -> Option<u32> {
        match self.header {
            Header::Transaction(n) => Some(n),
            Header::Relay { .. } => None,
        }
    }
    pub fn json(&self) -> Json {
        let names = [
            "",
            "solicit",
            "advertise",
            "request",
            "confirm",
            "renew",
            "rebind",
            "reply",
            "release",
            "decline",
            "reconfigure",
            "information_request",
            "relay_forward",
            "relay_reply",
        ];
        let mut fields = vec![
            ("type", self.kind.into()),
            ("name", names[usize::from(self.kind)].into()),
        ];
        match self.header {
            Header::Transaction(id) => fields.push(("transaction_id", id.into())),
            Header::Relay { hops, link, peer } => fields.extend([
                ("hop_count", hops.into()),
                ("link_address", link.to_string().into()),
                ("peer_address", peer.to_string().into()),
            ]),
        }
        fields.push(("options", render(&self.options)));
        Json::object(fields)
    }
}
