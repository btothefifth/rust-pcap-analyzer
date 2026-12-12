//! Passive DNS wire observations for UDP datagrams and length-delimited TCP.
//! Message-relative ranges start at the ID, excluding any TCP length prefix.
//! No resolver behavior or DNSSEC validation is inferred.
mod name;
mod report;

use crate::{
    framing::{bad, be16, be32, over_bound},
    Framer, Framing, ProbeInput, ProbeResult, ProbeStrength, ProbeTransport, Reader, Result,
};
use name::Boundaries;
pub use name::{decode_name, Name};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    ops::Range,
};

const HEADER: usize = 12;
const MAX_RECORDS: usize = 512;
const MAX_COMPONENTS: usize = 1024;
const IN: u16 = 1;
const OPT: u16 = 41;

/// Prefix length in octets, excluded from the declared TCP frame body size.
pub const TCP_PREFIX: usize = 2;

pub struct TcpFramer;
impl Framer for TcpFramer {
    type Defect = crate::Error;

    fn frame(&self, bytes: &[u8]) -> Framing<Self::Defect> {
        if bytes.len() < TCP_PREFIX {
            return Framing::NeedMore {
                minimum_total: TCP_PREFIX,
            };
        }
        let size = usize::from(be16(bytes, 0));
        if size < HEADER {
            return Framing::Invalid(bad("dns_tcp", "short message length"));
        }
        let length = TCP_PREFIX + size;
        if bytes.len() < length {
            Framing::NeedMore {
                minimum_total: length,
            }
        } else {
            Framing::Unit { length }
        }
    }
}

/// Inspect at most the first message. A complete IN question plus a declared
/// record section is enough to route a large response or malformed record to
/// the decoder. That decoder still has to validate the entire message.
pub fn probe(input: &ProbeInput<'_>) -> ProbeResult {
    let b = input.prefix;
    let (body, examined, incomplete) = match input.transport {
        ProbeTransport::Tcp => match TcpFramer.frame(b) {
            Framing::Invalid(_) => return ProbeResult::NoMatch,
            Framing::NeedMore { minimum_total } if b.len() < TCP_PREFIX + HEADER => {
                return ProbeResult::NeedMore { minimum_total };
            }
            Framing::NeedMore { minimum_total } => (&b[TCP_PREFIX..], b.len(), Some(minimum_total)),
            Framing::Unit { length } => (&b[TCP_PREFIX..length], length, None),
        },
        ProbeTransport::Udp if b.len() < HEADER => {
            return ProbeResult::NeedMore {
                minimum_total: HEADER,
            };
        }
        ProbeTransport::Udp => (b, b.len(), None),
    };
    let matches = |examined_bytes| ProbeResult::Match {
        protocol: "dns",
        strength: ProbeStrength::HeaderStructure,
        examined_bytes,
        reason: "bounded_structural_candidate_not_authenticated_identity",
    };
    if body[3] & 0x40 == 0 && body[2] & 0x78 <= 0x30 {
        if incomplete.is_none() && decode(body).is_ok() {
            return matches(examined);
        }
        if body[2] & 0x78 == 0 && be16(body, 4) == 1 && body[6..12] != [0; 6] {
            if let Ok(q) = question(&mut Boundaries::new(), body, HEADER) {
                if q.name.text() != "." && q.kind != 0 && q.class == IN {
                    let prefix = examined - body.len();
                    return matches(prefix + q.name.wire().end + 4);
                }
            }
        }
    }
    match incomplete {
        Some(minimum_total) => ProbeResult::NeedMore { minimum_total },
        None => ProbeResult::NoMatch,
    }
}

#[derive(Debug)]
pub struct Message<'a> {
    id: u16,
    flags: u16,
    counts: [u16; 4],
    questions: Vec<Question>,
    records: Vec<Record<'a>>,
    extended_rcode: u8,
}

impl<'a> Message<'a> {
    pub fn id(&self) -> u16 {
        self.id
    }
    pub fn flags(&self) -> u16 {
        self.flags
    }
    pub fn opcode(&self) -> u16 {
        (self.flags >> 11) & 15
    }
    pub fn response(&self) -> bool {
        self.flags & 0x8000 != 0
    }
    pub fn truncated(&self) -> bool {
        self.flags & 0x0200 != 0
    }
    /// The full twelve-bit code, including the high octet, if OPT was present.
    pub fn rcode(&self) -> u16 {
        (u16::from(self.extended_rcode) << 4) | (self.flags & 15)
    }
    pub fn questions(&self) -> &[Question] {
        &self.questions
    }
    pub fn records(&self) -> &[Record<'a>] {
        &self.records
    }
    /// Retain the observation even when it violates RFC 9619 §4.
    pub fn invalid_question_count(&self) -> bool {
        self.opcode() == 0 && self.questions.len() > 1
    }
}

#[derive(Debug)]
pub struct Question {
    pub name: Name,
    pub kind: u16,
    pub class: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Section {
    Answer,
    Authority,
    Additional,
}

impl Section {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Answer => "answer",
            Self::Authority => "authority",
            Self::Additional => "additional",
        }
    }
}

#[derive(Debug)]
pub struct Record<'a> {
    pub section: Section,
    pub owner: Name,
    pub kind: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Range<usize>,
    pub value: Rdata<'a>,
    raw: &'a [u8],
}

#[derive(Debug)]
#[non_exhaustive]
pub enum Rdata<'a> {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Name),
    Cname(Name),
    Ptr(Name),
    Mx {
        preference: u16,
        exchange: Name,
    },
    Soa {
        mname: Name,
        rname: Name,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Txt(Vec<&'a [u8]>),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    Opt {
        udp_payload_size: u16,
        extended_rcode: u8,
        version: u8,
        flags: u16,
        /// None when the EDNS version is outside this decoder's scope.
        options: Option<Vec<EdnsOption<'a>>>,
    },
    Opaque(&'a [u8]),
}

#[derive(Debug)]
pub struct EdnsOption<'a> {
    pub code: u16,
    pub data: &'a [u8],
}

fn question(names: &mut Boundaries, b: &[u8], start: usize) -> Result<Question> {
    let name = names.read(b, start)?;
    let p = name.wire().end;
    if b.len() - p < 4 {
        return Err(bad("dns_question", "truncated question"));
    }
    Ok(Question {
        name,
        kind: be16(b, p),
        class: be16(b, p + 2),
    })
}

/// Decode exactly one DNS message, with no transport framing or trailing bytes.
pub fn decode(b: &[u8]) -> Result<Message<'_>> {
    if b.len() < HEADER {
        return Err(bad("dns", "truncated header"));
    }
    if b.len() > usize::from(u16::MAX) {
        return Err(over_bound("dns_message_bytes", usize::from(u16::MAX)));
    }
    let flags = be16(b, 2);
    if flags & 0x0040 != 0 {
        return Err(bad("dns_flags", "reserved Z bit set"));
    }
    let counts = [be16(b, 4), be16(b, 6), be16(b, 8), be16(b, 10)];
    if counts.iter().map(|&n| usize::from(n)).sum::<usize>() > MAX_RECORDS {
        return Err(over_bound("dns_records", MAX_RECORDS));
    }
    let mut names = Boundaries::new();
    let mut p = HEADER;
    let mut questions = Vec::new();
    for _ in 0..counts[0] {
        let q = question(&mut names, b, p)?;
        p = q.name.wire().end + 4;
        questions.push(q);
    }
    let mut records = Vec::new();
    let mut extended_rcode = None;
    let mut components = MAX_COMPONENTS;
    for (section, n) in [
        (Section::Answer, counts[1]),
        (Section::Authority, counts[2]),
        (Section::Additional, counts[3]),
    ] {
        for _ in 0..n {
            let owner = names.read(b, p)?;
            p = owner.wire().end;
            if b.len() - p < 10 {
                return Err(bad("dns_rr", "short record header"));
            }
            let kind = be16(b, p);
            let class = be16(b, p + 2);
            let ttl = be32(b, p + 4);
            let len = usize::from(be16(b, p + 8));
            p += 10;
            let end = p + len;
            let raw = b
                .get(p..end)
                .ok_or_else(|| bad("dns_rdata", "short RDATA"))?;
            let value = if kind == OPT {
                if section != Section::Additional
                    || extended_rcode.is_some()
                    || owner.wire().len() != 1
                {
                    return Err(bad(
                        "dns_opt",
                        "expected a single root-owned OPT in additional",
                    ));
                }
                let [high, version, hi, lo] = ttl.to_be_bytes();
                extended_rcode = Some(high);
                Rdata::Opt {
                    udp_payload_size: class,
                    extended_rcode: high,
                    version,
                    flags: u16::from_be_bytes([hi, lo]),
                    options: (version == 0)
                        .then(|| options(raw, &mut components))
                        .transpose()?,
                }
            } else if flags & 0x7800 == 0x2800 && matches!(class, 254 | 255) && raw.is_empty() {
                // RFC 2136 §§2.4–2.5: some UPDATE prerequisites and deletions
                // deliberately carry no RDATA, even for a name-bearing type.
                Rdata::Opaque(raw)
            } else {
                rdata(&mut names, &b[..end], p, kind, class, &mut components)?
            };
            records.push(Record {
                section,
                owner,
                kind,
                class,
                ttl,
                rdata: p..end,
                value,
                raw,
            });
            p = end;
        }
    }
    if p != b.len() {
        return Err(bad("dns", "unexplained trailing bytes"));
    }
    Ok(Message {
        id: be16(b, 0),
        flags,
        counts,
        questions,
        records,
        extended_rcode: extended_rcode.unwrap_or(0),
    })
}

fn final_name(names: &mut Boundaries, b: &[u8], start: usize, field: &'static str) -> Result<Name> {
    let name = names.read(b, start)?;
    if name.wire().end != b.len() {
        return Err(bad(field, "name does not fill RDATA"));
    }
    Ok(name)
}

/// The slice ends at the current RDATA boundary, even in a multi-record message.
fn rdata<'a>(
    names: &mut Boundaries,
    b: &'a [u8],
    p: usize,
    kind: u16,
    class: u16,
    components: &mut usize,
) -> Result<Rdata<'a>> {
    let data = &b[p..];
    Ok(match kind {
        1 if class == IN => {
            let address: [u8; 4] = data
                .try_into()
                .map_err(|_| bad("dns_a", "expected 4 octets"))?;
            Rdata::A(address.into())
        }
        28 if class == IN => {
            let address: [u8; 16] = data
                .try_into()
                .map_err(|_| bad("dns_aaaa", "expected 16 octets"))?;
            Rdata::Aaaa(address.into())
        }
        2 => Rdata::Ns(final_name(names, b, p, "dns_rdata")?),
        5 => Rdata::Cname(final_name(names, b, p, "dns_rdata")?),
        12 => Rdata::Ptr(final_name(names, b, p, "dns_rdata")?),
        15 => {
            if data.len() < 3 {
                return Err(bad("dns_mx", "short MX RDATA"));
            }
            Rdata::Mx {
                preference: be16(data, 0),
                exchange: final_name(names, b, p + 2, "dns_mx")?,
            }
        }
        6 => {
            let mname = names.read(b, p)?;
            let rname = names.read(b, mname.wire().end)?;
            let numbers = &b[rname.wire().end..];
            if numbers.len() != 20 {
                return Err(bad("dns_soa", "expected five 32-bit fields"));
            }
            Rdata::Soa {
                mname,
                rname,
                serial: be32(numbers, 0),
                refresh: be32(numbers, 4),
                retry: be32(numbers, 8),
                expire: be32(numbers, 12),
                minimum: be32(numbers, 16),
            }
        }
        16 => {
            let mut strings = Vec::new();
            let mut reader = Reader::new(data);
            while !reader.is_empty() {
                charge(components)?;
                let n = reader.u8().map_err(|_| bad("dns_txt", "missing length"))?;
                strings.push(
                    reader
                        .take(usize::from(n))
                        .map_err(|_| bad("dns_txt", "short string"))?,
                );
            }
            if strings.is_empty() {
                return Err(bad("dns_txt", "expected at least one string"));
            }
            Rdata::Txt(strings)
        }
        33 => {
            if data.len() < 7 {
                return Err(bad("dns_srv", "short SRV RDATA"));
            }
            let target = final_name(names, b, p + 6, "dns_srv")?;
            if target.ranges().len() != 1 {
                return Err(bad("dns_srv", "compressed target outside RFC 2782"));
            }
            Rdata::Srv {
                priority: be16(data, 0),
                weight: be16(data, 2),
                port: be16(data, 4),
                target,
            }
        }
        _ => Rdata::Opaque(data),
    })
}

fn charge(components: &mut usize) -> Result<()> {
    *components = components
        .checked_sub(1)
        .ok_or_else(|| over_bound("dns_components", MAX_COMPONENTS))?;
    Ok(())
}

fn options<'a>(data: &'a [u8], components: &mut usize) -> Result<Vec<EdnsOption<'a>>> {
    let mut options = Vec::new();
    let mut reader = Reader::new(data);
    while !reader.is_empty() {
        charge(components)?;
        let header = reader
            .take(4)
            .map_err(|_| bad("dns_option", "short option header"))?;
        let data = reader
            .take(usize::from(be16(header, 2)))
            .map_err(|_| bad("dns_option", "short option data"))?;
        options.push(EdnsOption {
            code: be16(header, 0),
            data,
        });
    }
    Ok(options)
}
