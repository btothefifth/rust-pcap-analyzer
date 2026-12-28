//! A chain is explicit. Its header and each rotation have independent identities,
//! so appending a member cannot invalidate earlier checkpoint bindings.
//!
//! The portable file is `PCCHN001`, canonical UTF-8 JSON, then SHA-256 over the
//! file domain and all preceding bytes. The header and member seals inside the
//! JSON cover typed, length-delimited binary fields, independent of JSON layout.
use crate::config::IndexEncoder;
use crate::{Error, ErrorCode, ObjectIdentity, Result};
use pcap_evidence_core::capture::{Record, RecordKind};
use pcap_evidence_core::wire::Scope;
use pcap_evidence_core::{publish, sealed};
use std::collections::BTreeSet;
use std::path::Path;

mod line;
mod projection;
#[cfg(test)]
mod tests;

pub use line::{Line, MAX_TOLERANCE_NS};

const MAGIC: &[u8; 8] = b"PCCHN001";
const FILE_DOMAIN: &[u8] = b"pcap-evidence.capture-chain.v1\0";
const HEADER_DOMAIN: &[u8] = b"pcap-evidence.capture-chain.header.v1\0";
/// The header of a chain with lines. One without them keeps the name that it always had.
const LINES_DOMAIN: &[u8] = b"pcap-evidence.capture-chain.header.v2\0";
const MEMBER_DOMAIN: &[u8] = b"pcap-evidence.capture-chain.member.v1\0";
const MAX_TEXT: usize = 4096;
const MAX_INTERFACES: usize = 4096;
const MAX_MEMBERS: usize = 16_384;
const MAX_MAPPINGS: usize = 65_536;
/// The maximum file length, including any envelope.
pub const MAX_DECLARATION_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Declaration {
    pub header: Header,
    /// Sequence numbers start at one. A missing object still has an entry.
    pub members: Vec<Member>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Header {
    pub capture_point: String,
    pub epoch: [u8; 32],
    /// In strictly increasing logical ID order.
    pub interfaces: Vec<LogicalInterface>,
    /// Two of these interfaces each that are the two directions of one line, in strictly
    /// increasing ID order. Nothing else joins what two interfaces recorded.
    pub lines: Vec<Line>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogicalInterface {
    pub id: u32,
    pub link_type: u32,
    pub name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Member {
    pub sequence: u32,
    pub object: ObjectIdentity,
    pub expected_sha256: Option<[u8; 32]>,
    /// In strictly increasing (section, interface) order.
    pub mappings: Vec<Mapping>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping {
    pub section: u32,
    pub interface: u32,
    pub logical: u32,
}

impl Mapping {
    fn local(&self) -> (u32, u32) {
        (self.section, self.interface)
    }
}

fn bad(message: &'static str) -> Error {
    Error::new(ErrorCode::InvalidIndex, 0, "chain_declaration", message)
}

fn mismatch(offset: u64, message: &'static str) -> Error {
    Error::new(
        ErrorCode::SourceMismatch,
        offset,
        "chain_interface",
        message,
    )
}

impl Header {
    pub fn validate(&self) -> Result<()> {
        if !(1..=MAX_TEXT).contains(&self.capture_point.len()) {
            return Err(bad("a capture point must have 1 to 4096 bytes"));
        }
        if !(1..=MAX_INTERFACES).contains(&self.interfaces.len())
            || !self.interfaces.windows(2).all(|w| w[0].id < w[1].id)
        {
            return Err(bad("expected 1 to 4096 logical interfaces in ID order"));
        }
        for item in &self.interfaces {
            if item.link_type > u32::from(u16::MAX)
                || item
                    .name
                    .as_ref()
                    .is_some_and(|s| !(1..=MAX_TEXT).contains(&s.len()))
            {
                return Err(bad("invalid logical interface link type or name"));
            }
        }
        line::validate(self)
    }

    fn interface(&self, id: u32) -> Result<&LogicalInterface> {
        self.interfaces
            .binary_search_by_key(&id, |i| i.id)
            .map(|i| &self.interfaces[i])
            .map_err(|_| bad("unknown logical interface"))
    }

    pub fn digest(&self) -> Result<[u8; 32]> {
        self.validate()?;
        let mut e = IndexEncoder::default();
        e.text(&self.capture_point)?;
        e.hash(&self.epoch);
        e.u32(self.interfaces.len() as u32);
        for item in &self.interfaces {
            e.u32(item.id);
            e.u32(item.link_type);
            e.u8(u8::from(item.name.is_some()));
            if let Some(name) = &item.name {
                e.text(name)?;
            }
        }
        if self.lines.is_empty() {
            return Ok(sealed::digest(&[HEADER_DOMAIN, &e.0]));
        }
        e.u32(self.lines.len() as u32);
        self.lines.iter().for_each(|line| line.encode(&mut e));
        Ok(sealed::digest(&[LINES_DOMAIN, &e.0]))
    }
}

impl Member {
    fn validate_entry(&self) -> Result<()> {
        self.object.validate()?;
        if self.sequence == 0 {
            return Err(bad("member sequences start at one"));
        }
        if !(1..=MAX_MAPPINGS).contains(&self.mappings.len())
            || !self
                .mappings
                .windows(2)
                .all(|w| w[0].local() < w[1].local())
        {
            return Err(bad(
                "expected distinct mappings in section and interface order",
            ));
        }
        // Two interfaces in the same section remain separate observation points.
        let mut targets = BTreeSet::new();
        for m in &self.mappings {
            if !targets.insert((m.section, m.logical)) {
                return Err(bad(
                    "two interfaces in a section map to one logical interface",
                ));
            }
        }
        Ok(())
    }

    fn validate_against(&self, header: &Header) -> Result<()> {
        self.validate_entry()?;
        for mapping in &self.mappings {
            header.interface(mapping.logical)?;
        }
        Ok(())
    }

    pub fn validate(&self, header: &Header) -> Result<()> {
        header.validate()?;
        self.validate_against(header)
    }

    pub fn digest(&self) -> Result<[u8; 32]> {
        self.validate_entry()?;
        let mut e = IndexEncoder::default();
        e.u32(self.sequence);
        self.object.encode(&mut e)?;
        e.u8(u8::from(self.expected_sha256.is_some()));
        if let Some(digest) = &self.expected_sha256 {
            e.hash(digest);
        }
        e.u32(self.mappings.len() as u32);
        for m in &self.mappings {
            e.u32(m.section);
            e.u32(m.interface);
            e.u32(m.logical);
        }
        Ok(sealed::digest(&[MEMBER_DOMAIN, &e.0]))
    }
}

impl Declaration {
    pub fn validate(&self) -> Result<()> {
        self.header.validate()?;
        if !(1..=MAX_MEMBERS).contains(&self.members.len()) {
            return Err(bad("expected 1 to 16384 declared members"));
        }
        let mut remaining = MAX_MAPPINGS;
        let mut objects = BTreeSet::new();
        for (index, member) in self.members.iter().enumerate() {
            if member.sequence as usize != index + 1 {
                return Err(bad("member sequences must be contiguous from one"));
            }
            remaining = remaining
                .checked_sub(member.mappings.len())
                .ok_or_else(|| Error::limit("chain_mappings"))?;
            member.validate_against(&self.header)?;
            let object = &member.object;
            if !objects.insert((&object.store, &object.key, &object.version)) {
                return Err(bad("repeated object version"));
            }
        }
        Ok(())
    }

    /// Read either a portable file or a caller's JSON declaration.
    pub fn read(path: &Path) -> Result<Self> {
        let bytes = publish::read_bounded(path, MAX_DECLARATION_BYTES)?;
        if bytes.starts_with(MAGIC) {
            return Self::decode(&bytes);
        }
        Self::from_json(std::str::from_utf8(&bytes).map_err(|_| bad("expected UTF-8 JSON"))?)
    }

    pub fn write_new(&self, path: &Path) -> Result<()> {
        publish::write_new(path, &self.encode()?)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let json = self
            .json()?
            .encode_bounded(MAX_DECLARATION_BYTES - MAGIC.len() - 32)?;
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(json.as_bytes());
        let seal = sealed::digest(&[FILE_DOMAIN, &bytes]);
        bytes.extend_from_slice(&seal);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_DECLARATION_BYTES {
            return Err(Error::limit("chain_declaration_bytes"));
        }
        if bytes.len() < MAGIC.len() + 32 || !bytes.starts_with(MAGIC) {
            return Err(bad("invalid declaration magic or length"));
        }
        let (body, seal) = bytes.split_at(bytes.len() - 32);
        if sealed::digest(&[FILE_DOMAIN, body]) != seal {
            return Err(bad("declaration seal mismatch"));
        }
        let json =
            std::str::from_utf8(&body[MAGIC.len()..]).map_err(|_| bad("expected UTF-8 JSON"))?;
        let value = Self::from_json(json)?;
        if value.encode()? != bytes {
            return Err(bad("declaration is not canonical"));
        }
        Ok(value)
    }
}

/// Checks all interfaces in capture order, including those with no packets.
/// Only already verified mappings are eligible to rewrite a packet scope.
pub struct InterfaceMap {
    header: Header,
    mappings: Vec<Mapping>,
    seen: usize,
}

impl InterfaceMap {
    pub fn new(header: &Header, member: &Member) -> Result<Self> {
        member.validate(header)?;
        Ok(Self {
            header: header.clone(),
            mappings: member.mappings.clone(),
            seen: 0,
        })
    }

    pub fn record(&mut self, record: &Record<'_>) -> Result<()> {
        let (local, link_type, name) = match record.kind() {
            RecordKind::LegacyHeader(h) => ((0, 0), h.link_word & 0xffff, None),
            RecordKind::Interface(i) => {
                // if_name is IDB option 2. Compare exact bytes without lossy decoding.
                let mut names = record.options().iter().filter(|opt| opt.code == 2);
                let name = names
                    .next()
                    .map(|opt| {
                        record
                            .option_value(opt)
                            .ok_or_else(|| mismatch(record.offset(), "invalid interface name"))
                    })
                    .transpose()?;
                if names.next().is_some() {
                    return Err(mismatch(record.offset(), "duplicate interface name"));
                }
                ((i.section, i.id), i.link_type, name)
            }
            _ => return Ok(()),
        };
        let mapping = self
            .mappings
            .get(self.seen)
            .filter(|m| m.local() == local)
            .ok_or_else(|| mismatch(record.offset(), "capture interface differs from mapping"))?;
        let logical = self.header.interface(mapping.logical)?;
        if link_type != logical.link_type {
            return Err(mismatch(
                record.offset(),
                "link type differs from declaration",
            ));
        }
        if name.is_some() && name != logical.name.as_deref().map(str::as_bytes) {
            return Err(mismatch(
                record.offset(),
                "interface name differs from declaration",
            ));
        }
        self.seen += 1;
        Ok(())
    }

    /// The scope of a connection. A packet of a line belongs to the line.
    pub fn apply(&self, scope: &mut Scope) -> Result<()> {
        scope.interface = self.logical((scope.section, scope.interface))?;
        scope.section = 0;
        self.header.join(scope);
        Ok(())
    }

    pub(crate) fn logical(&self, interface: (u32, u32)) -> Result<u32> {
        self.mappings[..self.seen]
            .binary_search_by_key(&interface, Mapping::local)
            .map(|index| self.mappings[index].logical)
            .map_err(|_| mismatch(0, "scope has no verified interface"))
    }

    pub fn finish(&self) -> Result<()> {
        if self.seen != self.mappings.len() {
            return Err(mismatch(0, "declared interface missing from capture"));
        }
        Ok(())
    }
}
