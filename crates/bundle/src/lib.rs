#![forbid(unsafe_code)]
//! Transaction evidence from a bounded snapshot or a verified session export.
mod build;
mod fields;
pub mod model;
mod observed;
mod overlay;
pub mod reference;
pub mod rows;
mod scope;
mod source;
pub mod verify;
pub use build::{capture, mapped_capture, mapped_replay, replay};
use pcap_evidence_core::{hex, json::Json as J, sha256, Error, ErrorCode, Result};
use reference::{Derived, Kind, Reference, References, Span};
use std::collections::{BTreeMap, BTreeSet};
pub type Digest = [u8; 32];
fn name(d: &Digest) -> String {
    hex::encode(d)
}
fn hash(data: &[u8]) -> Digest {
    sha256::digest(data)
}
fn bad(field: &'static str) -> Error {
    Error::new(
        ErrorCode::InvalidIndex,
        0,
        field,
        "inconsistent transaction evidence",
    )
}
fn ids(values: &[Digest]) -> J {
    J::array(values.iter().map(|d| J::string(name(d))))
}
pub const MAX_BYTES: usize = 64 << 20;
pub const MAX_OUTPUT: usize = 64 << 20;
pub const MAX_REQUEST: usize = 1 << 20;
/// Stream ranges and witnesses swept for one flow. A bundle keeps a few.
const MAX_FLOW_RANGES: usize = 1 << 18;
/// References in one bundle.
const MAX_REFERENCES: usize = 4096;
pub const PRODUCER: &str = "pcap-evidence-bundle";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug)]
pub struct Bundle {
    digest: Digest,
    references: References,
    fields: Vec<Field>,
    document: J,
    ranges: BTreeMap<u32, std::path::PathBuf>,
    metadata: BTreeMap<u64, Vec<(u64, u32, Digest)>>,
}
#[derive(Clone, Debug)]
pub struct Field {
    pub name: String,
    pub role: String,
    pub value: J,
    pub reference: Digest,
    pub witnesses: Vec<Digest>,
    pub address: Option<u32>,
    pub address_reference: Option<Digest>,
}
impl Field {
    fn json(&self) -> J {
        J::object([
            ("name", self.name.as_str().into()),
            ("value", self.value.clone()),
            ("role", self.role.as_str().into()),
            ("status", "observed".into()),
            ("reference", name(&self.reference).into()),
            ("witnesses", ids(&self.witnesses)),
            ("address", self.address.map_or(J::Null, J::from)),
            (
                "address_reference",
                self.address_reference
                    .as_ref()
                    .map_or(J::Null, |id| name(id).into()),
            ),
        ])
    }
}
impl Bundle {
    pub fn digest(&self) -> Digest {
        self.digest
    }
    pub fn references(&self) -> &References {
        &self.references
    }
    pub fn fields(&self) -> &[Field] {
        &self.fields
    }

    pub fn json(&self) -> &J {
        &self.document
    }
}
pub fn render(bundles: Vec<Bundle>) -> Result<String> {
    J::object([("bundles", J::array(bundles.into_iter().map(|b| b.document)))])
        .encode_bounded_line(MAX_OUTPUT)
        .map_err(|_| Error::limit("rendered_output_bytes"))
}
struct Book<'a> {
    packets: &'a [source::Packet<'a>],
    refs: References,
    locations: BTreeMap<Digest, (u64, usize)>,
    used: BTreeSet<u64>,
    profile: Digest,
    limit: (usize, &'static str),
}
impl<'a> Book<'a> {
    fn new(packets: &'a [source::Packet<'a>], limit: (usize, &'static str)) -> Self {
        Self {
            packets,
            refs: BTreeMap::new(),
            locations: BTreeMap::new(),
            used: BTreeSet::new(),
            profile: hash(b"snapshot-transaction-scope-v2"),
            limit,
        }
    }
    /// Carry a witness over from the sweep of the entire flow.
    fn adopt(&mut self, flow: &Book<'_>, id: &Digest) -> Result<()> {
        let at = flow.locations[id];
        self.insert(flow.refs[id].clone())?;
        self.locations.insert(*id, at);
        self.used.insert(at.0);
        Ok(())
    }
    fn insert(&mut self, r: Reference) -> Result<Digest> {
        let id = r.digest()?;
        if self.refs.insert(id, r).is_none() && self.refs.len() > self.limit.0 {
            return Err(Error::limit(self.limit.1));
        }
        Ok(id)
    }
    fn span(&mut self, packet: u64, start: usize, length: usize) -> Result<Digest> {
        let original = self
            .packets
            .get(packet.wrapping_sub(1) as usize)
            .ok_or_else(|| bad("packet"))?;
        let data = original
            .bytes
            .get(start..)
            .and_then(|v| v.get(..length))
            .ok_or_else(|| bad("packet_offset"))?;
        let mut span = original.span.clone();
        span.packet_offset = u32::try_from(start).map_err(|_| bad("packet_offset"))?;
        span.length = u32::try_from(length).map_err(|_| bad("field_length"))?;
        span.bytes_sha256 = hash(data);
        let id = self.insert(Reference::Span(span))?;
        self.locations.insert(id, (packet, start));
        self.used.insert(packet);
        Ok(id)
    }
    fn derived(
        &mut self,
        kind: Kind,
        inputs: Vec<Digest>,
        parameters: BTreeMap<String, String>,
        output_sha256: Digest,
    ) -> Result<Digest> {
        self.insert(Reference::Derived(Derived {
            kind,
            component: PRODUCER.into(),
            version: VERSION.into(),
            profile_sha256: self.profile,
            inputs,
            model: None,
            parameters,
            output_sha256,
        }))
    }
}
