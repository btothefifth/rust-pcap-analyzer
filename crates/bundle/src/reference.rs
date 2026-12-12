//! Evidence references carry the identity of the record or the full recipe
//! for a result. JSON renders these values, while the binary form fixes their
//! identity independently of any JSON serializer.
mod codec;
mod resolve;
#[cfg(test)]
mod tests;

use crate::{name, Digest};
use pcap_evidence_core::{json::Json, Error, ErrorCode, Result};
use pcap_evidence_index::ObjectIdentity;
use std::collections::BTreeMap;

pub use resolve::{
    rendered, resolve, witnesses, Basis, Budget, Checks, Outcome, Reproduction, Results,
};

pub type References = BTreeMap<Digest, Reference>;

#[derive(Clone, Debug, PartialEq, Eq)]
// Clippy 1.85 estimates Derived at zero bytes. On x86_64 these variants
// measure 208 and 296 bytes, so boxing Span only adds an allocation.
#[allow(clippy::large_enum_variant)]
pub enum Reference {
    Span(Span),
    Derived(Derived),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    /// Absent for a local source identified by its digest.
    pub object: Option<ObjectIdentity>,
    pub source_sha256: Digest,
    pub member: u32,
    pub frame: u64,
    pub record_offset: u64,
    pub record_length: u32,
    pub record_sha256: Digest,
    /// Start of packet data, relative to the enclosing record.
    pub data_offset: u32,
    /// Start of the witnessed bytes, relative to the packet data.
    pub packet_offset: u32,
    pub length: u32,
    pub bytes_sha256: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Derived {
    pub kind: Kind,
    pub component: String,
    pub version: String,
    pub profile_sha256: Digest,
    /// Order and multiplicity belong to the producer's input contract.
    pub inputs: Vec<Digest>,
    pub model: Option<Model>,
    /// Key order is canonical, regardless of insertion order.
    pub parameters: BTreeMap<String, String>,
    pub output_sha256: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Model {
    pub id: String,
    pub version: String,
    pub sha256: Digest,
    pub scope: String,
    pub time_rule: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Field = 1,
    Undecoded = 2,
    Pairing = 3,
    Interpretation = 4,
    Address = 5,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Field => "field",
            Self::Undecoded => "undecoded",
            Self::Pairing => "pairing",
            Self::Interpretation => "interpretation",
            Self::Address => "address",
        }
    }
}

fn malformed(reason: &'static str) -> Error {
    Error::new(ErrorCode::InvalidIndex, 0, "malformed_reference", reason)
}

impl Reference {
    pub fn json(&self) -> Result<Json> {
        let mut fields = vec![
            ("schema", "pcap-evidence.evidence-ref.v1".into()),
            ("sha256", name(&self.digest()?).into()),
        ];
        match self {
            Self::Span(s) => fields.extend([
                ("type", "span".into()),
                (
                    "object",
                    s.object.as_ref().map_or(Json::Null, ObjectIdentity::json),
                ),
                ("source_sha256", name(&s.source_sha256).into()),
                ("member", s.member.into()),
                ("frame", Json::int(s.frame)),
                ("record_offset", Json::int(s.record_offset)),
                ("record_length", s.record_length.into()),
                ("record_sha256", name(&s.record_sha256).into()),
                ("data_offset", s.data_offset.into()),
                ("packet_offset", s.packet_offset.into()),
                ("length", s.length.into()),
                ("bytes_sha256", name(&s.bytes_sha256).into()),
            ]),
            Self::Derived(d) => fields.extend([
                ("type", "derived".into()),
                ("kind", d.kind.as_str().into()),
                ("component", d.component.as_str().into()),
                ("version", d.version.as_str().into()),
                ("profile_sha256", name(&d.profile_sha256).into()),
                (
                    "inputs",
                    Json::array(d.inputs.iter().map(|id| name(id).into())),
                ),
                (
                    "model",
                    d.model.as_ref().map_or(Json::Null, |m| {
                        Json::object([
                            ("id", m.id.as_str().into()),
                            ("version", m.version.as_str().into()),
                            ("sha256", name(&m.sha256).into()),
                            ("scope", m.scope.as_str().into()),
                            ("time_rule", m.time_rule.as_str().into()),
                        ])
                    }),
                ),
                (
                    "parameters",
                    Json::array(d.parameters.iter().map(|(k, v)| {
                        Json::object([("name", k.as_str().into()), ("value", v.as_str().into())])
                    })),
                ),
                ("output_sha256", name(&d.output_sha256).into()),
            ]),
        }
        Ok(Json::object(fields))
    }
}
