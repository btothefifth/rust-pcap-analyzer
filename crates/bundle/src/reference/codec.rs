//! The v1 encoding uses fixed-width little-endian scalars and 32-byte
//! digests. Strings and lists have u32 lengths, options a 0/1 presence byte.
//! Each variant follows its struct declaration order, after the two tags.
use super::*;
use pcap_evidence_core::{codec::Decoder, sealed};
use pcap_evidence_index::config::{IndexCodec, IndexEncoder};

const DOMAIN: &[u8] = b"pcap-evidence.evidence-ref.v1\0";
const VERSION: u8 = 1;
const SPAN: u8 = 0;
const DERIVED: u8 = 1;

impl Reference {
    pub fn digest(&self) -> Result<Digest> {
        Ok(sealed::digest(&[DOMAIN, &self.encode()?]))
    }

    fn validate(&self) -> Result<()> {
        match self {
            Self::Span(s) => {
                if let Some(object) = &s.object {
                    object
                        .validate()
                        .map_err(|_| malformed("object_identity"))?;
                }
                if s.frame == 0 {
                    return Err(malformed("frame"));
                }
                if s.record_offset
                    .checked_add(u64::from(s.record_length))
                    .is_none()
                {
                    return Err(malformed("record_range"));
                }
                let end =
                    u64::from(s.data_offset) + u64::from(s.packet_offset) + u64::from(s.length);
                if s.length == 0 || end > u64::from(s.record_length) {
                    return Err(malformed("packet_range"));
                }
            }
            Self::Derived(d) => {
                if d.component.is_empty() || d.version.is_empty() {
                    return Err(malformed("producer"));
                }
                if let Some(m) = &d.model {
                    if m.id.is_empty()
                        || m.version.is_empty()
                        || m.scope.is_empty()
                        || m.time_rule.is_empty()
                    {
                        return Err(malformed("model"));
                    }
                }
                if d.parameters.contains_key("") {
                    return Err(malformed("parameter_name"));
                }
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut e = IndexEncoder::default();
        e.u8(VERSION);
        match self {
            Self::Span(s) => {
                e.u8(SPAN);
                e.u8(u8::from(s.object.is_some()));
                if let Some(object) = &s.object {
                    object.encode(&mut e)?;
                }
                e.hash(&s.source_sha256);
                e.u32(s.member);
                e.u64(s.frame);
                e.u64(s.record_offset);
                e.u32(s.record_length);
                e.hash(&s.record_sha256);
                e.u32(s.data_offset);
                e.u32(s.packet_offset);
                e.u32(s.length);
                e.hash(&s.bytes_sha256);
            }
            Self::Derived(d) => {
                e.u8(DERIVED);
                e.u8(d.kind as u8);
                e.text(&d.component)?;
                e.text(&d.version)?;
                e.hash(&d.profile_sha256);
                e.u32(u32::try_from(d.inputs.len()).map_err(|_| malformed("input_count"))?);
                for input in &d.inputs {
                    e.hash(input);
                }
                e.u8(u8::from(d.model.is_some()));
                if let Some(m) = &d.model {
                    e.text(&m.id)?;
                    e.text(&m.version)?;
                    e.hash(&m.sha256);
                    e.text(&m.scope)?;
                    e.text(&m.time_rule)?;
                }
                e.u32(u32::try_from(d.parameters.len()).map_err(|_| malformed("parameter_count"))?);
                for (k, v) in &d.parameters {
                    e.text(k)?;
                    e.text(v)?;
                }
                e.hash(&d.output_sha256);
            }
        }
        Ok(e.0)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let result = decode(bytes).map_err(|e| {
            Error::new(
                ErrorCode::InvalidIndex,
                e.offset,
                "malformed_reference",
                e.detail,
            )
        })?;
        result.validate()?;
        Ok(result)
    }
}

// Never reserve a collection based on an unchecked count from the input.
// Decoder::text checks the declared size against the slice before allocating.
fn decode(bytes: &[u8]) -> Result<Reference> {
    let mut r = Decoder::<IndexCodec>::new(bytes);
    if r.u8()? != VERSION {
        return Err(malformed("version"));
    }
    let reference = match r.u8()? {
        SPAN => Reference::Span(Span {
            object: if r.boolean()? {
                Some(ObjectIdentity {
                    store: r.text(4096)?,
                    key: r.text(4096)?,
                    version: r.text(4096)?,
                })
            } else {
                None
            },
            source_sha256: r.hash()?,
            member: r.u32()?,
            frame: r.u64()?,
            record_offset: r.u64()?,
            record_length: r.u32()?,
            record_sha256: r.hash()?,
            data_offset: r.u32()?,
            packet_offset: r.u32()?,
            length: r.u32()?,
            bytes_sha256: r.hash()?,
        }),
        DERIVED => {
            let kind = match r.u8()? {
                1 => Kind::Field,
                2 => Kind::Undecoded,
                3 => Kind::Pairing,
                4 => Kind::Interpretation,
                5 => Kind::Address,
                _ => return Err(malformed("kind")),
            };
            let component = r.text(bytes.len())?;
            let version = r.text(bytes.len())?;
            let profile_sha256 = r.hash()?;
            let mut inputs = Vec::new();
            for _ in 0..r.u32()? {
                inputs.push(r.hash()?);
            }
            let model = if r.boolean()? {
                Some(Model {
                    id: r.text(bytes.len())?,
                    version: r.text(bytes.len())?,
                    sha256: r.hash()?,
                    scope: r.text(bytes.len())?,
                    time_rule: r.text(bytes.len())?,
                })
            } else {
                None
            };
            let mut parameters = BTreeMap::new();
            for _ in 0..r.u32()? {
                let key = r.text(bytes.len())?;
                if parameters
                    .last_key_value()
                    .is_some_and(|(previous, _)| previous >= &key)
                {
                    return Err(malformed("parameter_order"));
                }
                parameters.insert(key, r.text(bytes.len())?);
            }
            Reference::Derived(Derived {
                kind,
                component,
                version,
                profile_sha256,
                inputs,
                model,
                parameters,
                output_sha256: r.hash()?,
            })
        }
        _ => return Err(malformed("type")),
    };
    r.finish()?;
    Ok(reference)
}
