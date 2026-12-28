//! A committed receipt identifies the sealed checkpoint. Its first field
//! repeats the context in canonical form so a checkpoint cannot be moved
//! between member positions, interface declarations or analysis profiles.
use super::{
    bad,
    cursor::{Entry, Status},
    declaration::{Header, Member},
    Digest,
};
use crate::{
    build::{
        member::{hash, Carry},
        FORMAT_REVISION, RANGE_INDEX, RECEIPT, SESSIONS, SESSION_FRAMES, UNASSIGNED,
    },
    config::{IndexCodec, IndexEncoder},
    range::RangeIndex,
    receipt::Receipt,
    Error, ErrorCode, IndexConfig, Result,
};
use pcap_evidence_core::{codec::Decoder, hex, json::Json, publish, sealed, sha256};
use std::path::Path;

pub const CHECKPOINT: &str = "checkpoint.bin";
pub const BINDING: &str = "member.json";
/// Version 2 has a last part that version 1 lacks. It is written only where there is something to
/// say there, and an earlier program refuses it instead of losing that.
const FORMATS: [sealed::Format; 2] = [
    format(1, b"pcap-evidence.chain-checkpoint.v1\0"),
    format(2, b"pcap-evidence.chain-checkpoint.v2\0"),
];
const fn format(version: u16, domain: &'static [u8]) -> sealed::Format {
    sealed::Format {
        magic: b"PCCHAIN1",
        version,
        domain,
        error: |_| bad("checkpoint_seal"),
    }
}
pub(super) const MAX_RECEIPT: usize = 256 * 1024;
// A finite read bound independent of a caller's local disk capacity.
const MAX_STATE: usize = 256 << 20;

pub(super) struct Context<'a> {
    pub header: &'a Header,
    pub member: &'a Member,
    pub declaration: Digest,
    pub revision: u64,
    pub predecessor: Option<Digest>,
    pub config: &'a IndexConfig,
}

fn hex_json(d: Digest) -> Json {
    hex::encode(&d).into()
}

impl Context<'_> {
    pub(super) fn config(&self) -> IndexConfig {
        let mut config = self.config.clone();
        config.object = self.member.object.clone();
        config
    }

    pub(super) fn check_source(&self, dir: &Path, digest: Digest) -> Result<()> {
        let bytes = publish::read_bounded(&dir.join(BINDING), MAX_RECEIPT)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| bad("chain_receipt"))?;
        if Receipt::parse(text.trim_end())?.raw("context.source_sha256")?
            != hex_json(digest).encode()
        {
            return Err(bad("checkpoint_source"));
        }
        Ok(())
    }

    pub(super) fn run(&self, gap: bool) -> Result<Digest> {
        Ok(sealed::digest(&[
            b"member-index.v1\0",
            &self.declaration,
            &self.config.profile_digest()?,
            &FORMAT_REVISION.to_le_bytes(),
            &self.revision.to_le_bytes(),
            &[gap as u8],
            self.predecessor.as_ref().map_or(&[], |d| d.as_slice()),
        ]))
    }

    fn binding(&self, source: Option<Digest>, clock_boundary: bool) -> Result<Json> {
        Ok(Json::object([
            ("schema", "pcap-evidence.chain-checkpoint.v1".into()),
            ("format_revision", FORMAT_REVISION.into()),
            ("capture_point", self.header.capture_point.as_str().into()),
            ("epoch", hex_json(self.header.epoch)),
            ("revision", Json::int(self.revision)),
            ("member", self.member.sequence.into()),
            ("header_sha256", hex_json(self.header.digest()?)),
            ("entry_sha256", hex_json(self.member.digest()?)),
            ("declaration_sha256", hex_json(self.declaration)),
            ("object", self.member.object.json()),
            ("source_sha256", source.map_or(Json::Null, hex_json)),
            ("predecessor", self.predecessor.map_or(Json::Null, hex_json)),
            ("profile_sha256", hex_json(self.config.profile_digest()?)),
            (
                "boundary",
                if source.is_none() {
                    "chain_gap".into()
                } else if clock_boundary {
                    "time_reversal".into()
                } else {
                    Json::Null
                },
            ),
        ]))
    }

    fn check(&self, binding: &str, status: Status) -> Result<()> {
        let b = Receipt::parse(binding)?;
        for (field, digest, reason) in [
            ("epoch", self.header.epoch, "checkpoint_epoch"),
            (
                "header_sha256",
                self.header.digest()?,
                "checkpoint_declaration_mismatch",
            ),
            (
                "entry_sha256",
                self.member.digest()?,
                "checkpoint_declaration_mismatch",
            ),
            (
                "declaration_sha256",
                self.declaration,
                "checkpoint_declaration_mismatch",
            ),
            (
                "profile_sha256",
                self.config.profile_digest()?,
                "checkpoint_profile",
            ),
        ] {
            if b.raw(field)? != hex_json(digest).encode() {
                return Err(bad(reason));
            }
        }
        if b.raw("predecessor")? != self.predecessor.map_or(Json::Null, hex_json).encode() {
            return Err(bad("checkpoint_predecessor"));
        }
        let source = match status {
            Status::Gap => None,
            Status::Committed => {
                let digest = hex::decode_array::<32>(b.raw("source_sha256")?.trim_matches('"'))
                    .ok_or_else(|| bad("checkpoint_source"))?;
                if self.member.expected_sha256.is_some_and(|v| v != digest) {
                    return Err(bad("checkpoint_source"));
                }
                Some(digest)
            }
        };
        if binding
            != self
                .binding(source, b.raw("boundary")? == "\"time_reversal\"")?
                .encode()
        {
            return Err(bad("checkpoint_binding"));
        }
        Ok(())
    }

    pub(super) fn save(
        &self,
        dir: &Path,
        carry: &Carry,
        source: Option<Digest>,
        clock_boundary: bool,
        used: u64,
        hook: &mut dyn FnMut(super::Step),
    ) -> Result<Entry> {
        let binding = self.binding(source, clock_boundary)?;
        let text = binding.encode();
        let mut content = IndexEncoder::default();
        content.text(&text)?;
        let more = carry.encode(&mut content)?;
        if content.0.len() > MAX_STATE {
            return Err(Error::limit("chain_checkpoint_bytes"));
        }
        let format = &FORMATS[usize::from(more)];
        let id = hex::encode(&sha256::digest(text.as_bytes()));
        let label = "ledger";
        let work = used
            .checked_add(format.encoded_size(content.0.len(), id.len(), label.len())? as u64)
            .filter(|v| *v <= self.config.max_work_bytes)
            .ok_or_else(|| Error::limit("index_work_bytes"))?;
        let file = dir.join(CHECKPOINT);
        format.seal(&id, label, &content.0)?.write_new(&file)?;
        hook(super::Step::Checkpoint);
        let checkpoint = hash(&file)?;
        let status = if source.is_some() {
            Status::Committed
        } else {
            Status::Gap
        };
        let receipt = Json::object([
            ("schema", "pcap-evidence.chain-receipt.v1".into()),
            ("context", binding),
            ("checkpoint_sha256", hex_json(checkpoint)),
            ("through_frame", Json::int(carry.through)),
            ("predecessor_links_forgotten", Json::int(carry.forgotten())),
            ("artifacts", artifacts(dir, status, true, None)?),
        ])
        .encode()
            + "\n";
        if receipt.len() > MAX_RECEIPT || receipt.len() as u64 > self.config.max_work_bytes - work {
            return Err(Error::limit("index_work_bytes"));
        }
        publish::write_new(&dir.join(BINDING), receipt.as_bytes())?;
        publish::sync_directory(dir)?;
        hook(super::Step::Receipt);
        Ok(Entry {
            revision: self.revision,
            member: self.member.sequence,
            status,
            checkpoint,
            receipt: sha256::digest(receipt.as_bytes()),
        })
    }

    pub(super) fn restore(&self, dir: &Path, entry: Entry, verify_outputs: bool) -> Result<Carry> {
        self.restore_with(dir, entry, |parsed| {
            if verify_outputs {
                check_artifacts(parsed, dir, entry.status, None)?;
            }
            Ok(())
        })
        .map(|(carry, ())| carry)
    }

    pub(super) fn open_ranges(
        &self,
        dir: &Path,
        entry: Entry,
        max_metadata: usize,
    ) -> Result<Option<RangeIndex>> {
        self.restore_with(dir, entry, |parsed| {
            let opened = match entry.status {
                Status::Committed => Some(RangeIndex::open_hashed(
                    &dir.join(RANGE_INDEX),
                    max_metadata,
                )),
                Status::Gap => None,
            };
            // On a malformed index, preserve the existing priority of an
            // artifact mismatch over errors within the index itself.
            let hash = opened
                .as_ref()
                .and_then(|r| r.as_ref().ok())
                .map(|(_, hash)| *hash);
            check_artifacts(parsed, dir, entry.status, hash)?;
            Ok(opened.transpose()?.map(|(index, _)| index))
        })
        .map(|(_, index)| index)
    }

    fn restore_with<T>(
        &self,
        dir: &Path,
        entry: Entry,
        verify: impl FnOnce(&Receipt<'_>) -> Result<T>,
    ) -> Result<(Carry, T)> {
        let receipt = publish::read_bounded(&dir.join(BINDING), MAX_RECEIPT)?;
        if sha256::digest(&receipt) != entry.receipt {
            return Err(bad("chain_receipt"));
        }
        let text = std::str::from_utf8(&receipt).map_err(|_| bad("chain_receipt"))?;
        let parsed = Receipt::parse(text.trim_end())?;
        let binding = parsed.raw("context")?;
        self.check(binding, entry.status)?;
        if parsed.raw("checkpoint_sha256")? != hex_json(entry.checkpoint).encode() {
            return Err(bad("checkpoint_digest"));
        }
        let bounds = sealed::Bounds {
            label: sealed::LabelPolicy {
                max_bytes: 64,
                printable: true,
            },
            source_bytes: MAX_STATE,
        };
        let limit = FORMATS[0].envelope(&bounds)?;
        let bytes = publish::read_bounded(&dir.join(CHECKPOINT), limit)?;
        if sha256::digest(&bytes) != entry.checkpoint {
            return Err(bad("checkpoint_digest"));
        }
        let written =
            |format: &sealed::Format| bytes.get(8..10) == Some(&format.version.to_le_bytes());
        let version = FORMATS.iter().position(written).ok_or_else(|| {
            Error::new(
                ErrorCode::UnsupportedVersion,
                u64::from(entry.member),
                "checkpoint_version",
                "a newer version of this program wrote this chain, and only that can go on with it",
            )
        })?;
        let opened = FORMATS[version].open(&bytes, &bounds)?;
        let mut d = Decoder::<IndexCodec>::new(opened.source);
        if opened.source_id != hex::encode(&sha256::digest(binding.as_bytes()))
            || opened.checkpoint_id != "ledger"
            || d.text(MAX_RECEIPT)? != binding
        {
            return Err(bad("checkpoint_binding"));
        }
        let carry = Carry::decode(&mut d, self.config, entry.member, version > 0)?;
        d.finish()?;
        if parsed.raw("through_frame")? != Json::int(carry.through).encode() {
            return Err(bad("checkpoint_frames"));
        }
        Ok((carry, verify(&parsed)?))
    }
}

fn check_artifacts(
    receipt: &Receipt<'_>,
    dir: &Path,
    status: Status,
    range: Option<Digest>,
) -> Result<()> {
    if receipt.raw("artifacts")? != artifacts(dir, status, false, range)?.encode() {
        return Err(bad("chain_artifacts"));
    }
    Ok(())
}

fn artifacts(dir: &Path, status: Status, sync: bool, range: Option<Digest>) -> Result<Json> {
    let files: &[&str] = match status {
        Status::Gap => &[SESSIONS],
        Status::Committed => &[RANGE_INDEX, RECEIPT, SESSION_FRAMES, SESSIONS, UNASSIGNED],
    };
    let mut values = Vec::new();
    for &name in files {
        let path = dir.join(name);
        if sync {
            std::fs::File::open(&path)?.sync_all()?;
        }
        let digest = match (name, range) {
            (RANGE_INDEX, Some(digest)) => digest,
            _ => hash(&path)?,
        };
        values.push((name, hex_json(digest)));
    }
    Ok(Json::object(values))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::declaration::Declaration;

    #[test]
    fn a_valid_seal_does_not_override_the_callers_checkpoint_context() {
        let declaration = Declaration::from_json(include_str!(
            "../../tests/fixtures/schema_samples/capture-chain.json"
        ))
        .unwrap();
        let member = &declaration.members[0];
        let config = IndexConfig::new(member.object.clone());
        let context = Context {
            header: &declaration.header,
            member,
            config: &config,
            predecessor: Some([1; 32]),
            declaration: [2; 32],
            revision: 3,
        };
        let binding = context.binding(Some([3; 32]), false).unwrap().encode();
        context.check(&binding, Status::Committed).unwrap();
        let mut epoch = declaration.header.clone();
        epoch.epoch[0] ^= 1;
        let mut version = member.clone();
        version.object.version.push('x');
        let mut policy = config.clone();
        policy.max_sessions -= 1;
        for (other, field) in [
            (
                Context {
                    header: &epoch,
                    ..context
                },
                "checkpoint_epoch",
            ),
            (
                Context {
                    predecessor: None,
                    ..context
                },
                "checkpoint_predecessor",
            ),
            (
                Context {
                    config: &policy,
                    ..context
                },
                "checkpoint_profile",
            ),
            (
                Context {
                    member: &version,
                    ..context
                },
                "checkpoint_declaration_mismatch",
            ),
            (
                Context {
                    declaration: [0; 32],
                    ..context
                },
                "checkpoint_declaration_mismatch",
            ),
            (
                Context {
                    revision: 4,
                    ..context
                },
                "checkpoint_binding",
            ),
        ] {
            assert_eq!(
                other.check(&binding, Status::Committed).unwrap_err().field,
                field
            );
        }
    }
}
