//! A trusted receipt names immutable index artifacts. Reading the original
//! capture is deliberately outside this step, including on the standalone path.
use super::*;
use pcap_evidence_core::{publish, sha256};
use pcap_evidence_index::{
    build::{FORMAT_REVISION, RANGE_INDEX, RECEIPT},
    chain::{
        cursor::Status,
        declaration::{Declaration, Member as Declared},
        Committed, Pinned, BINDING, CHECKPOINT,
    },
    config::IndexEncoder,
};
use std::io::Read;

/// How many verified indexes of a chain stay open for their first use.
const MAX_OPEN: usize = 64;

fn digest(path: &Path) -> Result<(u64, [u8; 32])> {
    let mut file = File::open(path)?;
    let mut state = sha256::Sha256::new();
    let mut buffer = [0; 16 << 10];
    let mut bytes = 0;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            return Ok((bytes, state.finalize()));
        }
        state.update(&buffer[..n]);
        bytes += n as u64;
    }
}

fn artifact(name: &'static str, hash: [u8; 32]) -> Json {
    Json::object([("name", name.into()), ("sha256", hex::encode(&hash).into())])
}

fn read(path: &Path, limits: &Limits) -> Result<String> {
    String::from_utf8(publish::read_bounded(
        path,
        limits.max_document_bytes.min(1 << 20),
    )?)
    .map_err(|_| bad("export_receipt"))
}

fn receipt(text: &str) -> Result<Receipt<'_>> {
    Receipt::parse(
        text.strip_suffix('\n')
            .ok_or_else(|| bad("export_receipt"))?,
    )
}

impl Member {
    /// The precise sealed index the committed receipt named. The whole source
    /// digest alone cannot identify a range index's per-record hashes. The first
    /// call can take the open file already verified. Any other verifies it again.
    pub fn range_index(&self, limits: &Limits) -> Result<RangeIndex> {
        if let Some(index) = self.range.take() {
            return Ok(index);
        }
        let path = self.directory.join(RANGE_INDEX);
        let (index, actual) = RangeIndex::open_hashed(&path, limits.max_metadata_records)?;
        if index.object() != &self.object
            || index.source_sha256() != self.source_sha256
            || actual != self.range_sha256
        {
            return Err(bad("export_range_index"));
        }
        Ok(index)
    }
}

pub(super) struct Input {
    pub member: Member,
    pub base: u64,
    pub count: u64,
    pub boundary: Option<&'static str>,
    /// The first member that is read, directly after a missing one that is not.
    pub follows_gap: bool,
    pub pin: Json,
}

impl Input {
    pub(super) fn single(dir: &Path, limits: &Limits) -> Result<(Self, String)> {
        let (index, actual) =
            RangeIndex::open_hashed(&dir.join(RANGE_INDEX), limits.max_metadata_records)?;
        let text = read(&dir.join(RECEIPT), limits)?;
        let r = receipt(&text)?;
        let run = r.string("run")?;
        if r.string("schema")? != "pcap-evidence.ingest-receipt.v1"
            || !hex::is_digest(&run)
            || dir.file_name().and_then(|s| s.to_str()) != Some(&run)
            || dir.parent().and_then(Path::file_name) != Some("runs".as_ref())
        {
            return Err(bad("export_run"));
        }
        let point = if r.raw("capture_point.declared")? == "null" {
            r.string("capture_point.sha256")?
        } else {
            r.string("capture_point.declared")?
        };
        let mut artifacts = Vec::new();
        let mut input = Self::new(0, dir.into(), index.object().clone(), 0);
        input.member.range_sha256 = verify(dir, &index, &r, &mut artifacts, Some(actual))?;
        input.member.source_sha256 = index.source_sha256();
        input.count = index.packets();
        input.pin = input.pin_json(
            sha256::digest(text.as_bytes()),
            Some(index.source_sha256()),
            artifacts,
        );
        input.member.range = Some(index).into();
        Ok((input, point))
    }

    /// The members of a pinned generation, in order. All of them, unless some are named.
    pub(super) fn chain(
        view: &Pinned<'_>,
        declaration: &Declaration,
        members: Option<Members>,
        budget: &mut Budget<'_>,
    ) -> Result<Vec<Self>> {
        let limits = budget.limits;
        let mut inputs = Vec::new();
        let members = members.unwrap_or(1..=view.members());
        if *members.start() == 0 || members.is_empty() || *members.end() > view.members() {
            return Err(bad("export_members"));
        }
        // The first frame number of a later member follows from its receipt.
        let start = *members.start();
        let mut base = (start == 1).then_some(0);
        let header = Arc::new(declaration.header.clone());
        for n in members {
            let declared = declaration
                .members
                .get(n as usize - 1)
                .ok_or_else(|| bad("export_member"))?;
            let mut input = Self::chained(
                view.resolve_with_ranges(n, limits.max_metadata_records)?,
                declared,
                base,
                limits,
            )?;
            input.member.header = Some(header.clone());
            input.follows_gap = n == start && n > 1 && view.is_gap(n - 1)?;
            base = Some(
                (input.base)
                    .checked_add(input.count)
                    .ok_or_else(|| bad("export_frame_base"))?,
            );
            budget.charge(input.pin.encoded_len_bounded(limits.max_document_bytes)?)?;
            budget.charge(input.member.logical.len() * 12)?;
            if inputs.len() >= MAX_OPEN {
                input.member.range.take();
            }
            inputs.push(input);
        }
        Ok(inputs)
    }

    fn chained(
        (committed, index): (Committed, Option<RangeIndex>),
        declared: &Declared,
        base: Option<u64>,
        limits: &Limits,
    ) -> Result<Self> {
        let Committed { entry, directory } = committed;
        let text = read(&directory.join(BINDING), limits)?;
        if sha256::digest(text.as_bytes()) != entry.receipt {
            return Err(bad("export_receipt"));
        }
        let binding = receipt(&text)?;
        let mut input = Self::new(entry.member, directory, declared.object.clone(), 0);
        let dir = &input.member.directory;
        let mut artifacts = vec![artifact(CHECKPOINT, entry.checkpoint)];
        let source = match entry.status {
            Status::Gap => {
                input.boundary = Some("chain_gap");
                artifacts.push(artifact(SESSIONS, digest(&dir.join(SESSIONS))?.1));
                None
            }
            Status::Committed => {
                let index = index.ok_or_else(|| bad("export_range_index"))?;
                let ingest = read(&dir.join(RECEIPT), limits)?;
                let r = receipt(&ingest)?;
                if r.string("schema")? != "pcap-evidence.member-index.v1"
                    || index.object() != &declared.object
                    || binding.string("context.source_sha256")?
                        != hex::encode(&index.source_sha256())
                {
                    return Err(bad("export_source"));
                }
                // The pinned reader verified every artifact, including this open index.
                input.member.range_sha256 = verify(dir, &index, &r, &mut artifacts, None)?;
                artifacts.push(artifact(RECEIPT, sha256::digest(ingest.as_bytes())));
                input.member.source_sha256 = index.source_sha256();
                input.count = index.packets();
                input.member.logical = declared
                    .mappings
                    .iter()
                    .map(|m| ((m.section, m.interface), m.logical))
                    .collect();
                if binding.raw("context.boundary")? == "\"time_reversal\"" {
                    input.boundary = Some("time_reversal");
                }
                input.member.range = Some(index).into();
                Some(input.member.source_sha256)
            }
        };
        input.base = decimal(&binding, "through_frame")?
            .checked_sub(input.count)
            .filter(|&n| base.is_none_or(|base| base == n))
            .ok_or_else(|| bad("export_frame_base"))?;
        input.pin = input.pin_json(entry.receipt, source, artifacts);
        Ok(input)
    }

    fn new(number: u32, directory: PathBuf, object: ObjectIdentity, base: u64) -> Self {
        Self {
            member: Member {
                number,
                directory,
                object,
                source_sha256: [0; 32],
                range_sha256: [0; 32],
                range: None.into(),
                frames: BTreeMap::new(),
                logical: BTreeMap::new(),
                header: None,
                fragments: BTreeMap::new(),
                scopes: BTreeMap::new(),
            },
            base,
            count: 0,
            boundary: None,
            follows_gap: false,
            pin: Json::Null,
        }
    }

    fn pin_json(&self, receipt: [u8; 32], source: Option<[u8; 32]>, artifacts: Vec<Json>) -> Json {
        Json::object([
            ("member", self.member.number.into()),
            ("receipt_sha256", hex::encode(&receipt).into()),
            ("object", self.member.object.json()),
            (
                "source_sha256",
                source.map_or(Json::Null, |s| hex::encode(&s).into()),
            ),
            ("artifacts", Json::Array(artifacts)),
        ])
    }
}

fn verify(
    dir: &Path,
    index: &RangeIndex,
    r: &Receipt<'_>,
    artifacts: &mut Vec<Json>,
    standalone_range: Option<[u8; 32]>,
) -> Result<[u8; 32]> {
    if r.raw("object")? != index.object().json().encode()
        || r.raw("format_revision")? != FORMAT_REVISION.to_string()
        || r.string("source.sha256")? != hex::encode(&index.source_sha256())
        || decimal(r, "source.bytes")? != index.source_bytes()
        || decimal(r, "source.records")? != index.records()
        || decimal(r, "source.packets")? != index.packets()
        || r.array_len("outputs")? != 4
    {
        return Err(bad("export_source"));
    }
    let mut encoder = IndexEncoder::default();
    index.object().encode(&mut encoder)?;
    let root = dir
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| bad("export_root"))?;
    let binding = root
        .join("versions")
        .join(hex::encode(&sha256::digest(&encoder.0)));
    let expected = [
        index.source_bytes().to_le_bytes().as_slice(),
        &index.source_sha256(),
    ]
    .concat();
    if publish::read_bounded(&binding, 40)? != expected {
        return Err(bad("object_version_binding"));
    }
    let mut range_hash = None;
    for (i, name) in [RANGE_INDEX, SESSIONS, SESSION_FRAMES, UNASSIGNED]
        .into_iter()
        .enumerate()
    {
        let hash = hex::decode_array(&r.string(&format!("outputs.{i}.sha256"))?)
            .ok_or_else(|| bad("export_artifact"))?;
        let length = decimal(r, &format!("outputs.{i}.bytes"))?;
        let path = dir.join(name);
        if r.string(&format!("outputs.{i}.name"))? != name
            || !path.symlink_metadata()?.file_type().is_file()
        {
            return Err(bad("export_artifact"));
        }
        if let Some(actual) = standalone_range {
            let observed = if name == RANGE_INDEX {
                (path.metadata()?.len(), actual)
            } else {
                digest(&path)?
            };
            if observed != (length, hash) {
                return Err(bad("export_artifact"));
            }
        }
        if name == RANGE_INDEX {
            range_hash = Some(hash);
        }
        artifacts.push(artifact(name, hash));
    }
    range_hash.ok_or_else(|| bad("export_range_index"))
}
