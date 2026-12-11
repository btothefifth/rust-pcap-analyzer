//! A manifest binds logical input history to physical, disposable indices.
//! Store every entry (including the unsealed tail) so even a reader without
//! the live cursor can recover the exact receipt order.
use crate::{bad, document, hash, name, Digest, Documents, Limits};
use pcap_evidence_core::{hex, json::Json as J, sha256::Sha256, Error, Result};
use pcap_evidence_index::{
    build::FORMAT_REVISION,
    chain::cursor::{Entry, Status, PAGE_SIZE},
    receipt::Receipt,
};

const SCHEMA: &str = "pcap-evidence.projection-manifest.v1";
const BUILDER: &str = concat!("pcap-evidence-search/", env!("CARGO_PKG_VERSION"));
fn encode(d: &Digest) -> J {
    name(d).into()
}
fn digest(r: &Receipt<'_>, key: &str) -> Result<Digest> {
    hex::decode_array(&r.string(key)?).ok_or_else(|| bad("projection_digest"))
}
fn optional(r: &Receipt<'_>, key: &str) -> Result<Option<Digest>> {
    if r.raw(key)? == "null" {
        Ok(None)
    } else {
        digest(r, key).map(Some)
    }
}
fn decimal(r: &Receipt<'_>, key: &str) -> Result<u64> {
    r.string(key)?.parse().map_err(|_| bad("projection_number"))
}
fn integer(r: &Receipt<'_>, key: &str) -> Result<u32> {
    r.raw(key)?.parse().map_err(|_| bad("projection_number"))
}
fn digests(r: &Receipt<'_>, key: &str) -> Result<Vec<Digest>> {
    (0..r.array_len(key)?)
        .map(|i| digest(r, &format!("{key}.{i}")))
        .collect()
}

pub(crate) fn content(docs: &Documents, limits: &Limits) -> Result<Digest> {
    if docs.len() > limits.max_documents {
        return Err(Error::limit("search_documents"));
    }
    let mut left = limits.max_projection_bytes;
    let mut state = Sha256::new();
    for (id, body) in docs {
        if body.len() > limits.max_document_bytes {
            return Err(Error::limit("search_document_bytes"));
        }
        for part in [id, body] {
            left = left
                .checked_sub(part.len() + 8)
                .ok_or_else(|| Error::limit("projection_bytes"))?;
            state.update(&(part.len() as u64).to_be_bytes());
            state.update(part.as_bytes());
        }
    }
    Ok(state.finalize())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Part {
    pub id: Digest,
    pub receipts: Vec<Digest>,
    pub count: u64,
    pub digest: Digest,
    pub sources: Vec<Digest>,
    pub from: Option<Digest>,
}

impl Part {
    pub(crate) fn new(
        receipts: Vec<Digest>,
        docs: &Documents,
        sources: Vec<Digest>,
        from: Option<Digest>,
        limits: &Limits,
    ) -> Result<Self> {
        let mut part = Self {
            id: [0; 32],
            receipts,
            count: docs.len() as u64,
            digest: content(docs, limits)?,
            sources,
            from,
        };
        let mut state = Sha256::new();
        state.update(BUILDER.as_bytes());
        state.update(&document::template_digest());
        state.update(&FORMAT_REVISION.to_be_bytes());
        state.update(
            part.json()
                .encode_bounded(limits.max_projection_bytes)?
                .as_bytes(),
        );
        part.id = state.finalize();
        Ok(part)
    }
    pub(crate) fn check(&self, docs: &Documents, limits: &Limits) -> Result<()> {
        if self.count != docs.len() as u64 || self.digest != content(docs, limits)? {
            return Err(bad("projection_content"));
        }
        Ok(())
    }
    pub(crate) fn json(&self) -> J {
        J::object([
            ("index", encode(&self.id)),
            ("receipts", J::array(self.receipts.iter().map(encode))),
            ("documents", J::int(self.count)),
            ("content_sha256", encode(&self.digest)),
            ("merged_indices", J::array(self.sources.iter().map(encode))),
            ("merged_from", self.from.as_ref().map_or(J::Null, encode)),
        ])
    }
    pub(crate) fn parse(r: &Receipt<'_>) -> Result<Self> {
        Ok(Self {
            id: digest(r, "index")?,
            receipts: digests(r, "receipts")?,
            count: decimal(r, "documents")?,
            digest: digest(r, "content_sha256")?,
            sources: digests(r, "merged_indices")?,
            from: optional(r, "merged_from")?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub capture_point: String,
    pub epoch: Digest,
    pub revision: u64,
    pub cursor_sequence: u64,
    pub last_page: Option<(u32, Digest)>,
    pub entries: Vec<Entry>,
    pub supersedes: Option<Digest>,
    pub(crate) parts: Vec<Part>,
    pub(crate) template: Digest,
    pub(crate) builder: String,
    pub(crate) format: u32,
}

fn entry(e: &Entry) -> J {
    let gap = e.status == Status::Gap;
    J::object([
        ("member", e.member.into()),
        ("revision", J::int(e.revision)),
        ("status", if gap { "gap" } else { "committed" }.into()),
        ("reason", if gap { "chain_gap".into() } else { J::Null }),
        ("receipt_sha256", encode(&e.receipt)),
        ("checkpoint_sha256", encode(&e.checkpoint)),
    ])
}

impl Manifest {
    pub fn indices(&self) -> impl Iterator<Item = Digest> + '_ {
        self.parts.iter().map(|p| p.id)
    }
    pub fn json(&self) -> J {
        J::object([
            ("schema", SCHEMA.into()),
            ("capture_point", self.capture_point.as_str().into()),
            ("epoch", encode(&self.epoch)),
            ("revision", J::int(self.revision)),
            ("cursor_sequence", J::int(self.cursor_sequence)),
            (
                "last_page",
                self.last_page.map_or(J::Null, |(number, d)| {
                    J::object([("number", number.into()), ("sha256", encode(&d))])
                }),
            ),
            ("members", J::array(self.entries.iter().map(entry))),
            ("template_revision", 1u32.into()),
            ("template_sha256", encode(&self.template)),
            ("builder", self.builder.as_str().into()),
            ("index_format", self.format.into()),
            ("indices", J::array(self.parts.iter().map(Part::json))),
            (
                "supersedes",
                self.supersedes.as_ref().map_or(J::Null, encode),
            ),
        ])
    }

    pub(crate) fn current_builder(&self) -> bool {
        self.template == document::template_digest()
            && self.format == FORMAT_REVISION
            && self.builder == BUILDER
    }
    pub(crate) fn identity(&mut self) {
        self.template = document::template_digest();
        self.builder = BUILDER.into();
        self.format = FORMAT_REVISION;
    }

    pub(crate) fn bytes(&self, limits: &Limits) -> Result<Vec<u8>> {
        if self.entries.len() > limits.max_members as usize {
            return Err(Error::limit("projection_members"));
        }
        if self.parts.len() > limits.max_indices.min(limits.max_shards) {
            return Err(Error::limit("projection_indices"));
        }
        if self.entries.is_empty()
            || self
                .entries
                .iter()
                .enumerate()
                .any(|(i, e)| e.member as usize != i + 1)
            || self.last_page.is_some_and(|(n, _)| {
                n == 0 || n as u64 * PAGE_SIZE as u64 >= self.entries.len() as u64
            })
            || self.parts.iter().any(|p| p.receipts.is_empty())
            || self
                .parts
                .iter()
                .flat_map(|p| p.receipts.iter())
                .ne(self.entries.iter().map(|e| &e.receipt))
        {
            return Err(bad("projection_members"));
        }
        Ok(self
            .json()
            .encode_bounded(limits.max_projection_bytes)?
            .into_bytes())
    }

    pub(crate) fn parse(bytes: &[u8], id: Digest, limits: &Limits) -> Result<Self> {
        if hash(bytes) != id {
            return Err(bad("projection_manifest_digest"));
        }
        let r =
            Receipt::parse(std::str::from_utf8(bytes).map_err(|_| bad("projection_encoding"))?)?;
        let n = r.array_len("members")?;
        if n > limits.max_members as usize {
            return Err(Error::limit("projection_members"));
        }
        let mut entries = Vec::new();
        for i in 0..n {
            let item = Receipt::parse(r.raw(&format!("members.{i}"))?)?;
            entries.push(Entry {
                member: integer(&item, "member")?,
                revision: decimal(&item, "revision")?,
                status: match item.string("status")?.as_str() {
                    "committed" => Status::Committed,
                    "gap" => Status::Gap,
                    _ => return Err(bad("projection_status")),
                },
                receipt: digest(&item, "receipt_sha256")?,
                checkpoint: digest(&item, "checkpoint_sha256")?,
            });
        }
        let mut parts = Vec::new();
        for i in 0..r.array_len("indices")? {
            parts.push(Part::parse(&Receipt::parse(
                r.raw(&format!("indices.{i}"))?,
            )?)?);
        }
        let last_page = if r.raw("last_page")? == "null" {
            None
        } else {
            Some((
                integer(&r, "last_page.number")?,
                digest(&r, "last_page.sha256")?,
            ))
        };
        let manifest = Self {
            capture_point: r.string("capture_point")?,
            epoch: digest(&r, "epoch")?,
            revision: decimal(&r, "revision")?,
            cursor_sequence: decimal(&r, "cursor_sequence")?,
            last_page,
            entries,
            supersedes: optional(&r, "supersedes")?,
            parts,
            template: digest(&r, "template_sha256")?,
            builder: r.string("builder")?,
            format: integer(&r, "index_format")?,
        };
        if bytes != manifest.bytes(limits)? {
            return Err(bad("projection_manifest"));
        }
        Ok(manifest)
    }
}
