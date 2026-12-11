//! Decode the committed coordinates and validate them before opening the
//! capture. Never interpret a path supplied by a manifest.
use super::*;
use crate::manifest::{self, kind};
use pcap_evidence_core::{hex, publish};
use pcap_evidence_index::{receipt::Receipt, ObjectIdentity};

pub(super) type Position = (u32, u64);
pub(super) struct Frame {
    pub origin: J,
    pub at: Position,
    pub scope: Digest,
    pub candidate: bool,
    pub physical: u32,
    pub replay: ReplayFrame,
}
pub(super) struct Boundary {
    pub at: Position,
    pub scope: Digest,
    pub reason: String,
    pub row: J,
}

pub(super) struct Input {
    pub bytes: Vec<u8>,
    pub frames: Vec<Frame>,
    pub boundaries: Vec<Boundary>,
    pub manifest: String,
}

fn number(r: &Receipt<'_>, path: &str) -> Result<u32> {
    r.raw(path)?.parse().map_err(|_| bad("manifest_number"))
}

fn decimal(r: &Receipt<'_>, path: &str) -> Result<u64> {
    let s = r.string(path)?;
    let n = s.parse::<u64>().map_err(|_| bad("manifest_decimal"))?;
    if n.to_string() != s {
        return Err(bad("manifest_decimal"));
    }
    Ok(n)
}

fn hash(r: &Receipt<'_>, path: &str) -> Result<Digest> {
    hex::decode_array(&r.string(path)?).ok_or_else(|| bad("manifest_digest"))
}

fn packet(row: &Receipt<'_>) -> Result<Frame> {
    let object = ObjectIdentity {
        store: row.string("origin.object.store")?,
        key: row.string("origin.object.key")?,
        version: row.string("origin.object.version")?,
    };
    object.validate()?;
    let at = (number(row, "origin.member")?, decimal(row, "origin.frame")?);
    if at.1 == 0 || row.array_len("sessions")? == 0 {
        return Err(bad("manifest_frame"));
    }
    let origin = J::object([
        ("member", at.0.into()),
        ("object", object.json()),
        (
            "source_sha256",
            hex::encode(&hash(row, "origin.source_sha256")?).into(),
        ),
        ("section", number(row, "origin.section")?.into()),
        ("interface", number(row, "origin.interface")?.into()),
        ("frame", J::int(at.1)),
        (
            "record_offset",
            J::int(decimal(row, "origin.record_offset")?),
        ),
        ("data_offset", number(row, "origin.data_offset")?.into()),
        (
            "record_sha256",
            hex::encode(&hash(row, "origin.record_sha256")?).into(),
        ),
    ]);
    Ok(Frame {
        origin,
        at,
        scope: hash(row, "scope_sha256")?,
        candidate: match row.raw("candidate_only")? {
            "true" => true,
            "false" => false,
            _ => return Err(bad("manifest_candidate")),
        },
        physical: number(row, "export_interface")?,
        replay: ReplayFrame {
            section: number(row, "logical_section")?,
            interface: number(row, "logical_interface")?,
            epoch: 0,
            pairing_epoch: 0,
        },
    })
}

fn boundary(r: &Receipt<'_>) -> Result<Boundary> {
    let at = (number(r, "member")?, decimal(r, "frame")?);
    let scope = hash(r, "scope_sha256")?;
    let reason = r.string("reason")?;
    let k = kind(&reason);
    if r.string("kind")? != k {
        return Err(bad("manifest_boundary"));
    }
    let missing = if k == "reconstruction-limiting" {
        "unknown".into()
    } else {
        J::Null
    };
    if r.raw("missing_bytes")? != missing.encode() {
        return Err(bad("manifest_boundary"));
    }
    let row = J::object([
        ("member", at.0.into()),
        ("frame", J::int(at.1)),
        ("session", r.string("session")?.into()),
        ("scope_sha256", hex::encode(&scope).into()),
        ("reason", reason.as_str().into()),
        ("kind", k.into()),
        ("missing_bytes", missing),
    ]);
    Ok(Boundary {
        at,
        scope,
        reason,
        row,
    })
}

pub(super) fn read(dir: &Path, snapshot: Option<Digest>, limits: &Limits) -> Result<Input> {
    let marker = dir.join(manifest::MARKER);
    if !marker.try_exists()? {
        return Err(bad("export_not_committed"));
    }
    let raw = publish::read_bounded(&marker, limits.max_document_bytes)?;
    let text = std::str::from_utf8(&raw).map_err(|_| bad("manifest_encoding"))?;
    let r = Receipt::parse(text.trim_end())?;
    if r.string("schema")? != manifest::SCHEMA || r.string("verification")? != "record_verified" {
        return Err(bad("manifest_schema"));
    }
    if r.raw("snapshot_sha256")?
        != snapshot
            .map_or(J::Null, |s| hex::encode(&s).into())
            .encode()
    {
        return Err(bad("snapshot_mismatch"));
    }
    let format = Format::parse(&r.string("format")?)?;
    let count = r.array_len("packets")?;
    if count == 0 || count > limits.max_packets {
        return Err(Error::limit("export_packets"));
    }
    let mut boundaries = Vec::<Boundary>::new();
    for i in 0..r.array_len("boundaries")? {
        let b = boundary(&Receipt::parse(r.raw(&format!("boundaries.{i}"))?)?)?;
        if boundaries.last().is_some_and(|p| p.at > b.at) {
            return Err(bad("manifest_boundary_order"));
        }
        boundaries.push(b);
    }
    let mut frames = Vec::<Frame>::new();
    let mut cuts = BTreeMap::new();
    let mut pairing = BTreeMap::new();
    let mut next = 0;
    for i in 0..count {
        let mut f = packet(&Receipt::parse(r.raw(&format!("packets.{i}"))?)?)?;
        if frames.last().is_some_and(|p| p.at >= f.at) {
            return Err(bad("manifest_packet_order"));
        }
        while let Some(b) = boundaries.get(next).filter(|b| b.at <= f.at) {
            next += 1;
            if kind(&b.reason) == "pairing-limiting" {
                pairing.insert(
                    b.scope,
                    u32::try_from(next).map_err(|_| Error::limit("export_boundaries"))?,
                );
            }
            if kind(&b.reason) == "reconstruction-limiting" {
                cuts.insert(
                    b.scope,
                    u32::try_from(next).map_err(|_| Error::limit("export_boundaries"))?,
                );
            }
        }
        f.replay.epoch = cuts.get(&f.scope).copied().unwrap_or_default();
        f.replay.pairing_epoch = pairing.get(&f.scope).copied().unwrap_or_default();
        frames.push(f);
    }
    let size = decimal(&r, "bytes")?;
    if size > limits.max_bytes {
        return Err(Error::limit("export_bytes"));
    }
    let bytes = publish::read_bounded(
        &dir.join(format.filename()),
        usize::try_from(size).map_err(|_| Error::limit("export_bytes"))?,
    )?;
    if bytes.len() as u64 != size || sha256::digest(&bytes) != hash(&r, "sha256")? {
        return Err(bad("export_digest"));
    }
    Ok(Input {
        frames,
        boundaries,
        bytes,
        manifest: digest(&raw),
    })
}
