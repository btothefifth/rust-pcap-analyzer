//! Decode the committed coordinates and validate them before opening the
//! capture. Never interpret a path supplied by a manifest.
use super::*;
use crate::{
    manifest::{self, kind},
    ports::Ports,
};
use pcap_evidence::engine::{OnLine, Start, Vlans};
use pcap_evidence::protocol::ProtocolId;
use pcap_evidence_core::{hex, publish};
use pcap_evidence_index::{receipt::Receipt, ObjectIdentity};

pub type Position = (u32, u64);
pub struct Frame {
    pub origin: J,
    pub at: Position,
    pub scope: Digest,
    pub candidate: bool,
    pub physical: u32,
    pub replay: ReplayFrame,
}
pub struct Boundary {
    pub at: Position,
    pub scope: Digest,
    pub reason: String,
    pub row: J,
}

/// Which export frames a part of a longer session answers for.
#[derive(Clone, Debug)]
pub struct Part {
    /// The number of its first packet in the session.
    pub first: u64,
    pub owned: std::ops::RangeInclusive<u64>,
    /// The last frame that the previous part shows, or 0 without one.
    pub previous: u64,
    /// The first frame that the next part shows, or 0 without one.
    pub next: u64,
    /// What the packets of the session before the first one say about these.
    pub start: Option<Start>,
    /// The same as it is written, and what the packets after the last one say.
    pub declared: Option<String>,
    pub later: Option<String>,
    /// Whether the session goes on after it.
    pub continues: bool,
    /// What the start of the session can be.
    pub protocols: Vec<String>,
}

pub struct Input {
    pub bytes: Vec<u8>,
    pub part: Option<Part>,
    pub frames: Vec<Frame>,
    pub boundaries: Vec<Boundary>,
    pub manifest: String,
    pub ports: Ports,
}
impl Input {
    pub fn scopes(&self) -> Vec<ReplayFrame> {
        self.frames.iter().map(|f| f.replay).collect()
    }
    /// What the engine gets, with [`Self::scopes`].
    pub fn replay<'a>(&'a self, frames: &'a [ReplayFrame]) -> Replay<'a> {
        let start = self.part.as_ref().and_then(|part| part.start.as_ref());
        Replay { frames, start }
    }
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

/// The side of a declared line that a packet comes from. `lines` has their tolerances.
fn on_line(row: &Receipt<'_>, lines: &BTreeMap<u32, u64>) -> Result<Option<OnLine>> {
    if !row.keys("")?.contains(&"line") {
        return Ok(None);
    }
    let wrong = || bad("manifest_line");
    let tolerance = lines.get(&number(row, "logical_interface")?).copied();
    let vlans = match row.raw("line.vlans")? {
        "null" => None,
        _ => {
            let stack = (0..row.array_len("line.vlans")?)
                .map(|i| {
                    u16::try_from(number(row, &format!("line.vlans.{i}"))?).map_err(|_| wrong())
                })
                .collect::<Result<Vec<_>>>()?;
            Some(Vlans::new(&stack).ok_or_else(wrong)?)
        }
    };
    Ok(Some(OnLine {
        second: match number(row, "line.side")? {
            1 => false,
            2 => true,
            _ => return Err(wrong()),
        },
        vlans,
        tolerance_ns: tolerance.ok_or_else(wrong)?,
    }))
}

fn lines(r: &Receipt<'_>) -> Result<BTreeMap<u32, u64>> {
    if !r.keys("")?.contains(&"lines") {
        return Ok(BTreeMap::new());
    }
    (0..r.array_len("lines")?)
        .map(|i| {
            let id = number(r, &format!("lines.{i}.id"))?;
            Ok((id, decimal(r, &format!("lines.{i}.tolerance_ns"))?))
        })
        .collect()
}

fn packet(row: &Receipt<'_>, lines: &BTreeMap<u32, u64>) -> Result<Frame> {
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
            resumes: false,
            continues: false,
            cut: false,
            protocol: None,
            line: on_line(row, lines)?,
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

fn part(r: &Receipt<'_>, frames: &mut [Frame]) -> Result<Part> {
    let number = |name: &str| decimal(r, &format!("part.{name}"));
    let (first, last) = (number("first")?, number("last")?);
    let owned = number("first_frame")?..=number("last_frame")?;
    let previous = number("previous_last_frame")?;
    let next = number("next_first_frame")?;
    let shown = frames.len() as u64;
    // The export frames count on without a gap from the packets of the session.
    let before = first.checked_sub(*owned.start());
    let continues = match r.raw("part.continues")? {
        "true" => true,
        "false" => false,
        _ => return Err(bad("manifest_part")),
    };
    let fits = *owned.start() > 0
        && *owned.end() <= shown
        && last.checked_sub(first) == owned.end().checked_sub(*owned.start())
        && if first == 1 {
            previous == 0
        } else {
            (*owned.start()..=shown).contains(&previous)
        };
    let fits = fits
        && if !continues && shown == *owned.end() {
            next == 0
        } else {
            // After a long message the next part can show nothing of this one.
            (1..=*owned.end() + 1).contains(&next)
        };
    let (Some(before), true) = (before, fits) else {
        return Err(bad("manifest_part"));
    };
    if r.string("coverage")? != "partial" {
        return Err(bad("manifest_part"));
    }
    // One that the snapshot engine does not decode cannot be chosen for it.
    let protocol = match r.array_len("part.protocols")? {
        1 => ProtocolId::from_name(&r.string("part.protocols.0")?),
        _ => None,
    };
    for frame in &mut *frames {
        frame.replay.protocol = protocol;
    }
    if let Some(first) = frames.first_mut() {
        first.replay.resumes = before > 0;
    }
    if let Some(last) = frames.last_mut() {
        last.replay.continues = continues;
    }
    let text = |path| match r.raw(path)? {
        "null" => Ok(None),
        _ => r.string(path).map(Some),
    };
    let (declared, later) = (text("part.start")?, text("part.later")?);
    if before == 0 && declared.is_some() {
        return Err(bad("manifest_part"));
    }
    let start = declared.as_deref().map(str::parse).transpose();
    let start = start.map_err(|()| bad("manifest_part"))?;
    if later
        .as_deref()
        .is_some_and(|text| !crate::parts::is_later(text))
    {
        return Err(bad("manifest_part"));
    }
    let protocols = (0..r.array_len("part.protocols")?)
        .map(|i| r.string(&format!("part.protocols.{i}")))
        .collect::<Result<_>>()?;
    Ok(Part {
        first,
        owned,
        previous,
        next,
        start,
        declared,
        later,
        continues,
        protocols,
    })
}

pub fn read(dir: &Path, snapshot: Option<Digest>, limits: &Limits) -> Result<Input> {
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
    let lines = lines(&r)?;
    let mut frames = Vec::<Frame>::new();
    let mut cuts = BTreeMap::new();
    let mut pairing = BTreeMap::new();
    let mut next = 0;
    for i in 0..count {
        let row = Receipt::parse(r.raw(&format!("packets.{i}"))?)?;
        let mut f = packet(&row, &lines)?;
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
    // The last cut of each scope can come after its last packet.
    for b in &boundaries[next..] {
        if kind(&b.reason) == "reconstruction-limiting" {
            cuts.insert(b.scope, u32::MAX);
        }
    }
    for f in &mut frames {
        let last = cuts.get(&f.scope).copied().unwrap_or_default();
        f.replay.cut = f.replay.epoch != last;
    }
    let part = match r.raw("part") {
        Ok(_) => Some(part(&r, &mut frames)?),
        Err(_) => None,
    };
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
        ports: Ports::read(&r)?,
        part,
        frames,
        boundaries,
        bytes,
        manifest: digest(&raw),
    })
}
