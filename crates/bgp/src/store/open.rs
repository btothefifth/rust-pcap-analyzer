//! One way to open a sealed BGP source store of any kind: read its magic,
//! verify it, and replay it in a fresh process. The library's persisted
//! analysis and the `pcap-depth bgp` verbs both open stores here.
use super::{bmp_blob, captured, mrt_blob};
use crate::budget::{self, Profile};
use crate::import::bmp::container::BmpLimits;
use crate::import::mrt::container::MrtLimits;
use crate::render::store::open as render;
use pcap_evidence_core::depth::{bad, Limits};
use pcap_evidence_core::json::Json;
use pcap_evidence_core::{Error, ErrorCode, Result};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

pub use mrt_blob::MrtReplayOptions as ReplayOptions;

/// The kinds of sealed source store that replay through the shared state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreKind {
    /// `PCBGP001`, the captured-session journal written by `analyze`.
    Captured,
    /// `PCBMRT01`, a sealed MRT source blob.
    Mrt,
    /// `PCBBMP01`, a sealed BMP source blob.
    Bmp,
}

impl StoreKind {
    pub fn of_magic(magic: &[u8; 8]) -> Option<Self> {
        if magic == captured::MAGIC {
            Some(Self::Captured)
        } else if magic == mrt_blob::MAGIC {
            Some(Self::Mrt)
        } else if magic == bmp_blob::MAGIC {
            Some(Self::Bmp)
        } else {
            None
        }
    }
}

/// What the first eight bytes of a store said.
#[derive(Debug)]
pub enum Sniffed {
    Kind(StoreKind),
    Unknown,
    /// The file ended before eight bytes; the read error is kept.
    Short(std::io::Error),
}

/// Admit a regular file of at most `maximum` bytes and read its magic.
pub fn sniff(path: &Path, maximum: u64) -> Result<Sniffed> {
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > maximum {
        return Err(Error::limit("bgp_store_disk"));
    }
    let mut magic = [0u8; 8];
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(StoreKind::of_magic(&magic).map_or(Sniffed::Unknown, Sniffed::Kind)),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            Ok(Sniffed::Short(error))
        }
        Err(error) => Err(error.into()),
    }
}

/// Every limit a replay can need, whichever kind the store turns out to be.
#[derive(Clone, Debug)]
pub struct ReplayLimits {
    pub mrt: MrtLimits,
    pub bmp: BmpLimits,
    pub state: Limits,
}

impl ReplayLimits {
    /// BMP limits follow the MRT ones, as they always have for replay.
    pub fn new(mrt: MrtLimits, state: Limits) -> Self {
        Self {
            bmp: budget::bmp_from_mrt(&mrt),
            mrt,
            state,
        }
    }
    pub fn of(profile: &Profile) -> Result<Self> {
        Ok(Self::new(profile.mrt()?, profile.state()?))
    }
}

/// A freshly replayed store.
pub enum Replayed {
    Captured(Box<captured::ReplayArchive>),
    Mrt(Box<mrt_blob::MrtReplayArchive>),
    Bmp(Box<bmp_blob::BmpReplayArchive>),
}

/// Open, verify and replay the store at `path`.
///
/// `maximum` bounds the store file. A captured journal takes no options;
/// asking for a peer relationship on one is refused.
pub fn open(
    path: &Path,
    maximum: u64,
    limits: &ReplayLimits,
    options: ReplayOptions,
) -> Result<Replayed> {
    limits.state.validate()?;
    let kind = match sniff(path, maximum)? {
        Sniffed::Kind(kind) => kind,
        Sniffed::Short(error) => return Err(error.into()),
        Sniffed::Unknown => {
            return Err(Error::new(
                ErrorCode::BadMagic,
                0,
                "bgp_store_magic",
                "sealed captured/MRT/BMP source store required",
            ))
        }
    };
    open_kind(kind, path, maximum, limits, options)
}

/// [`open`] once the caller has read the magic itself.
pub fn open_kind(
    kind: StoreKind,
    path: &Path,
    maximum: u64,
    limits: &ReplayLimits,
    options: ReplayOptions,
) -> Result<Replayed> {
    Ok(match kind {
        StoreKind::Captured | StoreKind::Bmp
            if options.session_context != crate::wire::SessionContext::Observed =>
        {
            return Err(bad(
                "bgp_persisted_options",
                0,
                "session context applies only to MRT BGP4MP replay",
            ));
        }
        StoreKind::Captured => {
            if options.peer_relationship.is_some() {
                return Err(bad(
                    "bgp_persisted_options",
                    0,
                    "capture replay does not accept imported relationship override",
                ));
            }
            Replayed::Captured(Box::new(captured::replay(
                path,
                maximum,
                limits.state.clone(),
            )?))
        }
        StoreKind::Mrt => Replayed::Mrt(Box::new(mrt_blob::replay_with_options(
            path,
            maximum,
            limits.mrt.clone(),
            limits.state.clone(),
            options,
        )?)),
        StoreKind::Bmp => Replayed::Bmp(Box::new(bmp_blob::replay_with_options(
            path,
            maximum,
            limits.bmp.clone(),
            limits.state.clone(),
            bmp_blob::BmpReplayOptions {
                peer_relationship: options.peer_relationship,
            },
        )?)),
    })
}

/// Output budgets for one verb: `line` bounds each encoded line, `document`
/// bounds an imported store's single-document output (its replay or session
/// line, and the RIB line of its export), and `total` bounds every byte the
/// verb writes. A write that would pass `total` is refused before any of it
/// reaches the writer.
#[derive(Clone, Copy, Debug)]
pub struct Output {
    pub line: usize,
    pub document: usize,
    pub total: u64,
}

/// What every replayed store can produce for the `replay`, `state`,
/// `query --session` and `export` verbs. Callers use the `write_*` methods,
/// which hold the output to [`Output::total`]; implementations provide the
/// unbudgeted `render_*` methods.
pub trait SourceReplay {
    fn kind(&self) -> StoreKind;
    /// The store receipt: identity, digests and record count.
    fn receipt(&self) -> Json;
    /// The complete replay document as one line.
    fn render_replay(&self, out: &mut dyn Write, output: Output) -> Result<()>;
    /// Everything recorded for one session label, as one line.
    fn render_session_query(
        &self,
        session: &str,
        out: &mut dyn Write,
        output: Output,
    ) -> Result<()>;
    /// A header line followed by one line per exported item.
    fn render_export(&self, out: &mut dyn Write, output: Output) -> Result<()>;

    /// [`SourceReplay::render_replay`] within `output.total` bytes.
    fn write_replay(&self, out: &mut dyn Write, output: Output) -> Result<()> {
        self.render_replay(&mut Budgeted::new(out, output.total), output)
    }
    /// [`SourceReplay::render_session_query`] within `output.total` bytes.
    fn write_session_query(
        &self,
        session: &str,
        out: &mut dyn Write,
        output: Output,
    ) -> Result<()> {
        self.render_session_query(session, &mut Budgeted::new(out, output.total), output)
    }
    /// [`SourceReplay::render_export`] within `output.total` bytes.
    fn write_export(&self, out: &mut dyn Write, output: Output) -> Result<()> {
        self.render_export(&mut Budgeted::new(out, output.total), output)
    }
}

/// Refuses any write that would take the output past `remaining` bytes, with
/// the same error the command-line publisher gives.
pub struct Budgeted<'a> {
    inner: &'a mut dyn Write,
    remaining: u64,
}

impl<'a> Budgeted<'a> {
    pub fn new(inner: &'a mut dyn Write, maximum: u64) -> Self {
        Self {
            inner,
            remaining: maximum,
        }
    }
}

impl Write for Budgeted<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(std::io::Error::other("output byte budget exceeded"));
        }
        let written = self.inner.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl SourceReplay for captured::ReplayArchive {
    fn kind(&self) -> StoreKind {
        StoreKind::Captured
    }
    fn receipt(&self) -> Json {
        self.receipt.json()
    }
    fn render_replay(&self, out: &mut dyn Write, output: Output) -> Result<()> {
        out.write_all(self.json().encode_bounded_line(output.line)?.as_bytes())?;
        Ok(())
    }
    fn render_session_query(
        &self,
        session: &str,
        out: &mut dyn Write,
        output: Output,
    ) -> Result<()> {
        let id = session.parse::<u64>().map_err(|_| {
            bad(
                "bgp_session",
                0,
                "captured session label must be an integer",
            )
        })?;
        let snapshots = self.session_history(id);
        if snapshots.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidIndex,
                0,
                "bgp_session",
                "session is not present in the sealed journal",
            ));
        }
        let document = render::session_query(id, snapshots);
        out.write_all(document.encode_bounded_line(output.line)?.as_bytes())?;
        Ok(())
    }
    fn render_export(&self, out: &mut dyn Write, output: Output) -> Result<()> {
        let header = render::captured_export_header(&self.receipt);
        out.write_all(header.encode_bounded_line(output.line)?.as_bytes())?;
        for snapshot in &self.sessions {
            out.write_all(snapshot.json().encode_bounded_line(output.line)?.as_bytes())?;
        }
        Ok(())
    }
}

impl SourceReplay for mrt_blob::MrtReplayArchive {
    fn kind(&self) -> StoreKind {
        StoreKind::Mrt
    }
    fn receipt(&self) -> Json {
        self.receipt.json()
    }
    fn render_replay(&self, out: &mut dyn Write, output: Output) -> Result<()> {
        self.write_bounded_line(out, output.document)?;
        Ok(())
    }
    fn render_session_query(
        &self,
        session: &str,
        out: &mut dyn Write,
        output: Output,
    ) -> Result<()> {
        self.write_session_query_bounded_line(session, out, output.document)?;
        Ok(())
    }
    fn render_export(&self, out: &mut dyn Write, output: Output) -> Result<()> {
        let line = |value: &Json| value.encode_bounded_line(output.line);
        out.write_all(line(&render::mrt_export_header(&self.receipt))?.as_bytes())?;
        self.write_bgp4mp_rib_bounded_line(None, out, output.document)?;
        for record in self.record_summaries() {
            out.write_all(line(&record)?.as_bytes())?;
        }
        for event in &self.bgp4mp_events {
            out.write_all(line(event.json())?.as_bytes())?;
        }
        for (observation_index, observation) in self.state.observations().iter().enumerate() {
            out.write_all(
                line(&render::mrt_observation(observation_index, observation))?.as_bytes(),
            )?;
        }
        for candidate in &self.candidates {
            out.write_all(line(&candidate.json())?.as_bytes())?;
        }
        for candidate in &self.bgp4mp_candidates {
            out.write_all(line(&candidate.json())?.as_bytes())?;
        }
        Ok(())
    }
}

impl SourceReplay for bmp_blob::BmpReplayArchive {
    fn kind(&self) -> StoreKind {
        StoreKind::Bmp
    }
    fn receipt(&self) -> Json {
        self.receipt.json()
    }
    fn render_replay(&self, out: &mut dyn Write, output: Output) -> Result<()> {
        self.write_bounded_line(out, output.document)?;
        Ok(())
    }
    fn render_session_query(
        &self,
        session: &str,
        out: &mut dyn Write,
        output: Output,
    ) -> Result<()> {
        self.write_session_query_bounded_line(session, out, output.document)?;
        Ok(())
    }
    fn render_export(&self, out: &mut dyn Write, output: Output) -> Result<()> {
        self.write_export_ndjson(out, output.document)
    }
}

impl Replayed {
    pub fn source(&self) -> &dyn SourceReplay {
        match self {
            Self::Captured(archive) => archive.as_ref(),
            Self::Mrt(archive) => archive.as_ref(),
            Self::Bmp(archive) => archive.as_ref(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_evidence_testkit::scratch::Scratch;

    /// `total` bounds every byte a verb writes, for library callers as well
    /// as the command line: one byte short of the document is refused.
    #[test]
    fn source_replay_output_is_held_to_its_total_budget() {
        let scratch = Scratch::new("bgp-open-output");
        let path = scratch.path().join("captured.journal");
        captured::JournalWriter::create(
            &path,
            "capture-a".into(),
            [7; 32],
            1 << 20,
            Limits::default(),
        )
        .unwrap()
        .seal()
        .unwrap();
        let limits = ReplayLimits::of(&Profile::default()).unwrap();
        let replayed = open(&path, 1 << 20, &limits, ReplayOptions::default()).unwrap();
        let source = replayed.source();
        let output = |total| Output {
            line: 4096,
            document: 4096,
            total,
        };
        let mut full = Vec::new();
        source.write_replay(&mut full, output(u64::MAX)).unwrap();
        let mut export = Vec::new();
        source.write_export(&mut export, output(u64::MAX)).unwrap();
        for (len, write) in [
            (
                full.len(),
                &(|out: &mut Vec<u8>, total| source.write_replay(out, output(total)))
                    as &dyn Fn(&mut Vec<u8>, u64) -> Result<()>,
            ),
            (export.len(), &|out: &mut Vec<u8>, total| {
                source.write_export(out, output(total))
            }),
        ] {
            let mut exact = Vec::new();
            write(&mut exact, len as u64).unwrap();
            assert_eq!(exact.len(), len);
            let mut short = Vec::new();
            let error = write(&mut short, len as u64 - 1).unwrap_err();
            assert_eq!(error.code, ErrorCode::Io);
            assert!(
                short.is_empty(),
                "nothing past the budget reaches the writer"
            );
        }
    }

    /// Only MRT BGP4MP replay has an MRT subtype to decode by; a captured
    /// journal refuses the opt-in session context rather than ignore it.
    #[test]
    fn session_context_is_refused_outside_mrt_replay() {
        let scratch = Scratch::new("bgp-open-session-context");
        let path = scratch.path().join("captured.journal");
        captured::JournalWriter::create(
            &path,
            "capture-a".into(),
            [7; 32],
            1 << 20,
            Limits::default(),
        )
        .unwrap()
        .seal()
        .unwrap();
        let limits = ReplayLimits::of(&Profile::default()).unwrap();
        let options = ReplayOptions {
            session_context: crate::wire::SessionContext::MrtSubtype,
            ..ReplayOptions::default()
        };
        let error = open(&path, 1 << 20, &limits, options)
            .err()
            .expect("captured replay refuses the MRT session context");
        assert_eq!(error.field, "bgp_persisted_options");
    }
}
