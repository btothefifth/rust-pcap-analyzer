//! Capture -> canonical journal -> externally sorted packet/range projection.
use crate::{
    bad,
    codec::{Decoder, Encoder},
    index::{self, Row},
    journal::{self, Reader, Writer},
    model::{Config, Key, ReplayProfile, SourceIdentity, TcpInput, WalkLimits, Witness},
    notice::{self, FragmentNotice, LinkFrameKind, Notice, NoticeKind},
    state::{Decision, Reason, Store},
    workspace::{self, Quota, Workspace, JOURNAL, PACKETS, PLACEMENTS, SEALED, STATE},
    Error, ErrorCode, Result,
};
use pcap_evidence_core::claims::{members, Claims};
use pcap_evidence_core::{
    capture::{CaptureReader, ParseMode},
    pipeline::{
        Arrival, Contexts, Decoder as LayerDecoder, Diagnostic, DiagnosticKind, LayerWalk, Layered,
        LinkFrame, OnError, Overflow, Packet, PacketObserver, PacketStart, PassThrough, TcpOutcome,
        Transports, WalkConfig,
    },
    sha256::{self, Sha256},
    wire::{self, ChecksumPolicy},
    Limits,
};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Default)]
pub struct Cancellation(pub AtomicBool);
impl Cancellation {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
    pub fn check(&self) -> Result<()> {
        if self.0.load(Ordering::Relaxed) {
            Err(Error::new(
                ErrorCode::LimitExceeded,
                0,
                "cancelled",
                "analysis cancelled; no complete journal",
            ))
        } else {
            Ok(())
        }
    }
}
/// The fixed claims of a pipeline summary (`pcap-evidence.history-summary.v1`,
/// [`pcap_evidence_core::claims`]).
pub const SUMMARY_CLAIMS: Claims = &[
    ("complete_application_history", false),
    ("endpoint_truth_established", false),
];
#[derive(Clone, Debug)]
pub struct Summary {
    pub source: SourceIdentity,
    pub packets: u64,
    pub tcp_records: u64,
    pub notices: u64,
    pub intervals: u64,
    pub disk_high_water: u64,
    pub sealed: bool,
}
impl Summary {
    pub fn json(&self) -> pcap_evidence_core::json::Json {
        use pcap_evidence_core::json::Json;
        Json::object(
            [
                ("schema", "pcap-evidence.history-summary.v1".into()),
                ("source_sha256", sha256::hex(&self.source.sha256).into()),
                ("source_bytes", self.source.bytes.to_string().into()),
                ("packets", self.packets.to_string().into()),
                ("tcp_records", self.tcp_records.to_string().into()),
                ("notices", self.notices.to_string().into()),
                ("intervals", self.intervals.to_string().into()),
                (
                    "logical_disk_high_water",
                    self.disk_high_water.to_string().into(),
                ),
                ("journal_sealed", self.sealed.into()),
                (
                    "history_scope",
                    "retained_tcp_observations_and_generation_hypotheses".into(),
                ),
            ]
            .into_iter()
            .chain(members(SUMMARY_CLAIMS)),
        )
    }
}
#[derive(Clone, Debug)]
pub struct PacketRow {
    pub frame: u64,
    pub record_offset: u64,
    pub data_offset: u64,
    pub cap: u32,
    pub original: u32,
    pub section: u32,
    pub interface: u32,
    pub link: u32,
    pub digest: [u8; 32],
}
impl PacketRow {
    pub const WIDTH: usize = 80;
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::default();
        e.u64(self.frame);
        e.u64(self.record_offset);
        e.u64(self.data_offset);
        e.u32(self.cap);
        e.u32(self.original);
        e.u32(self.section);
        e.u32(self.interface);
        e.u32(self.link);
        e.u32(0);
        e.hash(&self.digest);
        e.0
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(b);
        let (frame, record_offset, data_offset, cap, original, section, interface, link) = (
            d.u64()?,
            d.u64()?,
            d.u64()?,
            d.u32()?,
            d.u32()?,
            d.u32()?,
            d.u32()?,
            d.u32()?,
        );
        if d.u32()? != 0 {
            return Err(bad("packet_index", "reserved field"));
        }
        let digest = d.hash()?;
        d.finish()?;
        if frame == 0 || data_offset < record_offset {
            return Err(bad("packet_index", "invalid frame/offset"));
        }
        Ok(Self {
            frame,
            record_offset,
            data_offset,
            cap,
            original,
            section,
            interface,
            link,
            digest,
        })
    }
    pub fn get(file: &mut File, frame: u64) -> Result<Self> {
        let at = frame
            .checked_sub(1)
            .and_then(|x| x.checked_mul(Self::WIDTH as u64))
            .ok_or_else(|| Error::limit("packet_index"))?;
        file.seek(SeekFrom::Start(at))?;
        let mut b = [0; Self::WIDTH];
        file.read_exact(&mut b)?;
        let row = Self::decode(&b)?;
        if row.frame != frame {
            return Err(bad("packet_index", "ordinal mismatch"));
        }
        Ok(row)
    }
}
pub fn tcp_record(input: &TcpInput, decision: &Decision) -> Result<Vec<u8>> {
    let mut e = Encoder::default();
    e.bytes(&input.encode()?)?;
    e.bytes(&decision.encode()?)?;
    Ok(e.0)
}
pub fn decode_tcp_record(bytes: &[u8], c: &Config) -> Result<(TcpInput, Decision)> {
    let mut d = Decoder::new(bytes);
    let input = TcpInput::decode(d.bytes(c.max_record_bytes)?, c)?;
    let decision = Decision::decode(d.bytes(c.max_record_bytes)?, c)?;
    d.finish()?;
    Ok((input, decision))
}
struct Pipeline<'a> {
    journal: Writer,
    table: File,
    placements: File,
    states: Option<Store>,
    config: Config,
    quota: Quota,
    cancel: &'a Cancellation,
    summary: Summary,
}
impl Pipeline<'_> {
    fn notice(&mut self, kind: NoticeKind, frames: Vec<u64>) -> Result<()> {
        let body = Notice { kind, frames }.encode()?;
        self.journal.append(journal::NOTICE, &body)?;
        self.summary.notices += 1;
        Ok(())
    }
}

/// The history walk: layered decoding through the profile's tunnel depth and
/// scope length; only TCP is journaled. Fragments are admitted without loss
/// witnesses in the profile's per-path contexts, all reset when one more is
/// needed; a failure resets its context.
fn walk_config(capture: [u8; 32], walk: &WalkLimits) -> WalkConfig {
    WalkConfig {
        capture,
        checksum_policy: ChecksumPolicy::Observe,
        decoder: LayerDecoder::Layered(Layered {
            max_tunnel_depth: walk.max_tunnel_depth,
            max_scope_hops: Some(walk.max_scope_hops),
            rejected_tunnel_udp: false,
            transports: Transports::TcpOnly,
        }),
        loss_witnesses: false,
        contexts: Contexts {
            outer: None,
            limits: Limits {
                max_retained_payload: walk.fragment_bytes,
                max_fragment_sets: walk.fragment_sets,
                max_fragments_per_set: walk.fragments_per_set,
                fragment_frame_lifetime: walk.fragment_lifetime,
                ..Limits::default()
            },
            max: walk.fragment_contexts,
            overflow: Overflow::ResetAll,
            fragments_only: true,
            on_error: OnError::Reset,
        },
    }
}

/// The capture reader limits a profile sets.
fn capture_limits(profile: &ReplayProfile) -> Result<Limits> {
    let c = &profile.capture;
    Ok(Limits {
        max_input_bytes: usize::try_from(profile.config.max_source_bytes)
            .map_err(|_| Error::limit("source"))?,
        max_records: usize::try_from(profile.config.max_records)
            .map_err(|_| Error::limit("records"))?,
        max_block_bytes: c.max_block_bytes,
        max_packet_bytes: c.max_packet_bytes,
        max_interfaces: c.max_interfaces,
        max_options: c.max_options,
        ..Limits::default()
    })
}

/// The journal notice for a diagnostic kind, or None for a kind the journal
/// records elsewhere. Kinds only a snapshot or stream walk produces are
/// errors.
fn notice_kind(d: &Diagnostic) -> Result<Option<NoticeKind>> {
    use DiagnosticKind as K;
    use NoticeKind as N;
    let error = || {
        d.error
            .as_ref()
            .map(|e| e.code)
            .ok_or_else(|| d.kind.unexpected())
    };
    Ok(Some(match d.kind {
        K::LinkDecode => N::NetworkDecode(error()?),
        K::IpChecksumInvalid => N::IpChecksumInvalid,
        K::TunnelScopeLimit => N::TunnelScopeLimit,
        K::FragmentContextsReset => N::FragmentContextsReset,
        K::FragmentContextReset => N::FragmentContextReset(error()?),
        K::Normalization => N::Normalization(error()?),
        K::OuterUdpChecksumInvalid => N::OuterUdpChecksumInvalid,
        K::OuterUdpChecksumUnchecked => N::OuterUdpChecksumUnchecked,
        K::OuterUdpRejected => N::OuterUdpRejected(error()?),
        K::TunnelDepthLimit => N::TunnelDepthLimit,
        K::TunnelRejected => N::TunnelRejected(error()?),
        K::NotTcp => N::NotTcp,
        K::TransportRejected => N::TransportRejected(error()?),
        K::TransportNotTcp => N::TransportNotTcp,
        K::TcpChecksumUnchecked => N::TcpChecksumUnchecked,
        // An invalid TCP checksum is a reason on the segment's decision.
        K::TcpChecksumInvalid => return Ok(None),
        K::TimestampAbsent
        | K::TimestampNotExact
        | K::SnaplenTruncated
        | K::IpChecksumRejected
        | K::FragmentIncomplete
        | K::FragmentContextEvicted
        | K::MetadataChecksumUnsupported
        | K::MetadataChecksumRejected
        | K::MetadataRejected
        | K::UdpChecksumInvalid
        | K::UdpChecksumUnchecked => return Err(d.kind.unexpected()),
    }))
}

impl PacketObserver for Pipeline<'_> {
    fn packet(&mut self, start: &PacketStart<'_>) -> Result<()> {
        let meta = start.packet.meta;
        if meta.frame != self.summary.packets + 1 {
            return Err(bad("history_frame", "noncontiguous packet numbering"));
        }
        let record_offset = start.packet.record_offset;
        let row = PacketRow {
            frame: meta.frame,
            record_offset,
            data_offset: record_offset
                .checked_add(meta.data_offset as u64)
                .ok_or_else(|| Error::limit("offset"))?,
            cap: meta.captured_len,
            original: meta.original_len,
            section: meta.section,
            interface: meta.interface,
            link: meta.link_type,
            digest: sha256::digest(start.packet.data),
        };
        let encoded = row.encode();
        self.quota.borrow_mut().charge(encoded.len() as u64)?;
        self.table.seek(SeekFrom::End(0))?;
        self.table.write_all(&encoded)?;
        let mut body = Encoder::from_bytes(encoded);
        body.u64(start.packet.record.len() as u64);
        body.hash(&sha256::digest(start.packet.record));
        if let Some(t) = meta.timestamp {
            body.u8(1);
            body.u64(t.ticks);
            body.u8(t.resolution.to_pcapng()?);
            body.i64(t.offset_seconds);
        } else {
            body.u8(0);
        }
        self.journal.append(journal::PACKET, &body.0)?;
        self.summary.packets += 1;
        Ok(())
    }

    fn check(&mut self) -> Result<()> {
        self.cancel.check()
    }

    fn diagnostic(&mut self, d: Diagnostic) -> Result<()> {
        if d.kind == DiagnosticKind::FragmentIncomplete {
            let code = d.fragment.ok_or_else(|| d.kind.unexpected())?;
            return self.notice(
                NoticeKind::Fragment(FragmentNotice::of(code)?),
                d.packets.iter().map(|p| p.frame).collect(),
            );
        }
        match notice_kind(&d)? {
            Some(kind) => self.notice(kind, vec![d.frame]),
            None => Ok(()),
        }
    }

    fn link_frame(&mut self, frame: LinkFrame<'_>) -> Result<()> {
        self.notice(
            NoticeKind::OutsideTcpHistory(LinkFrameKind::of(frame.protocol)?),
            vec![frame.frame],
        )
    }

    fn tcp_segment(&mut self, arrival: Arrival<'_>, segment: TcpOutcome) -> Result<()> {
        let d = arrival.datagram;
        let frame = arrival.frame;
        let (source, destination) = (segment.header.source, segment.header.destination);
        let (a, b, direction) = if source <= destination {
            (source, destination, 0)
        } else {
            (destination, source, 1)
        };
        let key = Key {
            section: d.scope.section,
            interface: d.scope.interface,
            link_interface: d.scope.link_interface,
            vlans: d.scope.vlans.clone(),
            tunnels: d.scope.tunnel.clone(),
            a,
            b,
        };
        let mut witnesses = Vec::new();
        for span in d.payload.spans() {
            let p = PacketRow::get(&mut self.table, span.packet.frame)?;
            if p.record_offset != span.packet.record_offset
                || span
                    .packet_start
                    .checked_add(span.end - span.start)
                    .is_none_or(|end| end > p.cap as usize)
            {
                return Err(bad(
                    "history_witness",
                    "source range outside indexed packet",
                ));
            }
            witnesses.push(Witness {
                start: u32::try_from(span.start).map_err(|_| Error::limit("span"))?,
                end: u32::try_from(span.end).map_err(|_| Error::limit("span"))?,
                frame: p.frame,
                record_offset: p.record_offset,
                packet_start: span.packet_start as u32,
                source_offset: p
                    .data_offset
                    .checked_add(span.packet_start as u64)
                    .ok_or_else(|| Error::limit("span"))?,
            });
        }
        let input = match TcpInput::new(
            key,
            direction,
            frame,
            arrival.time,
            d.payload.data().to_vec(),
            witnesses,
            &self.config,
        ) {
            Ok(p) => p,
            Err(e) => return self.notice(NoticeKind::TcpInputRejected(e.code), vec![frame]),
        };
        let mut decision = self
            .states
            .as_mut()
            .ok_or_else(|| bad("history_state", "state store finished"))?
            .ingest(&input)?;
        if segment.checksum == wire::Checksum::Invalid {
            decision.reasons.push(Reason::TcpChecksumInvalid);
        } else if segment.checksum == wire::Checksum::NotChecked {
            decision.reasons.push(Reason::TcpChecksumUnchecked);
        }
        let (offset, digest) = self
            .journal
            .append(journal::TCP, &tcp_record(&input, &decision)?)?;
        self.summary.tcp_records += 1;
        if !input.payload().is_empty() {
            for p in &decision.placements {
                let end = p
                    .offset
                    .checked_add(input.payload().len() as i64)
                    .ok_or_else(|| Error::limit("sequence_span"))?;
                index::append(
                    &mut self.placements,
                    &Row {
                        generation: p.generation,
                        direction: p.direction,
                        selected: p.selected,
                        start: p.offset,
                        end,
                        record_offset: offset,
                        record_digest: digest,
                        ordinal: self.journal.count,
                    },
                    &self.quota,
                )?;
            }
        }
        Ok(())
    }
}
fn source_hash(path: &Path, c: &Config, cancel: &Cancellation) -> Result<SourceIdentity> {
    workspace::regular(path)?;
    let mut f = File::open(path)?;
    let mut b = [0u8; 65536];
    let mut h = Sha256::new();
    let mut n = 0u64;
    loop {
        cancel.check()?;
        let k = f.read(&mut b)?;
        if k == 0 {
            break;
        }
        n = n
            .checked_add(k as u64)
            .ok_or_else(|| Error::limit("source"))?;
        if n > c.max_source_bytes {
            return Err(Error::limit("source"));
        }
        h.update(&b[..k]);
    }
    Ok(SourceIdentity {
        sha256: h.finalize(),
        bytes: n,
    })
}
/// Two streaming source passes. This does not allocate a capture-sized buffer or
/// call an external parser. Output is a new private workspace; partial workspaces
/// remain unsealed and can be inspected/recovered explicitly. A [`Config`]
/// builds with the default capture and walk limits.
pub fn analyze_file(
    source: &Path,
    destination: &Path,
    profile: impl Into<ReplayProfile>,
    cancel: &Cancellation,
) -> Result<Summary> {
    let profile = profile.into();
    profile.validate()?;
    let config = profile.config.clone();
    let identity = source_hash(source, &config, cancel)?;
    let workspace = Workspace::create(destination, config.max_disk_bytes)?;
    let q = workspace.quota().clone();
    let writer = Writer::create(
        &workspace.path(JOURNAL),
        identity.clone(),
        profile.clone(),
        q.clone(),
    )?;
    let table = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(workspace.path(PACKETS))?;
    let placements = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(workspace.path(PLACEMENTS))?;
    let states = Store::new(
        &workspace.path(STATE),
        config.clone(),
        identity.clone(),
        q.clone(),
    )?;
    let mut p = Pipeline {
        journal: writer,
        table,
        placements,
        states: Some(states),
        config: config.clone(),
        quota: q.clone(),
        cancel,
        summary: Summary {
            source: identity.clone(),
            packets: 0,
            tcp_records: 0,
            notices: 0,
            intervals: 0,
            disk_high_water: 0,
            sealed: false,
        },
    };
    let mut walk = LayerWalk::new(walk_config(identity.sha256, &profile.walk));
    let run = (|| -> Result<()> {
        let limits = capture_limits(&profile)?;
        let mut reader = CaptureReader::new(File::open(source)?, limits, ParseMode::Strict)?;
        let mut hash = Sha256::new();
        let mut consumed = 0u64;
        while let Some(record) = reader.next_record()? {
            cancel.check()?;
            hash.update(record.raw());
            consumed = consumed
                .checked_add(record.raw().len() as u64)
                .ok_or_else(|| Error::limit("source"))?;
            if let Some(packet) = Packet::of(&record) {
                walk.packet(&packet, &mut p, &mut PassThrough)?;
            }
        }
        if (SourceIdentity {
            sha256: hash.finalize(),
            bytes: consumed,
        }) != identity
        {
            return Err(Error::new(
                ErrorCode::SourceMismatch,
                0,
                "source",
                "source changed between identity and analysis passes",
            ));
        }
        walk.finish(&mut p)?;
        p.states
            .take()
            .ok_or_else(|| bad("history_state", "missing store"))?
            .finish()?;
        p.table.sync_all()?;
        p.placements.sync_all()?;
        Ok(())
    })();
    if let Err(error) = run {
        let _ = p
            .journal
            .append(journal::ABORT, &[notice::error_code(error.code)]);
        return Err(error);
    }
    // Windows requires closing the source placement handle before external sort.
    drop(p.placements);
    drop(p.table);
    cancel.check()?;
    let total = index::sort_checked(
        workspace.root(),
        config.sort_entries,
        config.merge_fan_in,
        &q,
        || cancel.check(),
    )?;
    cancel.check()?;
    workspace.seal(
        &mut p.journal,
        [
            p.summary.packets,
            p.summary.tcp_records,
            p.summary.notices,
            total,
        ],
    )?;
    p.summary.intervals = total;
    p.summary.disk_high_water = q.borrow().peak;
    p.summary.sealed = true;
    Ok(p.summary)
}
/// Semantic verification rebuilds BOTH journal and indexes from the original
/// source into a caller-chosen NEW workspace. It does not trust a rehashed report.
pub fn verify_file(
    source: &Path,
    workspace: &Path,
    replay: &Path,
    cancel: &Cancellation,
) -> Result<Summary> {
    let mut old = Reader::open(&workspace.join(JOURNAL))?;
    while old.next_record()?.is_some() {}
    if !old.sealed {
        return Err(bad("history_verify", "unsealed input journal"));
    }
    let summary = analyze_file(source, replay, old.header.profile.clone(), cancel)?;
    for name in SEALED {
        cancel.check()?;
        let maximum = old.header.profile.config.max_disk_bytes;
        if workspace::hash_file(&workspace.join(name), maximum)?
            != workspace::hash_file(&replay.join(name), maximum)?
        {
            return Err(bad(
                "history_replay",
                "source-derived canonical projection mismatch",
            ));
        }
    }
    Ok(summary)
}
/// Restart by replay, not by trusting derived hot-state files. A torn final field
/// requires explicit authorization. Interior corruption is always an error.
pub fn recover_file(
    source: &Path,
    old: &Path,
    new: &Path,
    allow_torn_tail: bool,
    cancel: &Cancellation,
) -> Result<Summary> {
    let mut reader = Reader::open(&old.join(JOURNAL))?;
    let mut prefix = reader.header.bytes;
    loop {
        match reader.next_record() {
            Ok(Some(r)) => {
                if r.kind == journal::ABORT || r.kind == journal::SEAL {
                    // Do not include a terminal record in the replay prefix,
                    // but keep reading so Reader verifies EOF after it.
                    continue;
                }
                prefix = reader.position;
            }
            Ok(None) => break,
            Err(e) if allow_torn_tail && e.code == ErrorCode::Truncated => break,
            Err(e) => return Err(e),
        }
    }
    if source_hash(source, &reader.header.profile.config, cancel)? != reader.header.source {
        return Err(bad("history_recovery", "changed source"));
    }
    let result = analyze_file(source, new, reader.header.profile.clone(), cancel)?;
    let mut a = File::open(old.join(JOURNAL))?.take(prefix);
    let mut b = File::open(new.join(JOURNAL))?.take(prefix);
    if workspace::hash_reader(&mut a, prefix)? != workspace::hash_reader(&mut b, prefix)? {
        return Err(bad(
            "history_recovery",
            "new replay does not reproduce valid original prefix",
        ));
    }
    Ok(result)
}

#[cfg(test)]
mod claims_tests {
    #[test]
    fn every_claim_is_false_and_made_once_per_object() {
        assert!(pcap_evidence_core::claims::all_false_and_unique(&[
            super::SUMMARY_CLAIMS
        ]));
    }
}
