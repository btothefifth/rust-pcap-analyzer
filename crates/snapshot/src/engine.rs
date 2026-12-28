//! Capture analysis, transport reconstruction, and protocol correlation.
use crate::correlate::{AttemptMatch, Transaction};
use crate::protocol::{Direction, ProbeRegistry};
use pcap_evidence_core::capture::{CaptureIter, PacketMeta, ParseMode, RecordKind};
use pcap_evidence_core::fragment::FragmentNotice;
use pcap_evidence_core::pipeline::{
    Contexts, Decoder, LayerWalk, Layered, NeverEvict, OnError, Overflow, Packet, Transports,
    WalkConfig,
};
use pcap_evidence_core::provenance::PacketId;
use pcap_evidence_core::sha256;
use pcap_evidence_core::tcp::{Cut, FlowResult, OverlapPolicy};
use pcap_evidence_core::wire::{ChecksumPolicy, Endpoint, Scope};
use pcap_evidence_core::{Error, ErrorCode, Limits, Result};
use pcap_evidence_protocols::dnp3::Dnp3Result;
use pcap_evidence_protocols::iec104::Iec104Result;
use pcap_evidence_protocols::modbus::ModbusResult;
use pcap_evidence_protocols::ProtocolId;

mod ledger;
pub(crate) mod replay;
pub use replay::{OnLine, Replay, ReplayFrame, Start, Vlans};

#[derive(Clone, Debug)]
pub struct Config {
    pub limits: Limits,
    pub parse_mode: ParseMode,
    pub overlap_policy: OverlapPolicy,
    pub checksum_policy: ChecksumPolicy,
    pub idle_timeout_ns: i128,
    pub dnp3_ports: Vec<u16>,
    pub modbus_ports: Vec<u16>,
    pub iec104_ports: Vec<u16>,
    /// Tunnel decoding (`--tunnel-depth`). The default decodes tunnels as the
    /// stream engine does; `None` (`--tunnel-depth 0`) decodes the capture link
    /// straight to IP and reports a tunnel protocol as an unsupported transport.
    pub tunnels: Option<Tunnels>,
}
/// The layered walk the stream engine uses: link extensions, normalization and
/// up to `max_depth` tunnels, with one fragment reassembly context per tunnel
/// path. The tunnel contexts share the fragment budgets (`max_retained_payload`,
/// `max_fragment_sets`) among `max_contexts`; the context with no tunnel path
/// keeps the whole budget, as under direct decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tunnels {
    pub max_depth: usize,
    pub max_contexts: usize,
}
impl Default for Tunnels {
    /// The stream engine's defaults.
    fn default() -> Self {
        Self {
            max_depth: 4,
            max_contexts: 32,
        }
    }
}
impl Default for Config {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            parse_mode: ParseMode::Strict,
            overlap_policy: OverlapPolicy::RejectConflict,
            checksum_policy: ChecksumPolicy::Observe,
            idle_timeout_ns: 120_000_000_000,
            dnp3_ports: vec![20000],
            modbus_ports: vec![502],
            iec104_ports: vec![2404],
            tunnels: Some(Tunnels::default()),
        }
    }
}
impl Config {
    /// The configured server ports of a protocol: a reported selection hint, and
    /// for Modbus the side that fixes the message role.
    pub fn ports(&self, protocol: ProtocolId) -> &[u16] {
        match protocol {
            ProtocolId::Dnp3 => &self.dnp3_ports,
            ProtocolId::Modbus => &self.modbus_ports,
            ProtocolId::Iec104 => &self.iec104_ports,
            _ => &[],
        }
    }
    pub fn validate(&self) -> Result<()> {
        self.limits.validate()?;
        if self.idle_timeout_ns <= 0 {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "idle_timeout",
                "must be positive",
            ));
        }
        if self
            .dnp3_ports
            .iter()
            .any(|port| self.modbus_ports.contains(port) || self.iec104_ports.contains(port))
            || self
                .modbus_ports
                .iter()
                .any(|port| self.iec104_ports.contains(port))
        {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "protocol_ports",
                "a port cannot select two dissectors",
            ));
        }
        if self.dnp3_ports.len() + self.modbus_ports.len() + self.iec104_ports.len() > 128 {
            return Err(Error::limit("protocol_ports"));
        }
        // The stream engine's bounds.
        if let Some(tunnels) = self.tunnels {
            if !(1..=16).contains(&tunnels.max_depth) || !(1..=256).contains(&tunnels.max_contexts)
            {
                return Err(Error::new(
                    ErrorCode::Usage,
                    0,
                    "tunnels",
                    "tunnel depth must be 1-16 and contexts 1-256",
                ));
            }
            // Each tunnel context gets an equal share of the fragment sets
            // and of the retained payload; fewer than one per context would
            // leave a share of none.
            if self.limits.max_fragment_sets < tunnels.max_contexts
                || self.limits.max_retained_payload < tunnels.max_contexts
            {
                return Err(Error::new(
                    ErrorCode::Usage,
                    0,
                    "tunnels",
                    "with tunnel decoding (the default), max_fragment_sets and \
                     max_retained_payload must each be at least tunnels.max_contexts; \
                     lower max_contexts or set tunnels to None",
                ));
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug)]
pub enum Disposition {
    Pending,
    Tcp {
        flow: usize,
        direction: usize,
    },
    Udp,
    FragmentPending,
    FragmentIncomplete {
        reason: &'static str,
    },
    /// A packet the walk refused: `reason` is a diagnostic name
    /// ([`pcap_evidence_core::pipeline::DiagnosticKind::as_str`]) or a TCP
    /// assignment reason, `error` the decoder's error when there is one.
    Rejected {
        reason: &'static str,
        error: Option<Error>,
    },
    Ambiguous {
        flows: Vec<usize>,
    },
    /// A link frame or an ICMP/SCTP datagram reported as metadata (only with
    /// tunnel decoding, [`Config::tunnels`]).
    Metadata {
        protocol: &'static str,
        supported: bool,
    },
}
impl Disposition {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Tcp { .. } => "tcp_assigned",
            Self::Udp => "udp_observed",
            Self::FragmentPending => "fragment_pending",
            Self::FragmentIncomplete { .. } => "fragment_incomplete",
            Self::Rejected { .. } => "rejected_or_unsupported",
            Self::Ambiguous { .. } => "ambiguous_generation",
            Self::Metadata { .. } => "metadata_observed",
        }
    }
}
#[derive(Clone, Debug)]
pub struct PacketObservation {
    pub id: PacketId,
    pub metadata: PacketMeta,
    pub packet_sha256: [u8; 32],
    pub source: Option<Endpoint>,
    pub destination: Option<Endpoint>,
    pub transport: Option<&'static str>,
    pub disposition: Disposition,
    /// Warning names: capture record warnings and diagnostic names.
    pub warnings: Vec<&'static str>,
    /// For a rejected tunnel candidate whose datagram was still delivered as
    /// UDP, the rejection's error.
    pub tunnel_rejection: Option<Error>,
    /// The tunnel hops decapsulated from this packet, outermost first, as
    /// `TunnelHop::v1_label`. Empty without tunnel decoding.
    pub tunnel_path: Vec<String>,
}
#[derive(Clone, Debug)]
pub enum ApplicationData {
    Dnp3(Dnp3Result),
    Modbus(ModbusResult),
    Iec104(Iec104Result),
    Failed(Error),
    /// A decoder of `protocol` failed (a limit or an invariant) on bytes of a
    /// known capture. Every transaction of its flow then has a competing
    /// observation: the failed direction's messages are unknown.
    DecodeFailed {
        protocol: ProtocolId,
        capture: [u8; 32],
        error: Error,
    },
}
impl ApplicationData {
    /// Whether the result carries a decode failure, a protocol issue or an
    /// incomplete message.
    pub fn has_diagnostics(&self) -> bool {
        match self {
            Self::Failed(_) | Self::DecodeFailed { .. } => true,
            Self::Dnp3(d) => !d.issues().is_empty() || d.messages().iter().any(|m| !m.complete()),
            Self::Modbus(m) => !m.issues.is_empty(),
            Self::Iec104(i) => !i.issues.is_empty(),
        }
    }
    /// The source packets of each decoded message, in message order.
    pub fn message_packets(&self) -> Vec<Vec<PacketId>> {
        match self {
            Self::Dnp3(d) => d.messages().iter().map(|m| m.packets().to_vec()).collect(),
            Self::Modbus(m) => m.messages.iter().map(|m| m.raw().packets()).collect(),
            Self::Iec104(i) => i.messages.iter().map(|m| m.raw().packets()).collect(),
            Self::Failed(_) | Self::DecodeFailed { .. } => Vec::new(),
        }
    }
}
#[derive(Clone, Debug)]
pub struct ApplicationAnalysis {
    pub flow: usize,
    pub direction: usize,
    pub protocol: &'static str,
    pub data: ApplicationData,
}
#[derive(Clone, Debug)]
pub struct Analysis {
    pub capture_sha256: [u8; 32],
    pub labels_sha256: Option<[u8; 32]>,
    pub capture_bytes: usize,
    config: Config,
    pub records: usize,
    pub metadata_records: usize,
    pub secret_blocks: usize,
    pub packets: Vec<PacketObservation>,
    flows: Vec<FlowResult>,
    selections: Vec<crate::detection::Selection>,
    applications: Vec<ApplicationAnalysis>,
    pub datagrams: Vec<crate::datagram::DatagramAnalysis>,
    pub fragment_notices: Vec<FragmentNotice>,
    pub transactions: Vec<Transaction>,
    /// Independent fragment-level candidate identifiers; never application acceptance.
    pub dnp3_confirmation_candidates: Vec<crate::correlate::Dnp3ConfirmationCandidate>,
    pub dnp3_confirmation_error: Option<Error>,
    pub attempt_matches: Vec<AttemptMatch>,
    pub correlation_error: Option<Error>,
}
impl Analysis {
    /// Configuration that produced this snapshot.
    ///
    /// ```compile_fail
    /// fn relabel(snapshot: &mut pcap_evidence::engine::Analysis) {
    ///     snapshot.config().modbus_ports.clear();
    /// }
    /// ```
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Finalized transport evidence used to assign and interpret application data.
    ///
    /// ```compile_fail
    /// fn replace(a: &mut pcap_evidence::engine::Analysis, b: &pcap_evidence::engine::Analysis) {
    ///     a.flows()[0] = b.flows()[0].clone();
    /// }
    /// ```
    pub fn flows(&self) -> &[FlowResult] {
        &self.flows
    }

    /// The protocol selection made for each flow, in flow order. The report reads
    /// it here; nothing recomputes it.
    pub fn selections(&self) -> &[crate::detection::Selection] {
        &self.selections
    }

    /// The application observations used to finalize the snapshot's transactions.
    /// To correlate an edited collection, copy this slice and call
    /// [`crate::correlate::transactions`] on the copy.
    ///
    /// ```compile_fail
    /// fn relabel(snapshot: &mut pcap_evidence::engine::Analysis) {
    ///     snapshot.applications()[0].flow = 2;
    /// }
    /// ```
    pub fn applications(&self) -> &[ApplicationAnalysis] {
        &self.applications
    }

    /// Reports parse warnings, incomplete reconstruction, and protocol diagnostics.
    pub fn has_diagnostics(&self) -> bool {
        self.datagrams.iter().any(|d| match &d.data {
            Err(_) => true,
            Ok(result) => {
                !result.issues().is_empty() || result.messages().iter().any(|m| !m.complete())
            }
        }) || self.packets.iter().any(|p| {
            !p.warnings.is_empty()
                || !matches!(
                    p.disposition,
                    Disposition::Tcp { .. }
                        | Disposition::Udp
                        | Disposition::Metadata {
                            supported: true,
                            ..
                        }
                )
        }) || !self.fragment_notices.is_empty()
            || self.correlation_error.is_some()
            || self.dnp3_confirmation_error.is_some()
            || self.flows.iter().any(|f| {
                f.midstream
                    || !f.closed
                    || !f.anomalies.is_empty()
                    || !f.reconstruction_errors.is_empty()
                    || f.streams
                        .iter()
                        .flatten()
                        .any(|s| !s.gaps.is_empty() || !s.conflicts.is_empty())
            })
            || self.applications.iter().any(|a| a.data.has_diagnostics())
    }
}
fn each_packet<F: FnMut(&mut PacketObservation)>(
    packets: &mut [PacketObservation],
    ids: &[PacketId],
    mut action: F,
) -> Result<()> {
    for id in ids {
        let index = id
            .frame
            .checked_sub(1)
            .and_then(|x| usize::try_from(x).ok())
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Invariant,
                    0,
                    "packet_identity",
                    "invalid frame ID",
                )
            })?;
        let packet = packets
            .get_mut(index)
            .filter(|p| p.id == *id)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Invariant,
                    0,
                    "packet_identity",
                    "provenance points outside this capture",
                )
            })?;
        action(packet);
    }
    Ok(())
}
fn fragment_notice(packets: &mut [PacketObservation], notice: &FragmentNotice) -> Result<()> {
    each_packet(packets, &notice.packets, |packet| {
        packet.disposition = Disposition::FragmentIncomplete {
            reason: notice.code,
        };
    })
}
/// The snapshot walk: direct decoding, or with [`Config::tunnels`] the stream
/// engine's layered decoding; reassembly failures abort the analysis; TCP loss
/// witnesses.
fn walk_config(config: &Config, capture: [u8; 32]) -> WalkConfig {
    let (decoder, contexts, outer) = match config.tunnels {
        // A direct decode has no tunnel path, so there is one context.
        None => (Decoder::Direct, (config.limits.clone(), usize::MAX), None),
        // The tunnel contexts share the fragment budgets; the untunnelled
        // context keeps all of it, so an untunnelled capture reassembles as
        // under direct decoding, and the walk retains less than twice the
        // configured fragment payload.
        Some(tunnels) => {
            let mut limits = config.limits.clone();
            // `Config::validate` keeps both shares at least one.
            limits.max_retained_payload /= tunnels.max_contexts;
            limits.max_fragment_sets /= tunnels.max_contexts;
            (
                Decoder::Layered(Layered {
                    max_tunnel_depth: tunnels.max_depth,
                    max_scope_hops: None,
                    rejected_tunnel_udp: true,
                    transports: Transports::MetadataFirst,
                }),
                (limits, tunnels.max_contexts),
                Some(config.limits.clone()),
            )
        }
    };
    WalkConfig {
        capture,
        checksum_policy: config.checksum_policy,
        decoder,
        loss_witnesses: true,
        contexts: Contexts {
            limits: contexts.0,
            outer,
            max: contexts.1,
            overflow: Overflow::EvictOldest,
            fragments_only: false,
            on_error: OnError::Fail,
        },
    }
}

pub fn analyze(input: &[u8], config: Config) -> Result<Analysis> {
    analyze_observing(input, config, None, |_, _, _, _| Ok(()))
}

/// Analyze a verified export in capture order. The caller supplies one
/// logical scope and reconstruction epoch per packet, excluding metadata
/// records. The returned evidence still refers to the input capture.
/// Epoch zero retains the supplied logical coordinates. Nonzero epochs
/// receive fresh section numbers in flow and datagram keys, so use the
/// packet's mapping to report its original logical section.
pub fn analyze_replay(input: &[u8], config: Config, frames: &[ReplayFrame]) -> Result<Analysis> {
    let start = None;
    let replay = Replay { frames, start };
    analyze_observing(input, config, Some(replay), |_, _, _, _| Ok(()))
}

/// Include original, duplicate and conflicting TCP observations from the
/// same generation decisions as the returned analysis. Discard callbacks
/// if analysis fails. Replay cuts apply before transaction selection.
pub fn analyze_observing(
    input: &[u8],
    config: Config,
    replay: Option<Replay<'_>>,
    observe: impl FnMut(usize, usize, u32, &pcap_evidence_core::provenance::EvidenceBytes) -> Result<()>,
) -> Result<Analysis> {
    let mut analysis = analyze_capture(input, config, replay, observe)?;
    if let Some(replay) = replay {
        replay::finish_pairs(&mut analysis, replay.frames)
    }
    Ok(analysis)
}

fn analyze_capture(
    input: &[u8],
    config: Config,
    replay: Option<Replay<'_>>,
    observe: impl FnMut(usize, usize, u32, &pcap_evidence_core::provenance::EvidenceBytes) -> Result<()>,
) -> Result<Analysis> {
    config.validate()?;
    if input.len() > config.limits.max_input_bytes {
        return Err(Error::limit("input_bytes"));
    }
    let mut scopes = replay
        .map(|replay| replay::Scopes::new(replay.frames, config.limits.max_records))
        .transpose()?;
    let identity = sha256::digest(input);
    let mut walk = LayerWalk::new(walk_config(&config, identity));
    let mut policy = NeverEvict::new(
        config.limits.clone(),
        config.idle_timeout_ns,
        config.overlap_policy,
    )?;
    let mut ledger = ledger::Ledger::new(&config);
    let mut records = 0;
    let mut metadata_records = 0;
    let mut secret_blocks = 0;
    for record in CaptureIter::new(input, config.limits.clone(), config.parse_mode)? {
        let record = record?;
        records += 1;
        let Some(packet) = Packet::of(&record) else {
            metadata_records += 1;
            if matches!(record.kind(), RecordKind::Secrets { .. }) {
                secret_blocks += 1;
            }
            continue;
        };
        if let Some(scopes) = &mut scopes {
            let (section, interface, line) = scopes.next(packet.meta.frame)?;
            policy.resume(replay.is_some_and(|replay| replay.resumed(packet.meta.frame)));
            let place = |scope: &mut Scope| {
                (scope.section, scope.interface) = (section, interface);
                if let Some(vlans) = line.and_then(|line| line.vlans) {
                    scope.vlans = vlans.stack().to_vec();
                }
                Ok(())
            };
            walk.packet_in_scope(&packet, &place, &mut ledger, &mut policy)?;
        } else {
            walk.packet(&packet, &mut ledger, &mut policy)?;
        }
    }
    if let Some(scopes) = scopes {
        scopes.finish()?;
    }
    // The tracker finishes immediately afterwards and ignores rejected prefixes.
    walk.finish(&mut ledger)?;
    if ledger.packets.iter().any(|p| {
        matches!(
            p.disposition,
            Disposition::Pending | Disposition::FragmentPending
        )
    }) {
        return Err(Error::new(
            ErrorCode::Invariant,
            0,
            "packet_conservation",
            "nonterminal packet disposition remains at EOF",
        ));
    }
    let cut = |first: &PacketId, last: &PacketId| {
        replay.map_or(Cut::default(), |replay| replay.cut(first, last))
    };
    policy.finish_observing(&mut ledger, cut, observe)?;
    let ledger::Ledger {
        mut packets,
        notices,
        datagrams,
        mut flows,
        ..
    } = ledger;
    let frames = replay.map_or(&[][..], |replay| replay.frames);
    replay::check_sides(&mut flows, &packets, frames);
    let registry = ProbeRegistry::applications()?;
    let mut applications = Vec::new();
    let mut selections = Vec::with_capacity(flows.len());
    for flow in &flows {
        each_packet(&mut packets, &flow.outside_syn_span, |p| {
            // A later handshake excludes this segment from the candidate generation.
            p.disposition = Disposition::Rejected {
                reason: "stream_position_outside_syn_span",
                error: None,
            };
        })?;
        let named = replay.and_then(|replay| replay.protocol(flow));
        let selection = crate::detection::classify(&registry, flow, &config, named)?;
        for direction in 0..2 {
            let stream = match &flow.streams[direction] {
                Some(s) if !s.chunks.is_empty() => s,
                _ => continue,
            };
            let (protocol, mut data) = if selection.ambiguous() {
                (
                    "ambiguous",
                    ApplicationData::Failed(Error::new(
                        ErrorCode::ProtocolFraming,
                        0,
                        "protocol_selection",
                        "multiple content/configuration interpretations remain unresolved",
                    )),
                )
            } else if let Some(index) = selection.single() {
                let application = &registry.entries()[index];
                (
                    application.protocol(),
                    application.decode(&Direction {
                        capture: identity,
                        flow,
                        direction,
                        stream,
                        config: &config,
                    }),
                )
            } else {
                continue;
            };
            let ends = flow.packets.first().zip(flow.packets.last());
            if let Some((replay, (first, last))) = replay.zip(ends) {
                let cut = replay.cut(first, last);
                let start = replay.start(&cut);
                // Where the start is known, no message was cut off there.
                let (resumes, continues) = (cut.resumes && start.is_none(), cut.continues);
                let answered = flow.answered(direction);
                match &mut data {
                    ApplicationData::Modbus(result) => {
                        result.cut_by_caller(stream, resumes, continues, answered);
                        start.iter().for_each(|start| result.after(start));
                    }
                    ApplicationData::Dnp3(result) => {
                        result.cut_by_caller(stream, resumes, continues);
                        start.iter().for_each(|start| result.after(start));
                    }
                    ApplicationData::Iec104(result) => {
                        result.cut_by_caller(stream, continues, answered);
                        start
                            .iter()
                            .for_each(|start| result.after(start, direction));
                    }
                    ApplicationData::Failed(_) | ApplicationData::DecodeFailed { .. } => {}
                }
            }
            applications.push(ApplicationAnalysis {
                flow: flow.id,
                direction,
                protocol,
                data,
            });
        }
        selections.push(selection);
    }
    let pair = |flows: &[FlowResult]| {
        let found = crate::correlate::transactions_with_flows(
            &applications,
            &config.limits,
            crate::correlate::BoundaryEvidence::Flows(flows),
            &|flow| replay.map_or([false; 2], |replay| replay.goes_on(flow)),
        );
        match found {
            Ok(t) => (t, None),
            Err(e) => (Vec::new(), Some(e)),
        }
    };
    let (mut transactions, mut correlation_error) = pair(&flows);
    // Only the pairs show that the clocks of a line are too far apart.
    if replay::check_clocks(&mut flows, &applications, &transactions, &packets, frames) {
        (transactions, correlation_error) = pair(&flows);
    }
    let (dnp3_confirmation_candidates, dnp3_confirmation_error) =
        match crate::correlate::dnp3_confirmation_candidates(
            &applications,
            &config.limits,
            crate::correlate::BoundaryEvidence::Flows(&flows),
        ) {
            Ok(candidates) => (candidates, None),
            Err(error) => (Vec::new(), Some(error)),
        };
    Ok(Analysis {
        capture_sha256: identity,
        labels_sha256: None,
        capture_bytes: input.len(),
        config,
        records,
        metadata_records,
        secret_blocks,
        packets,
        flows,
        selections,
        applications,
        datagrams,
        fragment_notices: notices,
        transactions,
        dnp3_confirmation_candidates,
        dnp3_confirmation_error,
        attempt_matches: Vec::new(),
        correlation_error,
    })
}

#[cfg(test)]
mod reassembly_tests;
