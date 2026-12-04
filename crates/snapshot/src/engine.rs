//! Capture analysis, transport reconstruction, and protocol correlation.
use crate::correlate::{AttemptMatch, Transaction};
use pcap_evidence_core::capture::{CaptureIter, PacketMeta, ParseMode, RecordKind};
use pcap_evidence_core::fragment::FragmentNotice;
use pcap_evidence_core::pipeline::{
    Contexts, Decoder, EvictionPolicy, LayerWalk, NeverEvict, OnError, Overflow, Packet, WalkConfig,
};
use pcap_evidence_core::provenance::PacketId;
use pcap_evidence_core::sha256;
use pcap_evidence_core::tcp::{FlowResult, OverlapPolicy};
use pcap_evidence_core::wire::{ChecksumPolicy, Endpoint};
use pcap_evidence_core::{Error, ErrorCode, Limits, Result};
use pcap_evidence_protocols::dnp3::{self, Dnp3Result};
use pcap_evidence_protocols::modbus::{self, ModbusResult, Role};

mod ledger;

#[derive(Clone, Debug)]
pub struct Config {
    pub limits: Limits,
    pub parse_mode: ParseMode,
    pub overlap_policy: OverlapPolicy,
    pub checksum_policy: ChecksumPolicy,
    pub idle_timeout_ns: i128,
    pub dnp3_ports: Vec<u16>,
    pub modbus_ports: Vec<u16>,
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
        }
    }
}
impl Config {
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
            .any(|port| self.modbus_ports.contains(port))
        {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "protocol_ports",
                "a port cannot select two dissectors",
            ));
        }
        if self.dnp3_ports.len() + self.modbus_ports.len() > 128 {
            return Err(Error::limit("protocol_ports"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug)]
pub enum Disposition {
    Pending,
    Tcp { flow: usize, direction: usize },
    Udp,
    FragmentPending,
    FragmentIncomplete { reason: &'static str },
    Rejected { code: &'static str, detail: String },
    Ambiguous { flows: Vec<usize> },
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
    pub warnings: Vec<&'static str>,
}
#[derive(Clone, Debug)]
pub enum ApplicationData {
    Dnp3(Dnp3Result),
    Modbus(ModbusResult),
    Failed(Error),
    /// The capture and generation remain known when Modbus decoding exhausts a limit.
    ModbusFailed {
        capture: [u8; 32],
        error: Error,
    },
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
                || !matches!(p.disposition, Disposition::Tcp { .. } | Disposition::Udp)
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
            || self.applications.iter().any(|a| match &a.data {
                ApplicationData::Failed(_) | ApplicationData::ModbusFailed { .. } => true,
                ApplicationData::Dnp3(d) => {
                    !d.issues().is_empty() || d.messages().iter().any(|m| !m.complete())
                }
                ApplicationData::Modbus(m) => !m.issues.is_empty(),
            })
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
/// The snapshot walk: direct decoding without tunnels, one reassembly context
/// whose failures abort the analysis, and TCP loss witnesses.
fn walk_config(config: &Config, capture: [u8; 32]) -> WalkConfig {
    WalkConfig {
        capture,
        checksum_policy: config.checksum_policy,
        decoder: Decoder::Direct,
        loss_witnesses: true,
        contexts: Contexts {
            limits: config.limits.clone(),
            // A direct decode has no tunnel path, so there is one context.
            max: usize::MAX,
            overflow: Overflow::EvictOldest,
            fragments_only: false,
            on_error: OnError::Fail,
        },
    }
}

pub fn analyze(input: &[u8], config: Config) -> Result<Analysis> {
    config.validate()?;
    if input.len() > config.limits.max_input_bytes {
        return Err(Error::limit("input_bytes"));
    }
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
        walk.packet(&packet, &mut ledger, &mut policy)?;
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
    policy.finish(&mut ledger)?;
    let ledger::Ledger {
        mut packets,
        notices,
        datagrams,
        flows,
        ..
    } = ledger;
    let mut applications = Vec::new();
    for flow in &flows {
        each_packet(&mut packets, &flow.outside_syn_span, |p| {
            p.disposition = Disposition::Rejected {
                code: "stream_position_outside_syn_span",
                detail: "later handshake excludes this segment from the candidate generation"
                    .into(),
            };
        })?;
        let detected = crate::detection::classify_flow(flow, &config)?;
        let dnp = detected.dnp3;
        let modbus = detected.modbus;
        for direction in 0..2 {
            let stream = match &flow.streams[direction] {
                Some(s) if !s.chunks.is_empty() => s,
                _ => continue,
            };
            let (protocol, data) = if dnp && modbus {
                (
                    "ambiguous",
                    ApplicationData::Failed(Error::new(
                        ErrorCode::ProtocolFraming,
                        0,
                        "protocol_selection",
                        "multiple content/configuration interpretations remain unresolved",
                    )),
                )
            } else if dnp {
                (
                    "dnp3",
                    match dnp3::decode(stream, &config.limits) {
                        Ok(d) => ApplicationData::Dnp3(d),
                        Err(e) => ApplicationData::Failed(e),
                    },
                )
            } else if modbus {
                let a_server = config.modbus_ports.contains(&flow.key.a.port);
                let b_server = config.modbus_ports.contains(&flow.key.b.port);
                let role = if a_server == b_server {
                    Role::Unknown
                } else if (direction == 0 && a_server) || (direction == 1 && b_server) {
                    Role::Response
                } else {
                    Role::Request
                };
                (
                    "modbus",
                    match modbus::decode(stream, role, &config.limits) {
                        Ok(d) => ApplicationData::Modbus(d),
                        Err(error) => ApplicationData::ModbusFailed {
                            capture: identity,
                            error,
                        },
                    },
                )
            } else {
                continue;
            };
            applications.push(ApplicationAnalysis {
                flow: flow.id,
                direction,
                protocol,
                data,
            });
        }
    }
    let (transactions, correlation_error) =
        match crate::correlate::transactions_with_flows(&applications, &config.limits, &flows) {
            Ok(t) => (t, None),
            Err(e) => (Vec::new(), Some(e)),
        };
    let (dnp3_confirmation_candidates, dnp3_confirmation_error) =
        match crate::correlate::dnp3_confirmation_candidates(&applications, &config.limits) {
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
