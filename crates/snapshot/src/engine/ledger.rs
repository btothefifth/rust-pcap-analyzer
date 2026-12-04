//! The snapshot's observer of the packet walk: one observation per packet,
//! each ending in a terminal disposition.
use super::{each_packet, fragment_notice, Config, Disposition, PacketObservation};
use crate::datagram::DatagramAnalysis;
use pcap_evidence_core::fragment::FragmentNotice;
use pcap_evidence_core::pipeline::{
    Arrival, Diagnostic, DiagnosticKind, LinkFrame, PacketDisposition, PacketObserver, PacketStart,
    TcpOutcome,
};
use pcap_evidence_core::sha256;
use pcap_evidence_core::tcp::{Assignment, FlowResult};
use pcap_evidence_core::wire::UdpDatagram;
use pcap_evidence_core::{Error, ErrorCode, Result};

/// How the snapshot reports a diagnostic kind.
enum Rendering {
    /// A warning on each packet.
    Warning(&'static str),
    /// A rejecting disposition for each packet.
    Rejected { code: &'static str, detail: String },
    /// An incomplete fragment set.
    Fragment(&'static str),
}

/// The snapshot's v1 names. Kinds that only a layered walk produces are
/// absent: the snapshot walk decodes directly (see `pipeline::Decoder::Direct`).
fn render(diagnostic: &Diagnostic) -> Result<Rendering> {
    use DiagnosticKind as K;
    let rejected = || -> Result<Rendering> {
        let error = diagnostic
            .error
            .as_ref()
            .ok_or_else(|| diagnostic.kind.unexpected())?;
        Ok(Rendering::Rejected {
            code: error.code.as_str(),
            detail: error.to_string(),
        })
    };
    Ok(match diagnostic.kind {
        // Parity row "diagnostic name: a packet without a timestamp".
        K::TimestampAbsent => Rendering::Warning("capture_timestamp_absent"),
        // Parity row "diagnostic name: a timestamp that is not a whole number
        // of nanoseconds".
        K::TimestampNotExact => Rendering::Warning("timestamp_not_exact_in_nanoseconds"),
        K::SnaplenTruncated => Rendering::Warning("snaplen_truncated_packet"),
        K::LinkDecode | K::TransportRejected => rejected()?,
        K::IpChecksumInvalid => Rendering::Warning("invalid_ipv4_checksum_observed"),
        K::IpChecksumRejected => Rendering::Rejected {
            code: "checksum",
            detail: "IPv4 checksum rejected by configured policy".into(),
        },
        K::FragmentIncomplete => Rendering::Fragment(
            diagnostic
                .fragment
                .ok_or_else(|| diagnostic.kind.unexpected())?,
        ),
        K::TcpChecksumInvalid => Rendering::Warning("invalid_tcp_checksum_observed"),
        K::TcpChecksumUnchecked => Rendering::Warning("unsupported_tcp_checksum_operands"),
        K::UdpChecksumInvalid => Rendering::Warning("invalid_udp_checksum_observed"),
        K::UdpChecksumUnchecked => Rendering::Warning("unsupported_udp_checksum_operands"),
        K::TunnelScopeLimit
        | K::FragmentContextEvicted
        | K::FragmentContextsReset
        | K::FragmentContextReset
        | K::Normalization
        | K::OuterUdpChecksumInvalid
        | K::OuterUdpChecksumUnchecked
        | K::OuterUdpRejected
        | K::TunnelDepthLimit
        | K::TunnelRejected
        | K::MetadataChecksumUnsupported
        | K::MetadataChecksumRejected
        | K::MetadataRejected
        | K::NotTcp
        | K::TransportNotTcp => return Err(diagnostic.kind.unexpected()),
    })
}

fn warning(kind: DiagnosticKind) -> Result<&'static str> {
    let diagnostic = Diagnostic {
        kind,
        packets: Vec::new(),
        frame: 0,
        error: None,
        fragment: None,
    };
    match render(&diagnostic)? {
        Rendering::Warning(name) => Ok(name),
        _ => Err(kind.unexpected()),
    }
}

pub(super) struct Ledger<'a> {
    config: &'a Config,
    pub(super) packets: Vec<PacketObservation>,
    pub(super) notices: Vec<FragmentNotice>,
    pub(super) datagrams: Vec<DatagramAnalysis>,
    pub(super) flows: Vec<FlowResult>,
    udp_retained: usize,
}

impl<'a> Ledger<'a> {
    pub(super) fn new(config: &'a Config) -> Self {
        Self {
            config,
            packets: Vec::new(),
            notices: Vec::new(),
            datagrams: Vec::new(),
            flows: Vec::new(),
            udp_retained: 0,
        }
    }
}

impl PacketObserver for Ledger<'_> {
    fn packet(&mut self, start: &PacketStart<'_>) -> Result<()> {
        let meta = start.packet.meta;
        if meta.frame != self.packets.len() as u64 + 1 {
            return Err(Error::new(
                ErrorCode::Invariant,
                start.packet.record_offset,
                "frame",
                "noncontiguous packet numbering",
            ));
        }
        let mut warnings: Vec<_> = start.packet.warnings.iter().map(|w| w.code).collect();
        if start.snaplen_truncated() {
            warnings.push(warning(DiagnosticKind::SnaplenTruncated)?);
        }
        if let Some(kind) = start.timestamp_diagnostic() {
            warnings.push(warning(kind)?);
        }
        self.packets.push(PacketObservation {
            id: start.id,
            metadata: meta.clone(),
            packet_sha256: sha256::digest(start.packet.data),
            source: None,
            destination: None,
            transport: None,
            disposition: Disposition::Pending,
            warnings,
        });
        Ok(())
    }

    fn disposition(
        &mut self,
        packet: pcap_evidence_core::provenance::PacketId,
        disposition: PacketDisposition,
    ) -> Result<()> {
        each_packet(&mut self.packets, &[packet], |p| {
            p.disposition = match disposition {
                PacketDisposition::FragmentPending => Disposition::FragmentPending,
            }
        })
    }

    fn diagnostic(&mut self, diagnostic: Diagnostic) -> Result<()> {
        match render(&diagnostic)? {
            Rendering::Warning(name) => each_packet(&mut self.packets, &diagnostic.packets, |p| {
                p.warnings.push(name);
            }),
            Rendering::Rejected { code, detail } => {
                each_packet(&mut self.packets, &diagnostic.packets, |p| {
                    p.disposition = Disposition::Rejected {
                        code,
                        detail: detail.clone(),
                    };
                })
            }
            Rendering::Fragment(code) => {
                let notice = FragmentNotice {
                    code,
                    packets: diagnostic.packets,
                };
                fragment_notice(&mut self.packets, &notice)?;
                self.notices.push(notice);
                Ok(())
            }
        }
    }

    fn link_frame(&mut self, frame: LinkFrame<'_>) -> Result<()> {
        Err(Error::new(
            ErrorCode::Invariant,
            0,
            "link_frame",
            format!("the direct decoder produced a {} frame", frame.protocol),
        ))
    }

    fn tcp_segment(&mut self, arrival: Arrival<'_>, segment: TcpOutcome) -> Result<()> {
        let assignment = segment.assignment.ok_or_else(|| {
            Error::new(
                ErrorCode::Invariant,
                0,
                "tcp_evidence",
                "a snapshot segment needs a generation assignment",
            )
        })?;
        let (source, destination) = (segment.header.source, segment.header.destination);
        each_packet(&mut self.packets, &arrival.packets, |p| {
            p.source = Some(source);
            p.destination = Some(destination);
            p.transport = Some("tcp");
            p.disposition = match &assignment {
                Assignment::Assigned { flow_id, direction } => Disposition::Tcp {
                    flow: *flow_id,
                    direction: *direction,
                },
                Assignment::Ambiguous { candidate_flow_ids } => Disposition::Ambiguous {
                    flows: candidate_flow_ids.clone(),
                },
                Assignment::Unassigned { reason } => Disposition::Rejected {
                    code: reason,
                    detail: "cannot safely assign a connection generation".into(),
                },
            };
        })
    }

    fn datagram(&mut self, arrival: Arrival<'_>, datagram: UdpDatagram) -> Result<()> {
        each_packet(&mut self.packets, &arrival.packets, |p| {
            p.source = Some(datagram.source);
            p.destination = Some(datagram.destination);
            p.transport = Some("udp");
            p.disposition = Disposition::Udp;
        })?;
        // Parity row "UDP payload evidence": only a datagram on a configured
        // DNP3 port keeps its bytes.
        let config = self.config;
        if datagram.payload.is_empty()
            || !(config.dnp3_ports.contains(&datagram.source.port)
                || config.dnp3_ports.contains(&datagram.destination.port))
        {
            return Ok(());
        }
        if self.datagrams.len() >= config.limits.max_protocol_messages {
            return Err(Error::limit("udp_applications"));
        }
        let retained = self
            .udp_retained
            .checked_add(datagram.payload.len())
            .ok_or_else(|| Error::limit("udp_retained_payload"))?;
        if retained > config.limits.max_retained_payload {
            return Err(Error::limit("udp_retained_payload"));
        }
        if let Some(application) = crate::datagram::analyze_udp(
            &arrival.datagram.scope,
            &datagram,
            &arrival.packets,
            &config.dnp3_ports,
            &config.limits,
        )? {
            self.datagrams.push(application);
            self.udp_retained = retained;
        }
        Ok(())
    }

    fn flow_result(&mut self, flow: FlowResult) -> Result<()> {
        self.flows.push(flow);
        Ok(())
    }
}
