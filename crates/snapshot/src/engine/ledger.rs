//! The snapshot's observer of the packet walk: one observation per packet,
//! each ending in a terminal disposition.
use super::{each_packet, fragment_notice, Config, Disposition, PacketObservation};
use crate::datagram::DatagramAnalysis;
use pcap_evidence_core::fragment::FragmentNotice;
use pcap_evidence_core::pipeline::{
    Arrival, Diagnostic, DiagnosticKind, LinkFrame, PacketDisposition, PacketObserver, PacketStart,
    TcpOutcome, TransportMetadata,
};
use pcap_evidence_core::provenance::PacketId;
use pcap_evidence_core::sha256;
use pcap_evidence_core::tcp::{Assignment, FlowResult};
use pcap_evidence_core::tunnel::TunnelHop;
use pcap_evidence_core::wire::Datagram;
use pcap_evidence_core::wire::UdpDatagram;
use pcap_evidence_core::{Error, ErrorCode, Result};
use std::borrow::Cow;

/// How the snapshot reports a diagnostic kind.
enum Rendering {
    /// A warning on each packet.
    Warning(&'static str),
    /// A rejecting disposition for each packet.
    Rejected { code: &'static str, detail: String },
    /// An incomplete fragment set.
    Fragment(&'static str),
}

/// The snapshot's v1 names. Kinds that only a layered walk produces (with
/// `Config::tunnels`) use the stream engine's names; kinds of a resetting or
/// history walk are errors.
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
        K::Normalization | K::OuterUdpRejected | K::MetadataRejected => rejected()?,
        K::OuterUdpChecksumInvalid => Rendering::Warning("invalid_outer_udp_checksum_observed"),
        K::OuterUdpChecksumUnchecked => {
            Rendering::Warning("unsupported_outer_udp_checksum_operands")
        }
        K::TunnelDepthLimit => Rendering::Rejected {
            code: "tunnel_depth_limit",
            detail: "tunnel_depth_limit".into(),
        },
        K::TunnelRejected => Rendering::Rejected {
            code: TUNNEL_REJECTED,
            detail: format!(
                "tunnel_candidate_rejected:{}",
                diagnostic
                    .error
                    .as_ref()
                    .ok_or_else(|| diagnostic.kind.unexpected())?
            ),
        },
        K::MetadataChecksumUnsupported => {
            Rendering::Warning("unsupported_transport_checksum_operands")
        }
        K::MetadataChecksumRejected => Rendering::Rejected {
            code: "unsupported_transport_checksum_operands",
            detail: "unsupported_transport_checksum_operands".into(),
        },
        K::FragmentContextEvicted => Rendering::Warning("fragment_context_evicted"),
        K::TunnelScopeLimit
        | K::FragmentContextsReset
        | K::FragmentContextReset
        | K::NotTcp
        | K::TransportNotTcp => return Err(diagnostic.kind.unexpected()),
    })
}

const TUNNEL_REJECTED: &str = "tunnel_candidate_rejected";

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

impl Ledger<'_> {
    /// The packets that carried some bytes, or the packet being walked when
    /// the bytes carry no provenance (an empty payload).
    fn carriers(&self, packets: Vec<PacketId>) -> Result<Vec<PacketId>> {
        if !packets.is_empty() {
            return Ok(packets);
        }
        let current = self.packets.last().ok_or_else(|| {
            Error::new(
                ErrorCode::Invariant,
                0,
                "packet_identity",
                "a walk event before any packet",
            )
        })?;
        Ok(vec![current.id])
    }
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
        let mut warnings: Vec<Cow<'static, str>> = start
            .packet
            .warnings
            .iter()
            .map(|w| Cow::Borrowed(w.code))
            .collect();
        if start.snaplen_truncated() {
            warnings.push(Cow::Borrowed(warning(DiagnosticKind::SnaplenTruncated)?));
        }
        if let Some(kind) = start.timestamp_diagnostic() {
            warnings.push(Cow::Borrowed(warning(kind)?));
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
            tunnel_path: Vec::new(),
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
                p.warnings.push(Cow::Borrowed(name));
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
        if self.config.tunnels.is_none() {
            return Err(Error::new(
                ErrorCode::Invariant,
                0,
                "link_frame",
                format!("the direct decoder produced a {} frame", frame.protocol),
            ));
        }
        let packets = self.carriers(frame.bytes.packets())?;
        each_packet(&mut self.packets, &packets, |p| {
            p.disposition = Disposition::Metadata {
                protocol: frame.protocol,
                supported: frame.supported,
            };
        })
    }

    fn tunnel(&mut self, outer: &Datagram, hop: &TunnelHop) -> Result<()> {
        let packets = self.carriers(outer.payload.packets())?;
        let label = hop.v1_label();
        each_packet(&mut self.packets, &packets, |p| {
            p.tunnel_path.push(label.clone());
        })
    }

    fn transport_metadata(&mut self, metadata: TransportMetadata<'_>) -> Result<()> {
        let packets = self.carriers(metadata.datagram.payload.packets())?;
        each_packet(&mut self.packets, &packets, |p| {
            p.disposition = Disposition::Metadata {
                protocol: metadata.protocol,
                supported: !metadata.unchecked && !metadata.invalid,
            };
        })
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
            // A layered walk still delivers a UDP datagram whose tunnel
            // candidate it rejected; the rejection stays on the packet.
            if let Disposition::Rejected {
                code: TUNNEL_REJECTED,
                detail,
            } = std::mem::replace(&mut p.disposition, Disposition::Udp)
            {
                p.warnings.push(Cow::Owned(detail));
            }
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
