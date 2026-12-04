//! Datagram-local DNP3 analysis. Each invocation has fresh reconstruction state.
//! No UDP ordering, reliability, connection generation, or cross-datagram
//! transaction identity is invented. Multi-datagram fragments remain incomplete.
use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
use pcap_evidence_core::tcp::{StreamChunk, StreamResult};
use pcap_evidence_core::wire::{Scope, UdpDatagram};
use pcap_evidence_core::{Error, ErrorCode, Limits, Result};
use pcap_evidence_protocols::dnp3::{self, Dnp3Result};

#[derive(Clone, Debug)]
pub struct DatagramAnalysis {
    pub scope: Scope,
    pub source: pcap_evidence_core::wire::Endpoint,
    pub destination: pcap_evidence_core::wire::Endpoint,
    pub packets: Vec<PacketId>,
    pub payload: EvidenceBytes,
    pub data: Result<Dnp3Result>,
}

/// Refuses limits that fail `Limits::validate`.
pub fn decode_dnp3_datagram(bytes: &EvidenceBytes, limits: &Limits) -> Result<Dnp3Result> {
    limits.validate()?;
    decode_validated(bytes, limits)
}

/// `decode_dnp3_datagram` under limits the engine validated once.
fn decode_validated(bytes: &EvidenceBytes, limits: &Limits) -> Result<Dnp3Result> {
    if bytes.len() > limits.max_application_bytes {
        return Err(Error::limit("dnp3_datagram_bytes"));
    }
    if !bytes.validate() {
        return Err(Error::new(
            ErrorCode::Invariant,
            0,
            "provenance",
            "invalid datagram source spans",
        ));
    }
    let stream = StreamResult {
        base_sequence: None,
        anchored_by_syn: false,
        chunks: if bytes.is_empty() {
            Vec::new()
        } else {
            vec![StreamChunk {
                offset: 0,
                bytes: bytes.clone(),
            }]
        },
        gaps: Vec::new(),
        conflicts: Vec::new(),
        duplicate_observed_bytes: 0,
    };
    dnp3::decode(&stream, limits)
}

/// Configured-port selection only. A successful result can contain incomplete
/// fragments/issues; that fact must be preserved by every downstream report.
/// `limits` are the engine's, validated once when its run started.
pub(crate) fn analyze_udp(
    scope: &Scope,
    datagram: &UdpDatagram,
    contributors: &[PacketId],
    dnp3_ports: &[u16],
    limits: &Limits,
) -> Result<Option<DatagramAnalysis>> {
    if !dnp3_ports.contains(&datagram.source.port)
        && !dnp3_ports.contains(&datagram.destination.port)
    {
        return Ok(None);
    }
    if datagram.payload.is_empty() {
        return Ok(None);
    }
    if contributors.is_empty() {
        return Err(Error::new(
            ErrorCode::Invariant,
            0,
            "udp_evidence",
            "source contributors are required",
        ));
    }
    // IP fragmentation may introduce several contributors to one UDP datagram.
    let mut packets = contributors.to_vec();
    packets.extend(datagram.payload.packets());
    packets.sort();
    packets.dedup();
    Ok(Some(DatagramAnalysis {
        scope: scope.clone(),
        source: datagram.source,
        destination: datagram.destination,
        packets,
        payload: datagram.payload.clone(),
        data: decode_validated(&datagram.payload, limits),
    }))
}
