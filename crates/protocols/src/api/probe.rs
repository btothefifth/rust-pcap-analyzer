//! Bounded, advisory protocol probes. A structural match is NOT a dispatch rule,
//! authenticated identity, calibrated probability, or authorization to correlate.
//!
//! Callers explicitly supply a contiguous prefix. Never concatenate across TCP
//! gaps or UDP datagrams to obtain a match.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeTransport {
    Tcp,
    Udp,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeStrength {
    /// Header layout only. Other protocols and random input can match.
    HeaderStructure,
    /// A complete frame with every link CRC checked; still not authentication.
    CompleteFrameChecksums,
}
impl ProbeStrength {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HeaderStructure => "header_structure",
            Self::CompleteFrameChecksums => "complete_frame_checksums",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProbeResult {
    NoMatch,
    /// Number of contiguous bytes required from the start, not bytes to append.
    NeedMore {
        minimum_total: usize,
    },
    Match {
        protocol: &'static str,
        strength: ProbeStrength,
        examined_bytes: usize,
        reason: &'static str,
    },
}
impl ProbeResult {
    pub fn structural(protocol: &'static str, examined_bytes: usize) -> Self {
        Self::Match {
            protocol,
            examined_bytes,
            strength: ProbeStrength::HeaderStructure,
            reason: "bounded_structural_candidate_not_authenticated_identity",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeObservation {
    pub probe: &'static str,
    pub result: ProbeResult,
}
pub struct ProbeInput<'a> {
    pub transport: ProbeTransport,
    pub source_port: u16,
    pub destination_port: u16,
    pub prefix: &'a [u8],
}

/// Extension boundary for independent, read-only probes. Implementations must
/// inspect only the supplied prefix and not perform network or filesystem I/O.
/// In-process third-party code is trusted code, not sandboxed by this trait.
pub trait Probe: Send + Sync {
    fn name(&self) -> &'static str;
    fn probe(&self, input: &ProbeInput<'_>) -> ProbeResult;
}
