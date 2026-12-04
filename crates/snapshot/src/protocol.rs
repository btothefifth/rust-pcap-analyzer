//! Bounded, advisory protocol probes. A structural match is NOT a dispatch rule,
//! authenticated identity, calibrated probability, or authorization to correlate.
//!
//! Callers explicitly supply a contiguous prefix. Never concatenate across TCP
//! gaps or UDP datagrams to obtain a match. The engine's configured-port policy
//! is selected by detection.rs: all content matches are retained; configured
//! ports are an explicitly reported compatibility fallback, not authentication.
use pcap_evidence_core::{Error, ErrorCode, Result};

// The probe model lives in `pcap-evidence-protocols`; `ProtocolProbe` is its
// `Probe` trait under the name this crate has always exported.
pub use pcap_evidence_protocols::{dnp3::probe::Dnp3Probe, modbus::probe::ModbusProbe};
pub use pcap_evidence_protocols::{
    Probe as ProtocolProbe, ProbeInput, ProbeObservation, ProbeResult, ProbeStrength,
    ProbeTransport,
};

pub struct ProbeRegistry {
    probes: Vec<Box<dyn ProtocolProbe>>,
    max_probes: usize,
    max_prefix_bytes: usize,
}
impl ProbeRegistry {
    pub fn new(max_probes: usize, max_prefix_bytes: usize) -> Result<Self> {
        if max_probes == 0 || max_prefix_bytes == 0 {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "protocol_probe_limits",
                "limits must be positive",
            ));
        }
        Ok(Self {
            probes: Vec::new(),
            max_probes,
            max_prefix_bytes,
        })
    }
    pub fn builtins() -> Result<Self> {
        let mut registry = Self::new(16, 4096)?;
        registry.register(Box::new(Dnp3Probe))?;
        registry.register(Box::new(ModbusProbe))?;
        Ok(registry)
    }
    pub fn register(&mut self, probe: Box<dyn ProtocolProbe>) -> Result<()> {
        let name = probe.name();
        if name.is_empty() || self.probes.iter().any(|p| p.name() == name) {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "protocol_probe",
                "probe names must be nonempty and unique",
            ));
        }
        if self.probes.len() >= self.max_probes {
            return Err(Error::limit("protocol_probes"));
        }
        self.probes.push(probe);
        Ok(())
    }
    pub fn inspect(&self, input: &ProbeInput<'_>) -> Result<Vec<ProbeObservation>> {
        // Reject explicitly rather than silently inspecting a shorter prefix.
        if input.prefix.len() > self.max_prefix_bytes {
            return Err(Error::limit("protocol_probe_prefix"));
        }
        let mut output = Vec::with_capacity(self.probes.len());
        for probe in &self.probes {
            let result = probe.probe(input);
            match &result {
                ProbeResult::NeedMore { minimum_total } if *minimum_total <= input.prefix.len() => {
                    return Err(Error::new(
                        ErrorCode::Invariant,
                        0,
                        "protocol_probe",
                        "NeedMore must require strictly more input",
                    ));
                }
                ProbeResult::NeedMore { minimum_total }
                    if *minimum_total > self.max_prefix_bytes =>
                {
                    return Err(Error::limit("protocol_probe_prefix"));
                }
                ProbeResult::Match {
                    examined_bytes,
                    protocol,
                    ..
                } if *examined_bytes == 0
                    || *examined_bytes > input.prefix.len()
                    || protocol.is_empty() =>
                {
                    return Err(Error::new(
                        ErrorCode::Invariant,
                        0,
                        "protocol_probe",
                        "invalid successful probe extent or protocol name",
                    ));
                }
                _ => {}
            }
            output.push(ProbeObservation {
                probe: probe.name(),
                result,
            });
        }
        // Return every result in registration order. Never silently pick a winner
        // when several probes match the same input.
        Ok(output)
    }
}
