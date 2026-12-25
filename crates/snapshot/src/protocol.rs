//! Bounded, advisory protocol probes. A structural match is NOT a dispatch rule,
//! authenticated identity, calibrated probability, or authorization to correlate.
//!
//! Callers explicitly supply a contiguous prefix. Never concatenate across TCP
//! gaps or UDP datagrams to obtain a match. The engine's configured-port policy
//! is selected by detection.rs: all content matches are retained; configured
//! ports are an explicitly reported compatibility fallback, not authentication.
//!
//! The engine dispatches through [`ProbeRegistry::applications`], a registry of
//! [`Application`] entries kept in `pcap_evidence_protocols::registry::Registry`,
//! the same registry the stream engine's plugins live in.
use crate::engine::{ApplicationData, Config};
use pcap_evidence_core::tcp::{FlowResult, StreamResult};
use pcap_evidence_core::{Error, ErrorCode, Result};
use pcap_evidence_protocols::registry::{Detector, Entry, Refusal, Registry, Violation};
pub use pcap_evidence_protocols::ProtocolId;
use pcap_evidence_protocols::{dnp3, iec104, modbus};

// The probe model lives in `pcap-evidence-protocols`; `ProtocolProbe` is its
// `Probe` trait under the name this crate has always exported.
pub use pcap_evidence_protocols::{
    dnp3::probe::Dnp3Probe, iec104::probe::Iec104Probe, modbus::probe::ModbusProbe,
};
pub use pcap_evidence_protocols::{
    Probe as ProtocolProbe, ProbeInput, ProbeObservation, ProbeResult, ProbeStrength,
    ProbeTransport,
};

/// One reconstructed TCP direction offered to a protocol's decoder.
pub struct Direction<'a> {
    /// SHA-256 of the capture being analyzed.
    pub capture: [u8; 32],
    pub flow: &'a FlowResult,
    /// 0 is the direction from `flow.key.a`, 1 the reverse.
    pub direction: usize,
    pub stream: &'a StreamResult,
    pub config: &'a Config,
}

/// A protocol the snapshot engine can select for a flow and decode a direction with.
pub trait Application: Detector {
    fn id(&self) -> ProtocolId;
    /// Decode failures are part of the result, never an aborted analysis.
    fn decode(&self, input: &Direction<'_>) -> ApplicationData;
}

struct Dnp3;
impl Detector for Dnp3 {
    fn protocol(&self) -> &'static str {
        ProtocolId::Dnp3.as_str()
    }
    fn detect(&self, input: &ProbeInput<'_>) -> ProbeResult {
        Detector::detect(&ProtocolId::Dnp3, input)
    }
}
impl Application for Dnp3 {
    fn id(&self) -> ProtocolId {
        ProtocolId::Dnp3
    }
    fn decode(&self, input: &Direction<'_>) -> ApplicationData {
        match dnp3::decode(input.stream, &input.config.limits) {
            Ok(result) => ApplicationData::Dnp3(result),
            Err(error) => ApplicationData::DecodeFailed {
                protocol: ProtocolId::Dnp3,
                capture: input.capture,
                error,
            },
        }
    }
}

struct Modbus;
impl Detector for Modbus {
    fn protocol(&self) -> &'static str {
        ProtocolId::Modbus.as_str()
    }
    fn detect(&self, input: &ProbeInput<'_>) -> ProbeResult {
        Detector::detect(&ProtocolId::Modbus, input)
    }
}
impl Application for Modbus {
    fn id(&self) -> ProtocolId {
        ProtocolId::Modbus
    }
    fn decode(&self, input: &Direction<'_>) -> ApplicationData {
        // A configured server port on exactly one endpoint fixes the role.
        let ports = input.config.ports(ProtocolId::Modbus);
        let a_server = ports.contains(&input.flow.key.a.port);
        let b_server = ports.contains(&input.flow.key.b.port);
        let role = if a_server == b_server {
            modbus::Role::Unknown
        } else if (input.direction == 0 && a_server) || (input.direction == 1 && b_server) {
            modbus::Role::Response
        } else {
            modbus::Role::Request
        };
        match modbus::decode(input.stream, role, &input.config.limits) {
            Ok(result) => ApplicationData::Modbus(result),
            Err(error) => ApplicationData::DecodeFailed {
                protocol: ProtocolId::Modbus,
                capture: input.capture,
                error,
            },
        }
    }
}

struct Iec104;
impl Detector for Iec104 {
    fn protocol(&self) -> &'static str {
        ProtocolId::Iec104.as_str()
    }
    fn detect(&self, input: &ProbeInput<'_>) -> ProbeResult {
        Detector::detect(&ProtocolId::Iec104, input)
    }
}
impl Application for Iec104 {
    fn id(&self) -> ProtocolId {
        ProtocolId::Iec104
    }
    fn decode(&self, input: &Direction<'_>) -> ApplicationData {
        match iec104::decode(input.stream, &input.config.limits) {
            Ok(result) => ApplicationData::Iec104(result),
            Err(error) => ApplicationData::DecodeFailed {
                protocol: ProtocolId::Iec104,
                capture: input.capture,
                error,
            },
        }
    }
}

/// Probes or applications in registration order, with a bounded prefix.
pub struct ProbeRegistry<E: ?Sized + Entry = dyn ProtocolProbe> {
    entries: Registry<E>,
    max_prefix_bytes: usize,
}
impl<E: ?Sized + Entry> ProbeRegistry<E> {
    fn with_limits(max_probes: usize, max_prefix_bytes: usize) -> Result<Self> {
        if max_probes == 0 || max_prefix_bytes == 0 {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "protocol_probe_limits",
                "limits must be positive",
            ));
        }
        Ok(Self {
            entries: Registry::new(max_probes),
            max_prefix_bytes,
        })
    }
    pub fn register(&mut self, probe: Box<E>) -> Result<()> {
        match self.entries.register(probe) {
            Ok(()) => Ok(()),
            Err(Refusal::Name) => Err(Error::new(
                ErrorCode::Usage,
                0,
                "protocol_probe",
                "probe names must be nonempty and unique",
            )),
            Err(Refusal::Full) => Err(Error::limit("protocol_probes")),
        }
    }
    /// The registered entries, in the order they are consulted.
    pub fn entries(&self) -> &[Box<E>] {
        self.entries.entries()
    }
    pub fn inspect(&self, input: &ProbeInput<'_>) -> Result<Vec<ProbeObservation>> {
        // Reject explicitly rather than silently inspecting a shorter prefix.
        if input.prefix.len() > self.max_prefix_bytes {
            return Err(Error::limit("protocol_probe_prefix"));
        }
        let mut output = Vec::with_capacity(self.entries.entries().len());
        for (entry, checked) in self.entries.detect(input) {
            let result = match checked {
                Err(Violation::NeedMoreWithinPrefix) => {
                    return Err(Error::new(
                        ErrorCode::Invariant,
                        0,
                        "protocol_probe",
                        "NeedMore must require strictly more input",
                    ));
                }
                Err(Violation::InvalidMatch) => {
                    return Err(Error::new(
                        ErrorCode::Invariant,
                        0,
                        "protocol_probe",
                        "invalid successful probe extent or protocol name",
                    ));
                }
                Ok(ProbeResult::NeedMore { minimum_total })
                    if minimum_total > self.max_prefix_bytes =>
                {
                    return Err(Error::limit("protocol_probe_prefix"));
                }
                Ok(result) => result,
            };
            output.push(ProbeObservation {
                probe: entry.name(),
                result,
            });
        }
        // Return every result in registration order. Never silently pick a winner
        // when several probes match the same input.
        Ok(output)
    }
}
impl ProbeRegistry {
    pub fn new(max_probes: usize, max_prefix_bytes: usize) -> Result<Self> {
        Self::with_limits(max_probes, max_prefix_bytes)
    }
    pub fn builtins() -> Result<Self> {
        let mut registry = Self::new(16, 4096)?;
        registry.register(Box::new(Dnp3Probe))?;
        registry.register(Box::new(ModbusProbe))?;
        registry.register(Box::new(Iec104Probe))?;
        Ok(registry)
    }
}
impl ProbeRegistry<dyn Application> {
    /// The snapshot engine's dispatch table: DNP3, Modbus, then IEC 104,
    /// probing at most 4096 bytes of each chunk.
    pub fn applications() -> Result<Self> {
        let mut registry = Self::with_limits(16, 4096)?;
        registry.register(Box::new(Dnp3))?;
        registry.register(Box::new(Modbus))?;
        registry.register(Box::new(Iec104))?;
        Ok(registry)
    }
}
