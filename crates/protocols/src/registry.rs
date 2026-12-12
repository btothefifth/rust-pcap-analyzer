//! The one protocol registry. Every driver keeps its protocol entries in a
//! [`Registry`]: the snapshot engine's applications, the stream engine's analyzer
//! plugins and the product framers. A driver supplies the entry trait (what it
//! does with a selected protocol); the registry owns registration, the order in
//! which entries are consulted and the [`Probe`] contract every result is held to.
//!
//! A registry never picks a winner: [`Registry::detect`] returns every entry's
//! result in registration order and the driver reports all matches.
use crate::{Probe, ProbeInput, ProbeResult, ProtocolId};

/// A detector bound to one protocol. Its matches must name that protocol.
pub trait Detector: Send + Sync {
    /// The protocol this entry analyzes, as every output spells it.
    fn protocol(&self) -> &'static str;
    /// Bounded, advisory inspection of a contiguous prefix; see [`Probe`].
    fn detect(&self, input: &ProbeInput<'_>) -> ProbeResult;
}

/// The built-in protocols detect with their content probe.
impl Detector for ProtocolId {
    fn protocol(&self) -> &'static str {
        self.as_str()
    }
    fn detect(&self, input: &ProbeInput<'_>) -> ProbeResult {
        self.probe().probe(input)
    }
}

/// What a registry needs from an entry.
pub trait Entry: Send + Sync {
    /// The unique, nonempty name the entry is registered under.
    fn name(&self) -> &'static str;
    fn detect(&self, input: &ProbeInput<'_>) -> ProbeResult;
    /// The protocol a match must name, or `None` when any nonempty name is allowed
    /// (a bare [`Probe`] is registered under its probe name, not a protocol).
    fn protocol(&self) -> Option<&'static str>;
}

impl<D: ?Sized + Detector> Entry for D {
    fn name(&self) -> &'static str {
        self.protocol()
    }
    fn detect(&self, input: &ProbeInput<'_>) -> ProbeResult {
        Detector::detect(self, input)
    }
    fn protocol(&self) -> Option<&'static str> {
        Some(Detector::protocol(self))
    }
}

impl Entry for dyn Probe {
    fn name(&self) -> &'static str {
        Probe::name(self)
    }
    fn detect(&self, input: &ProbeInput<'_>) -> ProbeResult {
        self.probe(input)
    }
    fn protocol(&self) -> Option<&'static str> {
        None
    }
}

/// Why a registration was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The name is empty or already registered.
    Name,
    /// The registry holds its maximum number of entries.
    Full,
}

/// A result that breaks the [`Probe`] contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Violation {
    /// `NeedMore` did not ask for more than the prefix it was given.
    NeedMoreWithinPrefix,
    /// A match examined no bytes or more than the prefix, or named a protocol the
    /// entry is not bound to.
    InvalidMatch,
}

/// Checks one result for a prefix of `prefix` bytes against the probe contract.
pub fn check(
    result: &ProbeResult,
    prefix: usize,
    protocol: Option<&'static str>,
) -> Result<(), Violation> {
    match result {
        ProbeResult::NoMatch => Ok(()),
        ProbeResult::NeedMore { minimum_total } if *minimum_total <= prefix => {
            Err(Violation::NeedMoreWithinPrefix)
        }
        ProbeResult::NeedMore { .. } => Ok(()),
        ProbeResult::Match {
            protocol: named,
            examined_bytes,
            ..
        } => {
            let bound = protocol.map_or(!named.is_empty(), |protocol| *named == protocol);
            if *examined_bytes == 0 || *examined_bytes > prefix || !bound {
                Err(Violation::InvalidMatch)
            } else {
                Ok(())
            }
        }
    }
}

/// Entries in registration order, with unique names and a fixed maximum.
pub struct Registry<E: ?Sized + Entry> {
    entries: Vec<Box<E>>,
    max: usize,
}

impl<E: ?Sized + Entry> Registry<E> {
    /// An empty registry that accepts at most `max` entries.
    pub fn new(max: usize) -> Self {
        Self {
            entries: Vec::new(),
            max,
        }
    }

    /// Adds an entry after the existing ones. The name is checked before capacity.
    pub fn register(&mut self, entry: Box<E>) -> Result<(), Refusal> {
        let name = entry.name();
        if name.is_empty() || self.entries.iter().any(|old| old.name() == name) {
            return Err(Refusal::Name);
        }
        if self.entries.len() >= self.max {
            return Err(Refusal::Full);
        }
        self.entries.push(entry);
        Ok(())
    }

    pub fn entries(&self) -> &[Box<E>] {
        &self.entries
    }

    pub fn get(&self, index: usize) -> Option<&E> {
        self.entries.get(index).map(|entry| &**entry)
    }

    /// The index of the entry registered under `name`.
    pub fn position(&self, name: &str) -> Option<usize> {
        self.entries.iter().position(|entry| entry.name() == name)
    }

    pub fn names(&self) -> Vec<&'static str> {
        self.entries.iter().map(|entry| entry.name()).collect()
    }

    /// Every entry's result on the same prefix, in registration order, each checked
    /// against the contract. The caller decides what a violation means and stops at
    /// the first one it rejects; later entries are only run when it asks for them.
    pub fn detect<'a>(
        &'a self,
        input: &'a ProbeInput<'a>,
    ) -> impl Iterator<Item = (&'a E, Result<ProbeResult, Violation>)> + 'a {
        self.detect_with(input, Entry::detect)
    }

    /// Drivers can supply additional information such as a known datagram
    /// boundary. Results still pass the same probe size and identity checks.
    pub fn detect_with<'a>(
        &'a self,
        input: &'a ProbeInput<'a>,
        detect: impl Fn(&E, &ProbeInput<'_>) -> ProbeResult + 'a,
    ) -> impl Iterator<Item = (&'a E, Result<ProbeResult, Violation>)> + 'a {
        self.entries.iter().map(move |entry| {
            let result = detect(&**entry, input);
            let checked = check(&result, input.prefix.len(), entry.protocol()).map(|()| result);
            (&**entry, checked)
        })
    }
}

impl ProtocolId {
    /// The content probe of a built-in protocol.
    pub fn probe(self) -> &'static dyn Probe {
        match self {
            Self::Dnp3 => &crate::dnp3::probe::Dnp3Probe,
            Self::Modbus => &crate::modbus::probe::ModbusProbe,
            Self::Iec104 => &crate::iec104::probe::Iec104Probe,
        }
    }
}
