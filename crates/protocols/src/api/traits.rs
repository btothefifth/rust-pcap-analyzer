//! The stages of one protocol module. A protocol implements the stages it has;
//! session and correlator are optional. Drivers own I/O, windows and budgets
//! across protocols; these traits own what the bytes of one protocol mean.
use pcap_evidence_core::{json::Json, Result};

/// The outcome of looking for one unit at the start of contiguous stream bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Framing<D> {
    /// The unit's extent is not yet known or not yet captured: at least
    /// `minimum_total` contiguous bytes from the start are required.
    NeedMore { minimum_total: usize },
    /// A unit of exactly `length` bytes starts here.
    Unit { length: usize },
    /// The bytes here cannot start a unit. The defect names the first rule
    /// that failed; the caller decides how to report it and whether to resume.
    Invalid(D),
}

/// Stream bytes to units. A framer never resynchronizes on its own.
pub trait Framer {
    type Defect;
    fn frame(&self, bytes: &[u8]) -> Framing<Self::Defect>;
}

/// One unit to a typed message.
pub trait Decoder {
    type Unit: ?Sized;
    type Message;
    fn decode(&self, unit: &Self::Unit) -> Result<Self::Message>;
}

/// State carried between units of one direction or conversation: assembly of
/// multi-unit messages, sequence tracking, interruption at gaps.
pub trait Session {
    type Input;
    type Output;
    fn push(&mut self, input: Self::Input) -> Result<()>;
    fn finish(self) -> Result<Self::Output>
    where
        Self: Sized;
}

/// Groups decoded messages into candidate relations (request/response,
/// confirmation). A candidate is an identifier relation, never proof of receipt.
pub trait Correlator {
    type Input<'a>;
    type Output;
    fn correlate(&self, inputs: &[Self::Input<'_>]) -> Result<Self::Output>;
}

/// The output JSON of a typed value. Only projections create `Json`.
pub trait Projection {
    fn json(&self) -> Result<Json>;
}
