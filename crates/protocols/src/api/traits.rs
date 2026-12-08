//! Framing, the stage every stream protocol shares: finding where one unit
//! ends in contiguous stream bytes. Drivers own I/O, windows and budgets.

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
