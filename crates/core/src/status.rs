//! The evidence status vocabulary shared by every v2 output: stream events,
//! the snapshot report's transaction and confirmation verdicts, and the
//! typed verdicts of `pcap-evidence-protocols` that both engines render.
//!
//! A status describes how far the evidence goes, never a calibrated
//! probability, an attack classification or a device effect.

/// How far one piece of evidence goes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum EvidenceStatus {
    Observed,
    Candidate,
    Ambiguous,
    Incomplete,
    Unsupported,
    Rejected,
}

impl EvidenceStatus {
    /// Every status, in the order of the table.
    pub const ALL: [Self; 6] = [
        Self::Observed,
        Self::Candidate,
        Self::Ambiguous,
        Self::Incomplete,
        Self::Unsupported,
        Self::Rejected,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Candidate => "candidate",
            Self::Ambiguous => "ambiguous",
            Self::Incomplete => "incomplete",
            Self::Unsupported => "unsupported",
            Self::Rejected => "rejected",
        }
    }
}
