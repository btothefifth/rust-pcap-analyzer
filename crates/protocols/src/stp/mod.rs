//! Spanning tree (IEEE 802.1D/Q BPDUs). One BPDU classification serves the
//! envelope framer ([`frame`]) and the depth decoder ([`depth`]).
pub mod depth;
pub mod frame;

/// The BPDU kinds by protocol version and BPDU type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Bpdu {
    /// Version 0, type 0x00.
    Configuration,
    /// Version 0, type 0x80.
    TopologyChange,
    /// Version 2, type 0x02 (RSTP).
    Rapid,
    /// Version 3, type 0x02 (MSTP).
    MultipleInstance,
}
impl Bpdu {
    /// The kind of a BPDU whose protocol identifier is zero.
    pub fn classify(version: u8, bpdu_type: u8) -> Option<Self> {
        Some(match (version, bpdu_type) {
            (0, 0) => Self::Configuration,
            (0, 0x80) => Self::TopologyChange,
            (2, 2) => Self::Rapid,
            (3, 2) => Self::MultipleInstance,
            _ => return None,
        })
    }
    /// Octets before any MSTI records: the configuration fields end at 35 and
    /// RSTP adds the version-1 length octet; MSTP's fixed part ends at 102.
    pub fn fixed_len(self) -> usize {
        match self {
            Self::TopologyChange => 4,
            Self::Configuration => 35,
            Self::Rapid => 36,
            Self::MultipleInstance => 102,
        }
    }
}
