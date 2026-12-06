//! The protocol model: names, a checked cursor, probe results and the traits a
//! protocol module implements.
pub mod probe;
pub mod reader;
pub mod report;
pub mod traits;

/// The protocols this crate implements. `as_str()` is the spelling used in every
/// output; it is the only protocol-name table for the protocols listed here.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[non_exhaustive]
pub enum ProtocolId {
    Dnp3,
    Modbus,
    Iec104,
}

impl ProtocolId {
    pub const ALL: [Self; 3] = [Self::Dnp3, Self::Modbus, Self::Iec104];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dnp3 => "dnp3",
            Self::Modbus => "modbus",
            Self::Iec104 => "iec104",
        }
    }

    /// The inverse of [`as_str`](Self::as_str); `None` for any other name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|id| id.as_str() == name)
    }
}

impl std::fmt::Display for ProtocolId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::ProtocolId;

    /// A new variant fails to compile here until it has a position; give it
    /// the next one and add it to `ProtocolId::ALL`, or the length check fails.
    fn position(id: ProtocolId) -> usize {
        match id {
            ProtocolId::Dnp3 => 0,
            ProtocolId::Modbus => 1,
            ProtocolId::Iec104 => 2,
        }
    }

    #[test]
    fn all_lists_every_variant_once() {
        assert_eq!(ProtocolId::ALL.len(), 3);
        for (index, id) in ProtocolId::ALL.into_iter().enumerate() {
            assert_eq!(position(id), index);
        }
    }
}
