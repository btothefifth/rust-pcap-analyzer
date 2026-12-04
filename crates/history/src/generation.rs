//! The identity of one TCP generation in a history workspace.
use pcap_evidence_core::hex;
use std::fmt;
use std::str::FromStr;

/// A generation's 32-octet identity. It is written as 64 lowercase hexadecimal
/// digits; parsing also accepts uppercase digits, since it reads command-line
/// values.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct GenerationId([u8; 32]);

impl GenerationId {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub const fn bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl From<[u8; 32]> for GenerationId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for GenerationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(&self.0))
    }
}

/// Text that is not 64 hexadecimal digits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidGenerationId;

impl fmt::Display for InvalidGenerationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("generation must be 64 hexadecimal characters")
    }
}

impl std::error::Error for InvalidGenerationId {}

impl FromStr for GenerationId {
    type Err = InvalidGenerationId;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        hex::decode_array_any_case(text)
            .map(Self)
            .ok_or(InvalidGenerationId)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trips_and_accepts_uppercase_only_when_parsing() {
        let id: GenerationId = "AB".repeat(32).parse().unwrap();
        assert_eq!(id.bytes(), [0xab; 32]);
        assert_eq!(id.to_string(), "ab".repeat(32));
        assert_eq!(id.to_string().parse::<GenerationId>(), Ok(id));
    }

    #[test]
    fn anything_but_64_digits_is_refused() {
        for text in [
            "",
            "ab",
            &"a".repeat(63),
            &"a".repeat(65),
            &format!("+{}", "a".repeat(63)),
            &"g".repeat(64),
        ] {
            assert_eq!(
                text.parse::<GenerationId>(),
                Err(InvalidGenerationId),
                "{text:?}"
            );
        }
    }
}
