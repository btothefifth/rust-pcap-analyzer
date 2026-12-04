//! Hexadecimal text to bytes and back.

/// Lowercase hexadecimal, two digits per byte, no separators.
pub fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    text
}

/// Decodes hexadecimal text. ASCII whitespace between digits is ignored.
pub fn try_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::with_capacity(text.len() / 2);
    let mut high = None;
    for (offset, character) in text.char_indices() {
        if character.is_ascii_whitespace() {
            continue;
        }
        let digit = character
            .to_digit(16)
            .ok_or_else(|| format!("{character:?} at byte {offset} is not a hexadecimal digit"))?
            as u8;
        match high.take() {
            Some(first) => bytes.push((first << 4) | digit),
            None => high = Some(digit),
        }
    }
    match high {
        Some(_) => Err("odd number of hexadecimal digits".into()),
        None => Ok(bytes),
    }
}

/// [`try_decode`] for fixtures that are known to be valid; panics with the reason otherwise.
#[track_caller]
pub fn decode(text: &str) -> Vec<u8> {
    try_decode(text).unwrap_or_else(|reason| panic!("invalid hexadecimal text: {reason}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_value_round_trips() {
        let bytes: Vec<u8> = (0..=255).collect();
        let text = encode(&bytes);
        assert_eq!(text.len(), 512);
        assert!(text.starts_with("000102") && text.ends_with("fdfeff"));
        assert_eq!(decode(&text), bytes);
        assert_eq!(decode(&text.to_uppercase()), bytes);
    }

    #[test]
    fn whitespace_is_ignored_and_bad_input_is_named() {
        assert_eq!(decode(" de ad\n\tbe ef "), [0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(decode(""), [0u8; 0]);
        assert_eq!(
            try_decode("abc").unwrap_err(),
            "odd number of hexadecimal digits"
        );
        assert_eq!(
            try_decode("0g").unwrap_err(),
            "'g' at byte 1 is not a hexadecimal digit"
        );
        assert!(try_decode("+1").is_err());
    }
}
