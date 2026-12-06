//! Lowercase hexadecimal text: one encoder and one strict decoder.
//!
//! The canonical form is what [`encode`] writes: two lowercase digits per byte
//! and nothing else. Persisted and schema'd values are compared as text, so the
//! decoders reject uppercase digits, signs and whitespace unless the caller asks
//! for the lenient form meant for values typed by a person.

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Lowercase hexadecimal encoding of `bytes`.
pub fn encode(bytes: &[u8]) -> String {
    let mut buf = Vec::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        buf.push(DIGITS[(byte >> 4) as usize]);
        buf.push(DIGITS[(byte & 15) as usize]);
    }
    String::from_utf8(buf).expect("ASCII hex digits")
}

/// Lowercase hexadecimal encoding of a 32-byte digest into a stack array.
pub fn encode_digest(bytes: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (i, &byte) in bytes.iter().enumerate() {
        out[i * 2] = DIGITS[(byte >> 4) as usize];
        out[i * 2 + 1] = DIGITS[(byte & 15) as usize];
    }
    out
}

/// Append the encoding of `bytes` to `out`. A caller with an allocation budget
/// reserves `2 * bytes.len()` first; this function then does not reallocate.
pub fn encode_into(bytes: &[u8], out: &mut String) {
    let mut chunk = [0u8; 64];
    for part in bytes.chunks(32) {
        for (i, &byte) in part.iter().enumerate() {
            chunk[i * 2] = DIGITS[(byte >> 4) as usize];
            chunk[i * 2 + 1] = DIGITS[(byte & 15) as usize];
        }
        if let Ok(s) = std::str::from_utf8(&chunk[..part.len() * 2]) {
            out.push_str(s);
        }
    }
}

/// True when `text` is an even number of lowercase hexadecimal digits.
pub fn is_canonical(text: &str) -> bool {
    text.len() % 2 == 0 && text.bytes().all(|byte| nibble(byte, false).is_some())
}

/// True when `text` is a canonical SHA-256 digest: exactly 64 lowercase digits.
pub fn is_digest(text: &str) -> bool {
    text.len() == 64 && is_canonical(text)
}

/// Decode canonical text. `None` for an odd length or any other character.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| pair_value(pair, false))
        .collect()
}

/// Decode canonical text of exactly `2 * N` digits.
pub fn decode_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    array(text, false)
}

/// Like [`decode_array`], also accepting uppercase digits. For command-line
/// values only; never for comparing persisted text.
pub fn decode_array_any_case<const N: usize>(text: &str) -> Option<[u8; N]> {
    array(text, true)
}

fn array<const N: usize>(text: &str, any_case: bool) -> Option<[u8; N]> {
    if text.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0; N];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *byte = pair_value(pair, any_case)?;
    }
    Some(out)
}

fn pair_value(pair: &[u8], any_case: bool) -> Option<u8> {
    Some((nibble(pair[0], any_case)? << 4) | nibble(pair[1], any_case)?)
}

fn nibble(byte: u8, any_case: bool) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' if any_case => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_value_round_trips_in_lowercase() {
        let bytes: Vec<u8> = (0..=255).collect();
        let text = encode(&bytes);
        assert_eq!(text.len(), 512);
        assert!(text.starts_with("000102") && text.ends_with("fdfeff"));
        assert!(is_canonical(&text));
        assert_eq!(decode(&text).unwrap(), bytes);
        assert_eq!(encode(&[]), "");
        assert_eq!(decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn encode_into_appends_without_touching_existing_text() {
        let mut out = String::from("0x");
        out.reserve(4);
        let capacity = out.capacity();
        encode_into(&[0xde, 0xad], &mut out);
        assert_eq!(out, "0xdead");
        assert_eq!(out.capacity(), capacity);
    }

    #[test]
    fn noncanonical_text_is_rejected() {
        for text in ["a", "0A", "0g", "+1", " 1", "1 ", "0x", "\u{e9}"] {
            assert!(!is_canonical(text), "{text:?}");
            assert_eq!(decode(text), None, "{text:?}");
        }
        // `u8::from_str_radix` accepts a sign; this decoder does not.
        assert_eq!(decode_array::<1>("+f"), None);
        assert_eq!(decode_array_any_case::<1>("+f"), None);
    }

    #[test]
    fn fixed_width_decoding_requires_the_exact_length() {
        assert_eq!(decode_array::<2>("00ff"), Some([0, 255]));
        assert_eq!(decode_array::<2>("00ff00"), None);
        assert_eq!(decode_array::<2>("00"), None);
        assert_eq!(decode_array::<0>(""), Some([]));
        let digest = "0a".repeat(32);
        assert!(is_digest(&digest));
        assert_eq!(decode_array::<32>(&digest), Some([10; 32]));
        assert!(!is_digest(&digest[2..]));
        assert!(!is_digest(&digest.to_uppercase()));
    }

    #[test]
    fn uppercase_is_accepted_only_by_the_lenient_decoder() {
        assert_eq!(decode_array::<2>("DEad"), None);
        assert_eq!(decode_array_any_case::<2>("DEad"), Some([0xde, 0xad]));
        assert_eq!(decode_array_any_case::<2>("DEag"), None);
    }
}
