//! Reading a run's receipt back: the one place the index reads JSON.
//!
//! The receipt is the index's own output, written by the core encoder, which
//! renders a value one way only. So a member is checked by comparing its exact
//! text with the encoding of the value it must hold, and the reader keeps text
//! spans rather than decoding values. It accepts only what the encoder writes:
//! one object, no whitespace outside strings, no duplicate keys, a bounded
//! depth, and nothing after the object. Hand-authored declarations share
//! the parser with a separate entry point permitting JSON whitespace and
//! limiting both object width and the total number of values.
use pcap_evidence_core::{Error, ErrorCode, Result};
use std::ops::Range;

const MAX_DEPTH: usize = 16;

enum Node<'a> {
    Scalar,
    Array(Vec<(Range<usize>, Node<'a>)>),
    Object(Vec<(&'a str, Range<usize>, Node<'a>)>),
}

/// A parsed receipt: its text and the span of every member.
pub struct Receipt<'a> {
    text: &'a str,
    root: Node<'a>,
}

fn bad(message: &'static str) -> Error {
    Error::new(ErrorCode::InvalidIndex, 0, "run_receipt", message)
}

impl<'a> Receipt<'a> {
    pub fn parse(text: &'a str) -> Result<Self> {
        Self::parse_object(text, None, usize::MAX)
    }

    pub fn declaration(text: &'a str, max_values: usize) -> Result<Self> {
        Self::declaration_with_width(text, max_values, 5)
    }

    /// Bound the duplicate-key scan independently of the declaration size.
    pub fn declaration_with_width(text: &'a str, max_values: usize, width: usize) -> Result<Self> {
        Self::parse_object(text, Some(max_values), width.min(32))
    }

    fn parse_object(text: &'a str, remaining: Option<usize>, width: usize) -> Result<Self> {
        let mut p = Parser {
            bytes: text.as_bytes(),
            at: 0,
            remaining,
            width,
        };
        p.whitespace();
        if p.peek() != Some(b'{') {
            return Err(bad("a receipt is one JSON object"));
        }
        let (_, root) = p.value(0)?;
        p.whitespace();
        if p.at != p.bytes.len() {
            return Err(bad("text follows the receipt object"));
        }
        Ok(Self { text, root })
    }

    /// Move into a direct child object without re-parsing its bytes.
    /// Paths become relative to the child. Spans still index the original input.
    pub fn into_object(self, key: &str) -> Result<Self> {
        if let Node::Object(members) = self.root {
            for (name, _, child) in members {
                if name == key && matches!(child, Node::Object(_)) {
                    return Ok(Self {
                        text: self.text,
                        root: child,
                    });
                }
            }
        }
        Err(bad("a receipt object is missing"))
    }

    /// The exact text of the member at `path`: object keys, and array
    /// positions as decimal numbers.
    pub fn raw(&self, path: &str) -> Result<&'a str> {
        Ok(&self.text[self.find(path)?.0])
    }

    fn find(&self, path: &str) -> Result<(Range<usize>, &Node<'a>)> {
        let mut node = &self.root;
        let mut span = 0..self.text.len();
        for step in path.split('.') {
            let found = match node {
                Node::Object(members) => members
                    .iter()
                    .find(|(key, _, _)| *key == step)
                    .map(|(_, range, child)| (range, child)),
                Node::Array(items) => step
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| items.get(i))
                    .map(|(range, child)| (range, child)),
                Node::Scalar => None,
            };
            let (range, child) = found.ok_or_else(|| bad("a receipt member is missing"))?;
            span = range.clone();
            node = child;
        }
        Ok((span, node))
    }

    /// Decode exactly one string value. The result is no larger than the input.
    pub fn string(&self, path: &str) -> Result<String> {
        self.string_bounded(path, self.text.len())
    }

    pub(crate) fn string_bounded(&self, path: &str, max: usize) -> Result<String> {
        string(self.raw(path)?, max)
    }

    /// The exact number of values in the array at this path.
    pub fn array_len(&self, path: &str) -> Result<usize> {
        match self.find(path)?.1 {
            Node::Array(items) => Ok(items.len()),
            _ => Err(bad("a member is not an array")),
        }
    }

    /// The keys of the object at `path` ("" for the receipt itself), in order.
    pub fn keys(&self, path: &str) -> Result<Vec<&str>> {
        let node = if path.is_empty() {
            &self.root
        } else {
            self.find(path)?.1
        };
        match node {
            Node::Object(members) => Ok(members.iter().map(|(k, _, _)| *k).collect()),
            _ => Err(bad("a receipt member is not an object")),
        }
    }
}

struct Parser<'b> {
    bytes: &'b [u8],
    at: usize,
    remaining: Option<usize>,
    width: usize,
}

impl<'b> Parser<'b> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn whitespace(&mut self) {
        if self.remaining.is_some() {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                self.at += 1;
            }
        }
    }

    fn expect(&mut self, byte: u8) -> Result<()> {
        if self.peek() != Some(byte) {
            return Err(bad("the receipt is not valid JSON"));
        }
        self.at += 1;
        Ok(())
    }

    /// One value, with its span.
    fn value(&mut self, depth: usize) -> Result<(Range<usize>, Node<'b>)> {
        if depth > MAX_DEPTH {
            return Err(bad("the receipt nests too deeply"));
        }
        if let Some(n) = &mut self.remaining {
            *n = n
                .checked_sub(1)
                .ok_or_else(|| Error::limit("chain_declaration_values"))?;
        }
        self.whitespace();
        let start = self.at;
        let node = match self.peek() {
            Some(b'{') => {
                self.at += 1;
                self.whitespace();
                let mut members = Vec::new();
                if self.peek() == Some(b'}') {
                    self.at += 1;
                } else {
                    loop {
                        // Cap the duplicate check before scanning an arbitrary object.
                        if members.len() >= self.width {
                            return Err(bad("too many declaration fields"));
                        }
                        self.whitespace();
                        let key = self.key()?;
                        self.whitespace();
                        if members.iter().any(|(k, _, _)| *k == key) {
                            return Err(bad("a receipt object repeats a key"));
                        }
                        self.expect(b':')?;
                        let (range, child) = self.value(depth + 1)?;
                        members.push((key, range, child));
                        self.whitespace();
                        match self.peek() {
                            Some(b',') => self.at += 1,
                            Some(b'}') => {
                                self.at += 1;
                                break;
                            }
                            _ => return Err(bad("the receipt is not valid JSON")),
                        }
                    }
                }
                Node::Object(members)
            }
            Some(b'[') => {
                self.at += 1;
                self.whitespace();
                let mut items = Vec::new();
                if self.peek() == Some(b']') {
                    self.at += 1;
                } else {
                    loop {
                        items.push(self.value(depth + 1)?);
                        self.whitespace();
                        match self.peek() {
                            Some(b',') => self.at += 1,
                            Some(b']') => {
                                self.at += 1;
                                break;
                            }
                            _ => return Err(bad("the receipt is not valid JSON")),
                        }
                    }
                }
                Node::Array(items)
            }
            Some(b'"') => {
                self.string()?;
                Node::Scalar
            }
            Some(b'-' | b'0'..=b'9') => {
                self.number()?;
                Node::Scalar
            }
            _ => {
                let rest = &self.bytes[self.at..];
                let word = [&b"true"[..], b"false", b"null"]
                    .into_iter()
                    .find(|w| rest.starts_with(w))
                    .ok_or_else(|| bad("the receipt is not valid JSON"))?;
                self.at += word.len();
                Node::Scalar
            }
        };
        Ok((start..self.at, node))
    }

    /// An object key: a string without escapes, which every key the index
    /// writes is.
    fn key(&mut self) -> Result<&'b str> {
        let start = self.at + 1;
        self.string()?;
        let key = &self.bytes[start..self.at - 1];
        if key.contains(&b'\\') {
            return Err(bad("a receipt key holds an escape"));
        }
        std::str::from_utf8(key).map_err(|_| bad("the receipt is not UTF-8"))
    }

    fn string(&mut self) -> Result<()> {
        self.expect(b'"')?;
        loop {
            match self.peek() {
                None | Some(0..=0x1f) => return Err(bad("the receipt is not valid JSON")),
                Some(b'"') => {
                    self.at += 1;
                    return Ok(());
                }
                Some(b'\\') => {
                    self.at += 1;
                    match self.peek() {
                        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => {
                            self.at += 1
                        }
                        Some(b'u') => {
                            let hex = self.bytes.get(self.at + 1..self.at + 5);
                            if !hex.is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) {
                                return Err(bad("the receipt is not valid JSON"));
                            }
                            self.at += 5;
                        }
                        _ => return Err(bad("the receipt is not valid JSON")),
                    }
                }
                Some(_) => self.at += 1,
            }
        }
    }

    fn number(&mut self) -> Result<()> {
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let digits = |p: &mut Self| {
            let start = p.at;
            while p.peek().is_some_and(|b| b.is_ascii_digit()) {
                p.at += 1;
            }
            p.at - start
        };
        let first = self.peek();
        let whole = digits(self);
        if whole == 0 || (first == Some(b'0') && whole > 1) {
            return Err(bad("the receipt is not valid JSON"));
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            if digits(self) == 0 {
                return Err(bad("the receipt is not valid JSON"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if digits(self) == 0 {
                return Err(bad("the receipt is not valid JSON"));
            }
        }
        Ok(())
    }
}

// The shared parser already checked JSON escape syntax. Decode values only
// when a caller asks for a string field.
fn string(raw: &str, max: usize) -> Result<String> {
    let token = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| bad("expected a string"))?;
    let mut chars = token.chars();
    let mut result = String::new();
    while let Some(c) = chars.next() {
        let decoded = if c == '\\' {
            match chars.next() {
                Some(c @ ('"' | '\\' | '/')) => c,
                Some('b') => '\u{8}',
                Some('f') => '\u{c}',
                Some('n') => '\n',
                Some('r') => '\r',
                Some('t') => '\t',
                Some('u') => unicode(&mut chars)?,
                _ => return Err(bad("invalid string escape")),
            }
        } else {
            c
        };
        result.push(decoded);
        if result.len() > max {
            return Err(Error::limit("index_text"));
        }
    }
    Ok(result)
}

fn unicode(chars: &mut std::str::Chars<'_>) -> Result<char> {
    fn unit(chars: &mut std::str::Chars<'_>) -> Result<u32> {
        (0..4).try_fold(0, |n, _| {
            let digit = chars
                .next()
                .and_then(|c| c.to_digit(16))
                .ok_or_else(|| bad("invalid Unicode escape"))?;
            Ok(n * 16 + digit)
        })
    }
    let high = unit(chars)?;
    if let Some(c) = char::from_u32(high) {
        return Ok(c);
    }
    if !(0xd800..=0xdbff).contains(&high) || chars.next() != Some('\\') || chars.next() != Some('u')
    {
        return Err(bad("unpaired surrogate"));
    }
    let low = unit(chars)?;
    if !(0xdc00..=0xdfff).contains(&low) {
        return Err(bad("invalid surrogate pair"));
    }
    char::from_u32(0x10000 + (high - 0xd800) * 1024 + low - 0xdc00)
        .ok_or_else(|| bad("invalid Unicode escape"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_are_found_by_path_with_their_exact_text() {
        let r = Receipt::parse(r#"{"a":{"b":[1,{"c":"x\"y"}]},"d":null,"e":-0.5e3}"#).unwrap();
        assert_eq!(r.raw("a.b.0").unwrap(), "1");
        assert_eq!(r.raw("a.b.1.c").unwrap(), r#""x\"y""#);
        assert_eq!(r.raw("a.b").unwrap(), r#"[1,{"c":"x\"y"}]"#);
        assert_eq!(r.raw("d").unwrap(), "null");
        assert_eq!(r.raw("e").unwrap(), "-0.5e3");
        assert_eq!(r.keys("").unwrap(), ["a", "d", "e"]);
        assert!(r.raw("a.z").is_err());
        assert!(r.raw("a.b.2").is_err());
        let child = r.into_object("a").unwrap();
        assert_eq!(child.keys("").unwrap(), ["b"]);
        assert_eq!(child.raw("b.1.c").unwrap(), r#""x\"y""#);
        assert!(child.raw("d").is_err());
        assert!(child.into_object("b").is_err());
    }

    #[test]
    fn anything_but_one_strict_object_is_refused() {
        for text in [
            "",
            "[]",
            " {}",
            "{} ",
            "{}\n",
            r#"{"a": 1}"#,
            "{} {}",
            r#"{"a":1,"a":2}"#,
            r#"{"a":01}"#,
            r#"{"a":1,}"#,
            r#"{"a":tru}"#,
            "{\"a\":\"\u{1}\"}",
            // A key spelled with an escape.
            &format!(r#"{{"a{}u0062":1}}"#, '\\'),
            r#"{"a":"\x"}"#,
            &format!("{}1{}", r#"{"a":"#.repeat(20), "}".repeat(20)),
        ] {
            assert!(Receipt::parse(text).is_err(), "{text}");
        }
    }
}
