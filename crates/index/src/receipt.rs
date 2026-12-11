//! Reading a run's receipt back: the one place the index reads JSON.
//!
//! The receipt is the index's own output, written by the core encoder, which
//! renders a value one way only. So a member is checked by comparing its exact
//! text with the encoding of the value it must hold, and the reader keeps text
//! spans rather than decoding values. It accepts only what the encoder writes:
//! one object, no whitespace outside strings, no duplicate keys, a bounded
//! depth, and nothing after the object.
use pcap_evidence_core::{Error, ErrorCode, Result};
use std::ops::Range;

const MAX_DEPTH: usize = 16;

enum Node {
    Scalar,
    Array(Vec<(Range<usize>, Node)>),
    Object(Vec<(String, Range<usize>, Node)>),
}

/// A parsed receipt: its text and the span of every member.
pub struct Receipt<'a> {
    text: &'a str,
    root: Node,
}

fn bad(message: &'static str) -> Error {
    Error::new(ErrorCode::InvalidIndex, 0, "run_receipt", message)
}

impl<'a> Receipt<'a> {
    pub fn parse(text: &'a str) -> Result<Self> {
        let mut p = Parser {
            bytes: text.as_bytes(),
            at: 0,
        };
        if p.peek() != Some(b'{') {
            return Err(bad("a receipt is one JSON object"));
        }
        let (_, root) = p.value(0)?;
        if p.at != p.bytes.len() {
            return Err(bad("text follows the receipt object"));
        }
        Ok(Self { text, root })
    }

    /// The exact text of the member at `path`: object keys, and array
    /// positions as decimal numbers.
    pub fn raw(&self, path: &str) -> Result<&'a str> {
        let mut node = &self.root;
        let mut span = 0..self.text.len();
        for step in path.split('.') {
            let found = match node {
                Node::Object(members) => members
                    .iter()
                    .find(|(key, _, _)| key == step)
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
        Ok(&self.text[span])
    }

    /// The keys of the object at `path` ("" for the receipt itself), in order.
    pub fn keys(&self, path: &str) -> Result<Vec<&str>> {
        let node = if path.is_empty() {
            &self.root
        } else {
            let mut node = &self.root;
            for step in path.split('.') {
                node = match node {
                    Node::Object(members) => members
                        .iter()
                        .find(|(key, _, _)| key == step)
                        .map(|(_, _, child)| child),
                    _ => None,
                }
                .ok_or_else(|| bad("a receipt member is missing"))?;
            }
            node
        };
        match node {
            Node::Object(members) => Ok(members.iter().map(|(k, _, _)| k.as_str()).collect()),
            _ => Err(bad("a receipt member is not an object")),
        }
    }
}

struct Parser<'b> {
    bytes: &'b [u8],
    at: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<()> {
        if self.peek() != Some(byte) {
            return Err(bad("the receipt is not valid JSON"));
        }
        self.at += 1;
        Ok(())
    }

    /// One value, with its span.
    fn value(&mut self, depth: usize) -> Result<(Range<usize>, Node)> {
        if depth > MAX_DEPTH {
            return Err(bad("the receipt nests too deeply"));
        }
        let start = self.at;
        let node = match self.peek() {
            Some(b'{') => {
                self.at += 1;
                let mut members: Vec<(String, Range<usize>, Node)> = Vec::new();
                if self.peek() == Some(b'}') {
                    self.at += 1;
                } else {
                    loop {
                        let key = self.key()?;
                        if members.iter().any(|(k, _, _)| *k == key) {
                            return Err(bad("a receipt object repeats a key"));
                        }
                        self.expect(b':')?;
                        let (range, child) = self.value(depth + 1)?;
                        members.push((key, range, child));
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
                let mut items = Vec::new();
                if self.peek() == Some(b']') {
                    self.at += 1;
                } else {
                    loop {
                        items.push(self.value(depth + 1)?);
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
    fn key(&mut self) -> Result<String> {
        let start = self.at + 1;
        self.string()?;
        let key = &self.bytes[start..self.at - 1];
        if key.contains(&b'\\') {
            return Err(bad("a receipt key holds an escape"));
        }
        String::from_utf8(key.to_vec()).map_err(|_| bad("the receipt is not UTF-8"))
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
