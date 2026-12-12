use crate::{
    framing::{bad, over_bound},
    Result,
};
use std::ops::Range;

pub(super) const HEADER_BYTES: usize = 64 * 1024;
pub(super) const FIELDS: usize = 256;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum StartLine<'a> {
    Request {
        method: &'a str,
        target: &'a str,
        version: &'a str,
    },
    Status {
        version: &'a str,
        status: u16,
    },
}

#[derive(Debug)]
pub(super) struct Field<'a> {
    pub name: String,
    pub value: &'a [u8],
    pub range: Range<usize>,
}

#[derive(Debug)]
pub struct Header<'a> {
    pub(super) size: usize,
    pub(super) start: StartLine<'a>,
    pub(super) line_end: usize,
    pub(super) selected: Vec<Field<'a>>,
    pub(super) length: Option<u64>,
    pub(super) chunked: bool,
    pub(super) stop: bool,
    pub(super) ambiguous: bool,
}

impl<'a> Header<'a> {
    pub fn start(&self) -> StartLine<'a> {
        self.start
    }
    pub fn response(&self) -> bool {
        matches!(self.start, StartLine::Status { .. })
    }
    pub fn wire_size(&self) -> usize {
        self.size
    }
    pub fn ambiguous(&self) -> bool {
        self.ambiguous
    }
}

pub(super) fn token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&c)
}
pub(super) fn valid_text(b: &[u8]) -> bool {
    b.iter().all(|&c| c == b'\t' || (c >= 32 && c != 127))
}
fn trim(b: &[u8]) -> &[u8] {
    let ws = |c: &u8| matches!(*c, b' ' | b'\t');
    let mut v = b;
    while v.first().is_some_and(ws) {
        v = &v[1..];
    }
    while v.last().is_some_and(ws) {
        v = &v[..v.len() - 1];
    }
    v
}

fn start_line(b: &[u8]) -> Result<StartLine<'_>> {
    let invalid = || bad("http", "invalid start line");
    let mut parts = b.splitn(3, |&c| c == b' ');
    let first = parts.next().ok_or_else(invalid)?;
    let second = parts.next().ok_or_else(invalid)?;
    let third = parts.next().ok_or_else(invalid)?;
    if matches!(first, b"HTTP/1.0" | b"HTTP/1.1") {
        if second.len() != 3
            || !second.iter().all(u8::is_ascii_digit)
            || !(b'1'..=b'5').contains(&second[0])
            || !valid_text(third)
        {
            return Err(invalid());
        }
        return Ok(StartLine::Status {
            version: std::str::from_utf8(first).map_err(|_| invalid())?,
            status: std::str::from_utf8(second)
                .map_err(|_| invalid())?
                .parse()
                .map_err(|_| invalid())?,
        });
    }
    if first.is_empty()
        || !first.iter().copied().all(token)
        || second.is_empty()
        || !second.iter().all(u8::is_ascii_graphic)
        || !matches!(third, b"HTTP/1.0" | b"HTTP/1.1")
    {
        return Err(invalid());
    }
    Ok(StartLine::Request {
        method: std::str::from_utf8(first).map_err(|_| invalid())?,
        target: std::str::from_utf8(second).map_err(|_| invalid())?,
        version: std::str::from_utf8(third).map_err(|_| invalid())?,
    })
}

pub(super) fn field(raw: &[u8]) -> Result<(String, &[u8])> {
    let colon = raw
        .iter()
        .position(|&c| c == b':')
        .ok_or_else(|| bad("http", "missing colon"))?;
    if colon == 0 || !raw[..colon].iter().copied().all(token) {
        return Err(bad("http", "invalid or folded field name"));
    }
    let name = std::str::from_utf8(&raw[..colon])
        .map_err(|_| bad("http", "invalid field name"))?
        .to_ascii_lowercase();
    let value = trim(&raw[colon + 1..]);
    if !valid_text(value) {
        return Err(bad("http", "control character in field"));
    }
    Ok((name, value))
}

fn list(v: &[u8]) -> impl Iterator<Item = &[u8]> {
    v.split(|&c| c == b',').map(trim)
}

#[derive(Default)]
struct FramingFields {
    length: Option<u64>,
    transfer: bool,
    chunked: bool,
    ambiguous: bool,
    stop: bool,
    keep_alive: bool,
}

impl FramingFields {
    /// Track repeated fields in wire order without building a list from counts.
    fn observe(&mut self, name: &str, value: &[u8]) -> Result<bool> {
        match name {
            "content-length" => {
                for v in list(value) {
                    if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
                        return Err(bad("http", "invalid Content-Length"));
                    }
                    let n = v
                        .iter()
                        .try_fold(0u64, |n, c| {
                            n.checked_mul(10)?.checked_add(u64::from(c - b'0'))
                        })
                        .ok_or_else(|| bad("http", "Content-Length overflow"))?;
                    self.ambiguous |= self.length.replace(n).is_some_and(|previous| previous != n);
                }
            }
            "transfer-encoding" => {
                self.transfer = true;
                for coding in list(value) {
                    self.ambiguous |= self.chunked;
                    if coding.eq_ignore_ascii_case(b"chunked") {
                        self.chunked = true;
                    } else if ![b"gzip".as_slice(), b"compress", b"deflate"]
                        .iter()
                        .any(|c| coding.eq_ignore_ascii_case(c))
                    {
                        self.ambiguous = true;
                        return Ok(false);
                    }
                }
            }
            "connection" => {
                for v in list(value) {
                    self.stop |=
                        v.eq_ignore_ascii_case(b"close") || v.eq_ignore_ascii_case(b"upgrade");
                    self.keep_alive |= v.eq_ignore_ascii_case(b"keep-alive");
                    self.ambiguous |= v.is_empty() || !v.iter().copied().all(token);
                }
                return Ok(false);
            }
            "upgrade" => {
                self.stop = true;
                return Ok(false);
            }
            "host" => return Ok(!value.iter().any(|c| b"@?#".contains(c))),
            "content-type" | "user-agent" | "server" => {}
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// Decode an HTTP/1 head without requiring the body. A full 64 KiB buffer
/// with no terminator is over the limit even if no further bytes arrive.
pub fn header(b: &[u8]) -> Result<Option<Header<'_>>> {
    let limit = b.len().min(HEADER_BYTES);
    let Some(end) = b[..limit].windows(4).position(|w| w == b"\r\n\r\n") else {
        if limit == HEADER_BYTES {
            return Err(over_bound("http_header", HEADER_BYTES));
        }
        return Ok(None);
    };
    let line_end = b[..end + 2]
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or_else(|| bad("http", "missing start line"))?;
    let start = start_line(&b[..line_end])?;
    let mut f = FramingFields::default();
    let mut selected = Vec::new();
    let mut p = line_end + 2;
    let mut count = 0;
    while p < end {
        count += 1;
        if count > FIELDS {
            return Err(over_bound("http_fields", FIELDS));
        }
        let n = b[p..end + 2]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| bad("http", "unterminated field"))?;
        let (name, value) = field(&b[p..p + n])?;
        if f.observe(&name, value)? {
            selected.push(Field {
                name,
                value,
                range: p..p + n + 2,
            });
        }
        p += n + 2;
    }
    let version = match start {
        StartLine::Request {
            version, method, ..
        } => {
            f.stop |= method == "CONNECT";
            version
        }
        StartLine::Status { version, status } => {
            f.ambiguous |= (status < 200 || status == 204) && (f.transfer || f.length.is_some());
            version
        }
    };
    f.ambiguous |= f.transfer && (f.length.is_some() || !f.chunked || version == "HTTP/1.0");
    f.stop |= version == "HTTP/1.0" && !f.keep_alive;
    Ok(Some(Header {
        size: end + 4,
        start,
        line_end: line_end + 2,
        selected,
        length: f.length,
        chunked: f.chunked,
        stop: f.stop,
        ambiguous: f.ambiguous,
    }))
}
