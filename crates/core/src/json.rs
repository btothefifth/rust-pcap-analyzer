//! Small output-only JSON encoder. No hand-interpolated capture strings.
use std::fmt::Write;

mod writer;
pub use writer::JsonWriter;

/// About so much of a document is written at a time.
const CHUNK: usize = 1 << 16;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(u64),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(&'static str, Json)>),
}
impl Json {
    pub fn object(items: impl IntoIterator<Item = (&'static str, Json)>) -> Self {
        Self::Object(items.into_iter().collect())
    }
    pub fn array(items: impl IntoIterator<Item = Json>) -> Self {
        Self::Array(items.into_iter().collect())
    }
    pub fn string(value: impl Into<String>) -> Self {
        Self::String(value.into())
    }
    /// An integer under the output integer rule ([`Integer`]).
    pub fn int<T: Integer>(value: T) -> Self {
        value.json()
    }
    /// [`Json::int`], or `null` for `None`.
    pub fn opt_int<T: Integer>(value: Option<T>) -> Self {
        value.map_or(Self::Null, Integer::json)
    }
    pub fn encode(&self) -> String {
        let mut out = String::new();
        self.render(&mut out);
        out
    }
    /// Exact UTF-8 encoded size without constructing the serialized document.
    pub fn encoded_len_bounded(&self, limit: usize) -> crate::Result<usize> {
        self.encoded_len()
            .filter(|size| *size <= limit)
            .ok_or_else(|| crate::Error::limit("report_bytes"))
    }
    /// Check the exact size and reserve fallibly before rendering. A logical
    /// output cap does not imply a cap on the allocator's actual reservation.
    pub fn encode_bounded(&self, limit: usize) -> crate::Result<String> {
        let size = self.encoded_len_bounded(limit)?;
        let mut out = String::new();
        out.try_reserve_exact(size)
            .map_err(|_| crate::Error::limit("report_allocation"))?;
        self.render(&mut out);
        Ok(out)
    }
    /// Append atomically with respect to size/allocation failures. `limit`
    /// covers the entire destination, including the bytes already present.
    pub fn append_bounded(&self, out: &mut String, limit: usize) -> crate::Result<()> {
        let remaining = limit
            .checked_sub(out.len())
            .ok_or_else(|| crate::Error::limit("report_bytes"))?;
        let size = self.encoded_len_bounded(remaining)?;
        out.try_reserve(size)
            .map_err(|_| crate::Error::limit("report_allocation"))?;
        self.render(out);
        Ok(())
    }
    /// Reserve the document AND its newline together; no infallible capacity
    /// growth is deferred until after the bounded document has been encoded.
    pub fn encode_bounded_line(&self, limit: usize) -> crate::Result<String> {
        let size = self.encoded_len_bounded(
            limit
                .checked_sub(1)
                .ok_or_else(|| crate::Error::limit("report_bytes"))?,
        )?;
        let total = size
            .checked_add(1)
            .ok_or_else(|| crate::Error::limit("report_bytes"))?;
        let mut out = String::new();
        out.try_reserve_exact(total)
            .map_err(|_| crate::Error::limit("report_allocation"))?;
        self.render(&mut out);
        out.push('\n');
        Ok(out)
    }
    /// The same document with the keys of each object in order. So every program that reads and
    /// writes it again gets the same bytes, and the same digest.
    #[must_use]
    pub fn canonical(&self) -> String {
        let mut out = String::new();
        self.canonical_chunks(&mut |chunk| out.push_str(chunk));
        out
    }
    /// [`Self::canonical`] piece by piece, for a document that nobody needs as a whole.
    pub fn canonical_chunks(&self, each: &mut dyn FnMut(&str)) {
        let mut chunk = String::new();
        self.sorted(&mut chunk, each);
        each(&chunk);
    }
    fn sorted(&self, out: &mut String, each: &mut dyn FnMut(&str)) {
        match self {
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i != 0 {
                        out.push(',');
                    }
                    item.sorted(out, each);
                }
                out.push(']');
            }
            Self::Object(items) => {
                let mut order: Vec<_> = items.iter().collect();
                order.sort_by_key(|(key, _)| *key);
                out.push('{');
                for (i, (key, item)) in order.into_iter().enumerate() {
                    if i != 0 {
                        out.push(',');
                    }
                    escape(key, out);
                    out.push(':');
                    item.sorted(out, each);
                }
                out.push('}');
                if out.len() >= CHUNK {
                    each(out);
                    out.clear();
                }
            }
            _ => self.render(out),
        }
    }
    fn encoded_len(&self) -> Option<usize> {
        match self {
            Self::Null => Some(4),
            Self::Bool(true) => Some(4),
            Self::Bool(false) => Some(5),
            Self::Number(n) => Some(if *n == 0 { 1 } else { n.ilog10() as usize + 1 }),
            Self::String(s) => quoted_len(s),
            Self::Array(items) => items
                .iter()
                .try_fold(2usize, |size, item| size.checked_add(item.encoded_len()?))?
                .checked_add(items.len().saturating_sub(1)),
            Self::Object(items) => items
                .iter()
                .try_fold(2usize, |size, (key, value)| {
                    size.checked_add(quoted_len(key)?)?
                        .checked_add(1)?
                        .checked_add(value.encoded_len()?)
                })?
                .checked_add(items.len().saturating_sub(1)),
        }
    }
    fn render(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
            Self::Number(v) => push_u64(*v, out),
            Self::String(v) => escape(v, out),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i != 0 {
                        out.push(',');
                    }
                    item.render(out);
                }
                out.push(']');
            }
            Self::Object(items) => {
                out.push('{');
                for (i, (key, item)) in items.iter().enumerate() {
                    if i != 0 {
                        out.push(',');
                    }
                    escape(key, out);
                    out.push(':');
                    item.render(out);
                }
                out.push('}');
            }
        }
    }
}
fn push_u64(mut v: u64, out: &mut String) {
    if v < 10 {
        out.push((b'0' + v as u8) as char);
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    while v != 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    // SAFETY/no-unsafe: all bytes in `buf[i..]` are ASCII digits '0'..='9'.
    if let Ok(s) = std::str::from_utf8(&buf[i..]) {
        out.push_str(s);
    }
}
fn escape(value: &str, out: &mut String) {
    out.push('"');
    let bytes = value.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b >= 0x20 && b != b'"' && b != b'\\' {
            continue;
        }
        if start < i {
            out.push_str(&value[start..i]);
        }
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            _ => {
                let _ = write!(out, "\\u{:04x}", u32::from(b));
            }
        }
        start = i + 1;
    }
    if start < bytes.len() {
        out.push_str(&value[start..]);
    }
    out.push('"');
}
/// The output integer rule of the v2 schemas: a value whose Rust type is at
/// most 32 bits wide is a JSON number; every wider integer (`u64`, `i64`,
/// `usize`, `i128`, ...) is a decimal string, because JSON consumers such as
/// JavaScript cannot hold a 64-bit integer exactly. The rule follows the type,
/// not the value: a `usize` index is a string even when it is small.
pub trait Integer: Copy {
    fn json(self) -> Json;
}
macro_rules! narrow {
    ($($t:ty),*) => {$(
        impl Integer for $t {
            fn json(self) -> Json {
                Json::Number(u64::from(self))
            }
        }
    )*};
}
macro_rules! wide {
    ($($t:ty),*) => {$(
        impl Integer for $t {
            fn json(self) -> Json {
                Json::String(self.to_string())
            }
        }
    )*};
}
narrow!(u8, u16, u32);
wide!(u64, usize, i64, i128, u128, isize);

impl<T: Integer> Integer for &T {
    fn json(self) -> Json {
        (*self).json()
    }
}

impl From<u32> for Json {
    fn from(v: u32) -> Self {
        Self::Number(u64::from(v))
    }
}
impl From<u16> for Json {
    fn from(v: u16) -> Self {
        Self::Number(u64::from(v))
    }
}
impl From<u8> for Json {
    fn from(v: u8) -> Self {
        Self::Number(u64::from(v))
    }
}
impl From<bool> for Json {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}
impl From<&str> for Json {
    fn from(v: &str) -> Self {
        Self::String(v.to_owned())
    }
}
impl From<String> for Json {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

/// The length of `value` encoded as a JSON string, quotes included.
pub fn quoted_len(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    let mut extra = 2usize;
    for &b in bytes {
        if b < 0x20 || b == b'"' || b == b'\\' {
            extra = extra.checked_add(match b {
                b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 1,
                _ => 5,
            })?;
        }
    }
    bytes.len().checked_add(extra)
}

/// Bounded in-memory JSON serializer writing directly into a reusable `String`
/// buffer, avoiding intermediate `Json` DOM trees and clones.
pub struct JsonBuf<'a> {
    out: &'a mut String,
    limit: usize,
}
impl<'a> JsonBuf<'a> {
    pub fn new(out: &'a mut String, limit: usize) -> Self {
        out.clear();
        Self { out, limit }
    }
    fn reserve(&mut self, extra: usize) -> crate::Result<()> {
        let end = self
            .out
            .len()
            .checked_add(extra)
            .filter(|n| *n <= self.limit)
            .ok_or_else(|| crate::Error::limit("report_bytes"))?;
        if self.out.capacity() < end {
            self.out
                .try_reserve(extra)
                .map_err(|_| crate::Error::limit("report_allocation"))?;
        }
        Ok(())
    }
    pub fn raw(&mut self, text: &str) -> crate::Result<()> {
        self.reserve(text.len())?;
        self.out.push_str(text);
        Ok(())
    }
    pub fn null(&mut self) -> crate::Result<()> {
        self.raw("null")
    }
    pub fn boolean(&mut self, v: bool) -> crate::Result<()> {
        self.raw(if v { "true" } else { "false" })
    }
    pub fn u64(&mut self, v: u64) -> crate::Result<()> {
        let len = if v == 0 { 1 } else { v.ilog10() as usize + 1 };
        self.reserve(len)?;
        push_u64(v, self.out);
        Ok(())
    }
    pub fn quoted_u64(&mut self, v: u64) -> crate::Result<()> {
        let len = if v == 0 { 3 } else { v.ilog10() as usize + 3 };
        self.reserve(len)?;
        self.out.push('"');
        push_u64(v, self.out);
        self.out.push('"');
        Ok(())
    }
    pub fn quoted_usize(&mut self, v: usize) -> crate::Result<()> {
        self.quoted_u64(v as u64)
    }
    pub fn quoted_i64(&mut self, v: i64) -> crate::Result<()> {
        let mag = v.unsigned_abs();
        let neg = usize::from(v < 0);
        let len = (if mag == 0 {
            1
        } else {
            mag.ilog10() as usize + 1
        }) + neg
            + 2;
        self.reserve(len)?;
        self.out.push('"');
        if v < 0 {
            self.out.push('-');
        }
        push_u64(mag, self.out);
        self.out.push('"');
        Ok(())
    }
    pub fn string(&mut self, value: &str) -> crate::Result<()> {
        let size = quoted_len(value).ok_or_else(|| crate::Error::limit("report_bytes"))?;
        self.reserve(size)?;
        escape(value, self.out);
        Ok(())
    }
    pub fn digest(&mut self, bytes: &[u8; 32]) -> crate::Result<()> {
        self.reserve(66)?;
        let hex = crate::hex::encode_digest(bytes);
        self.out.push('"');
        if let Ok(s) = std::str::from_utf8(&hex) {
            self.out.push_str(s);
        }
        self.out.push('"');
        Ok(())
    }
    pub fn key(&mut self, key: &str, first: bool) -> crate::Result<()> {
        let comma = usize::from(!first);
        let size = quoted_len(key)
            .and_then(|n| n.checked_add(comma + 1))
            .ok_or_else(|| crate::Error::limit("report_bytes"))?;
        self.reserve(size)?;
        if !first {
            self.out.push(',');
        }
        escape(key, self.out);
        self.out.push(':');
        Ok(())
    }
    pub fn value(&mut self, value: &Json) -> crate::Result<()> {
        let remaining = self.limit.saturating_sub(self.out.len());
        let size = value.encoded_len_bounded(remaining)?;
        self.reserve(size)?;
        value.render(self.out);
        Ok(())
    }
}
