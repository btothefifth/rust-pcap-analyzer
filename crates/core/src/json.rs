//! Small output-only JSON encoder. No hand-interpolated capture strings.
use std::fmt::Write;

mod writer;
pub use writer::JsonWriter;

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
            Self::Number(v) => {
                let _ = write!(out, "{v}");
            }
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
fn escape(value: &str, out: &mut String) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 32 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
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

/// The integer encoding before the v2 rule: a JSON number whatever the width.
/// `Json` has no `From<u64>` or `From<usize>`, so a wide integer becomes a
/// number only through this named call. The BGP outputs, which are not v2
/// schemas and keep their numeric encodings (`docs/API.md`), use it; a v2
/// output uses [`Json::int`].
pub trait LegacyNumber {
    fn number(self) -> Json;
}
impl LegacyNumber for u64 {
    fn number(self) -> Json {
        Json::Number(self)
    }
}
impl LegacyNumber for usize {
    fn number(self) -> Json {
        Json::Number(self as u64)
    }
}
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

fn quoted_len(value: &str) -> Option<usize> {
    value.chars().try_fold(2usize, |size, c| {
        let n = match c {
            '"' | '\\' | '\n' | '\r' | '\t' | '\x08' | '\x0c' => 2,
            c if (c as u32) < 32 => 6,
            c => c.len_utf8(),
        };
        size.checked_add(n)
    })
}
