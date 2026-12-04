//! Bounded streaming JSON output.
use super::{quoted_len, Json};
use crate::{Error, Result};
use std::io::Write;

/// Writes a JSON document piece by piece while counting every byte against one
/// limit, so a large projection needs neither a second tree nor an encoded
/// buffer. Without a sink it only measures: a caller can learn a document's
/// exact size, or that it exceeds the limit, before producing any output.
///
/// Each call is all-or-nothing against the limit: a string or value that does
/// not fit is rejected before its first byte is written. Exceeding the limit is
/// the same `report_bytes` limit error the [`Json`] bounded encoders return.
///
/// The writer does not track nesting. The caller emits brackets with
/// [`JsonWriter::raw`] and separates members with [`JsonWriter::key`].
pub struct JsonWriter<'a> {
    sink: Option<&'a mut dyn Write>,
    used: usize,
    limit: usize,
}

impl<'a> JsonWriter<'a> {
    /// Write to `sink`, refusing to exceed `limit` bytes in total.
    pub fn new(sink: &'a mut dyn Write, limit: usize) -> Self {
        Self {
            sink: Some(sink),
            used: 0,
            limit,
        }
    }

    /// Count bytes against `limit` without writing them anywhere.
    pub fn measuring(limit: usize) -> Self {
        Self {
            sink: None,
            used: 0,
            limit,
        }
    }

    /// Bytes accepted so far.
    pub fn used(&self) -> usize {
        self.used
    }

    /// Bytes still available under the limit.
    pub fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.used)
    }

    fn account(&mut self, length: usize) -> Result<()> {
        self.used = self
            .used
            .checked_add(length)
            .filter(|size| *size <= self.limit)
            .ok_or_else(|| Error::limit("report_bytes"))?;
        Ok(())
    }

    /// Emit text that is already valid JSON: punctuation, or an encoding the
    /// caller validated earlier. Labels and capture-derived strings go through
    /// [`JsonWriter::string`] instead.
    pub fn raw(&mut self, text: &str) -> Result<()> {
        self.account(text.len())?;
        if let Some(sink) = &mut self.sink {
            sink.write_all(text.as_bytes())?;
        }
        Ok(())
    }

    pub fn null(&mut self) -> Result<()> {
        self.raw("null")
    }

    pub fn boolean(&mut self, value: bool) -> Result<()> {
        self.raw(if value { "true" } else { "false" })
    }

    pub fn number(&mut self, value: u64) -> Result<()> {
        self.raw(&value.to_string())
    }

    /// Emit `value` as a quoted, escaped JSON string.
    pub fn string(&mut self, value: &str) -> Result<()> {
        let size = quoted_len(value)
            .filter(|size| *size <= self.remaining())
            .ok_or_else(|| Error::limit("report_bytes"))?;
        if self.sink.is_none() {
            return self.account(size);
        }
        self.raw("\"")?;
        let mut start = 0;
        for (index, c) in value.char_indices() {
            if c != '"' && c != '\\' && (c as u32) >= 32 {
                continue;
            }
            self.raw(&value[start..index])?;
            match c {
                '"' => self.raw("\\\"")?,
                '\\' => self.raw("\\\\")?,
                '\n' => self.raw("\\n")?,
                '\r' => self.raw("\\r")?,
                '\t' => self.raw("\\t")?,
                '\x08' => self.raw("\\b")?,
                '\x0c' => self.raw("\\f")?,
                c => self.raw(&format!("\\u{:04x}", c as u32))?,
            }
            start = index + c.len_utf8();
        }
        self.raw(&value[start..])?;
        self.raw("\"")
    }

    /// Emit an object member's key and colon, preceded by a comma unless it is
    /// the object's first member.
    pub fn key(&mut self, key: &str, first: bool) -> Result<()> {
        if !first {
            self.raw(",")?;
        }
        self.string(key)?;
        self.raw(":")
    }

    /// Emit a whole tree by reference. Its exact size is checked against the
    /// remaining budget first.
    pub fn value(&mut self, value: &Json) -> Result<()> {
        let size = value.encoded_len_bounded(self.remaining())?;
        if self.sink.is_none() {
            return self.account(size);
        }
        self.tree(value)
    }

    fn tree(&mut self, value: &Json) -> Result<()> {
        match value {
            Json::Null => self.null(),
            Json::Bool(value) => self.boolean(*value),
            Json::Number(value) => self.number(*value),
            Json::String(value) => self.string(value),
            Json::Array(items) => {
                self.raw("[")?;
                for (index, item) in items.iter().enumerate() {
                    if index != 0 {
                        self.raw(",")?;
                    }
                    self.tree(item)?;
                }
                self.raw("]")
            }
            Json::Object(items) => {
                self.raw("{")?;
                for (index, (key, item)) in items.iter().enumerate() {
                    self.key(key, index == 0)?;
                    self.tree(item)?;
                }
                self.raw("}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;

    fn sample() -> Json {
        let controls: String = (0u8..32).map(char::from).collect();
        Json::object([
            ("empty", Json::array([])),
            ("nothing", Json::Null),
            ("flags", Json::array([true.into(), false.into()])),
            (
                "numbers",
                Json::array([Json::Number(0), Json::Number(u64::MAX)]),
            ),
            ("controls", controls.into()),
            ("quoted", "a\"b\\c/\u{7f}\u{e9}\u{1f600}".into()),
            ("nested", Json::object([("inner", Json::object([]))])),
        ])
    }

    fn streamed(value: &Json, limit: usize) -> (Result<()>, Vec<u8>) {
        let mut out = Vec::new();
        let result = JsonWriter::new(&mut out, limit).value(value);
        (result, out)
    }

    #[test]
    fn streamed_tree_is_byte_identical_to_the_tree_encoder() {
        let value = sample();
        let expected = value.encode();
        let (result, out) = streamed(&value, expected.len());
        result.unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), expected);
    }

    #[test]
    fn measuring_reports_the_exact_size_and_writes_nothing() {
        let value = sample();
        let mut writer = JsonWriter::measuring(usize::MAX);
        writer.value(&value).unwrap();
        assert_eq!(writer.used(), value.encode().len());
        let mut pieces = JsonWriter::measuring(usize::MAX);
        pieces.string("a\n\u{1}\u{e9}").unwrap();
        assert_eq!(pieces.used(), "\"a\\n\\u0001\u{e9}\"".len());
    }

    #[test]
    fn a_value_one_byte_over_the_limit_is_rejected_before_any_output() {
        let value = sample();
        let size = value.encode().len();
        let (result, out) = streamed(&value, size - 1);
        let error = result.unwrap_err();
        assert_eq!(
            (error.code, error.field),
            (ErrorCode::LimitExceeded, "report_bytes")
        );
        assert!(out.is_empty());
        assert!(JsonWriter::measuring(size - 1).value(&value).is_err());
        JsonWriter::measuring(size).value(&value).unwrap();
    }

    #[test]
    fn the_limit_covers_everything_written_through_one_writer() {
        let mut out = Vec::new();
        let mut writer = JsonWriter::new(&mut out, 13);
        writer.raw("{").unwrap();
        writer.key("a", true).unwrap();
        writer.number(10).unwrap();
        writer.key("b", false).unwrap();
        assert_eq!((writer.used(), writer.remaining()), (12, 1));
        // Neither a string nor raw text that does not fit is partly written.
        assert_eq!(writer.string("").unwrap_err().field, "report_bytes");
        assert_eq!(writer.raw("12").unwrap_err().field, "report_bytes");
        assert_eq!(writer.used(), 12);
        writer.raw("1").unwrap();
        assert_eq!(writer.raw("}").unwrap_err().code, ErrorCode::LimitExceeded);
        assert_eq!(out, b"{\"a\":10,\"b\":1");
    }

    #[test]
    fn hand_streamed_members_match_the_equivalent_tree() {
        let mut out = Vec::new();
        let mut writer = JsonWriter::new(&mut out, 1024);
        writer.raw("{").unwrap();
        writer.key("label", true).unwrap();
        writer.string("tab\there").unwrap();
        writer.key("ok", false).unwrap();
        writer.boolean(true).unwrap();
        writer.key("none", false).unwrap();
        writer.null().unwrap();
        writer.key("rows", false).unwrap();
        writer.value(&Json::array([7u8.into()])).unwrap();
        writer.raw("}\n").unwrap();
        let used = writer.used();
        let expected = Json::object([
            ("label", "tab\there".into()),
            ("ok", true.into()),
            ("none", Json::Null),
            ("rows", Json::array([7u8.into()])),
        ])
        .encode_bounded_line(1024)
        .unwrap();
        assert_eq!(used, expected.len());
        assert_eq!(String::from_utf8(out).unwrap(), expected);
    }

    #[test]
    fn a_failing_sink_is_an_io_error() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disk full"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut sink = Full;
        let error = JsonWriter::new(&mut sink, 64).string("x").unwrap_err();
        assert_eq!(error.code, ErrorCode::Io);
    }
}
