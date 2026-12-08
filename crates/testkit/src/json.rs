//! A small strict JSON parser, a path accessor, and helpers that keep assertions short.
//!
//! The parser accepts exactly RFC 8259 documents and additionally rejects duplicate object
//! names, so a path names at most one value. It shares no code with the production encoder.
//!
//! ```
//! use pcap_evidence_testkit::json;
//! let report = json::document(r#"{"flows":[{"id":7,"state":"closed"}],"complete":true}"#);
//! assert_eq!(report.u64_at("flows[0].id"), 7);
//! assert_eq!(report.str_at("flows[0].state"), "closed");
//! assert!(report.bool_at("complete"));
//! assert!(!report.has("flows[1]"));
//! ```

use std::fmt;

/// Deepest nesting of arrays and objects the parser accepts.
pub const MAX_DEPTH: usize = 128;

/// One JSON value. Equality is structural; numbers compare by their text and object
/// members compare in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    /// The number exactly as written in the document.
    Number(String),
    String(String),
    Array(Vec<Value>),
    /// Members in document order; names are unique.
    Object(Vec<(String, Value)>),
}

/// Why and where a document was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// Byte offset of the problem in the input.
    pub offset: usize,
    /// One-based line of `offset`.
    pub line: usize,
    /// One-based column of `offset`, counted in characters.
    pub column: usize,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at line {} column {} (byte {})",
            self.message, self.line, self.column, self.offset
        )
    }
}

impl std::error::Error for Error {}

/// Parses one JSON document. Anything after it other than whitespace is an error.
pub fn parse(text: &str) -> Result<Value, Error> {
    let mut parser = Parser { text, at: 0 };
    parser.skip_whitespace();
    let value = parser.value(0)?;
    parser.skip_whitespace();
    match parser.peek() {
        None => Ok(value),
        Some(_) => Err(parser.error(parser.at, "unexpected text after the document")),
    }
}

/// [`parse`] for bytes; input that is not UTF-8 is an error at the first invalid byte.
pub fn parse_bytes(bytes: &[u8]) -> Result<Value, Error> {
    match std::str::from_utf8(bytes) {
        Ok(text) => parse(text),
        Err(error) => {
            let valid = std::str::from_utf8(&bytes[..error.valid_up_to()]).unwrap();
            let parser = Parser {
                text: valid,
                at: valid.len(),
            };
            Err(parser.error(valid.len(), "input is not UTF-8"))
        }
    }
}

/// Parses newline-delimited JSON: one document per line. A final newline is optional; an
/// empty line anywhere else is an error.
pub fn parse_lines(text: &str) -> Result<Vec<Value>, Error> {
    let mut values = Vec::new();
    let mut start = 0;
    let body = text.strip_suffix('\n').unwrap_or(text);
    if body.is_empty() {
        return Ok(values);
    }
    for (index, line) in body.split('\n').enumerate() {
        let located = |error: Error| Error {
            offset: start + error.offset,
            line: index + 1,
            ..error
        };
        if line.trim_matches([' ', '\t', '\r']).is_empty() {
            return Err(located(Error {
                offset: 0,
                line: 1,
                column: 1,
                message: "empty line in newline-delimited JSON".into(),
            }));
        }
        values.push(parse(line).map_err(located)?);
        start += line.len() + 1;
    }
    Ok(values)
}

fn excerpt(text: &str) -> String {
    const LIMIT: usize = 400;
    if text.len() <= LIMIT {
        return text.to_string();
    }
    let mut end = LIMIT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}... ({} bytes)", &text[..end], text.len())
}

/// [`parse_bytes`] for output that must be valid; panics with the error and the input.
#[track_caller]
pub fn document(text: impl AsRef<[u8]>) -> Value {
    let bytes = text.as_ref();
    parse_bytes(bytes).unwrap_or_else(|error| {
        panic!(
            "invalid JSON: {error}\n{}",
            excerpt(&String::from_utf8_lossy(bytes))
        )
    })
}

/// [`parse_lines`] for output that must be valid; panics with the error and the input.
#[track_caller]
pub fn lines(text: impl AsRef<[u8]>) -> Vec<Value> {
    let bytes = text.as_ref();
    std::str::from_utf8(bytes)
        .map_err(|_| parse_bytes(bytes).unwrap_err())
        .and_then(parse_lines)
        .unwrap_or_else(|error| {
            panic!(
                "invalid newline-delimited JSON: {error}\n{}",
                excerpt(&String::from_utf8_lossy(bytes))
            )
        })
}

/// The documents in `values` whose value at `path` is the string `expected`.
///
/// ```
/// use pcap_evidence_testkit::json;
/// let events = json::lines("{\"kind\":\"a\"}\n{\"kind\":\"b\"}\n{\"kind\":\"a\"}\n");
/// assert_eq!(json::where_str(&events, "kind", "a").len(), 2);
/// ```
/// A 64-bit or wider integer as the v2 integer rule renders it: a decimal string.
pub fn dec(value: impl std::fmt::Display) -> Value {
    Value::String(value.to_string())
}

pub fn where_str<'a>(values: &'a [Value], path: &str, expected: &str) -> Vec<&'a Value> {
    values
        .iter()
        .filter(|value| value.get(path).and_then(Value::as_str) == Some(expected))
        .collect()
}

/// How many members called `name`, at any depth of any document in `values`, equal
/// `expected`. This is the typed form of counting `"name":value` in encoded output.
///
/// ```
/// use pcap_evidence_testkit::json;
/// let events = json::lines("{\"kind\":\"a\",\"inner\":{\"kind\":\"a\"}}\n{\"kind\":\"ab\"}\n");
/// assert_eq!(json::count_members(&events, "kind", "a"), 2);
/// ```
pub fn count_members<T: ?Sized>(values: &[Value], name: &str, expected: &T) -> usize
where
    Value: PartialEq<T>,
{
    values
        .iter()
        .flat_map(|value| value.find_all(name))
        .filter(|value| *value == expected)
        .count()
}

/// Whether `text` is spelled as a closed-vocabulary value: lowercase ASCII
/// words joined by underscores. A Rust `Debug` rendering such as `Applied` or
/// `LimitExceeded` is not.
///
/// ```
/// use pcap_evidence_testkit::json;
/// assert!(json::is_vocabulary("identity_conflict"));
/// assert!(!json::is_vocabulary("IdentityConflict"));
/// ```
pub fn is_vocabulary(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

struct Parser<'a> {
    text: &'a str,
    at: usize,
}

impl Parser<'_> {
    fn error(&self, offset: usize, message: impl Into<String>) -> Error {
        let before = &self.text[..offset];
        let line_start = before.rfind('\n').map_or(0, |newline| newline + 1);
        Error {
            offset,
            line: before.matches('\n').count() + 1,
            column: before[line_start..].chars().count() + 1,
            message: message.into(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    /// Describes what is at the cursor, for "expected X, found Y" messages.
    fn found(&self) -> String {
        match self.text[self.at..].chars().next() {
            None => "end of input".into(),
            Some(character) => format!("{character:?}"),
        }
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Value::String),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Null),
            _ => Err(self.error(self.at, format!("expected a value, found {}", self.found()))),
        }
    }

    fn literal(&mut self, word: &str, value: Value) -> Result<Value, Error> {
        if !self.text[self.at..].starts_with(word) {
            return Err(self.error(self.at, format!("expected `{word}`")));
        }
        self.at += word.len();
        Ok(value)
    }

    fn digits(&mut self, what: &str) -> Result<(), Error> {
        if !matches!(self.peek(), Some(b'0'..=b'9')) {
            let message = format!("expected a digit {what}, found {}", self.found());
            return Err(self.error(self.at, message));
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        Ok(())
    }

    fn number(&mut self) -> Result<Value, Error> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        if self.peek() == Some(b'0') {
            self.at += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error(start, "a number cannot have a leading zero"));
            }
        } else {
            self.digits("in a number")?;
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            self.digits("after the decimal point")?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            self.digits("in the exponent")?;
        }
        Ok(Value::Number(self.text[start..self.at].to_string()))
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let digits = self.text.as_bytes().get(self.at..self.at + 4);
        let code = digits
            .filter(|digits| digits.iter().all(u8::is_ascii_hexdigit))
            .and_then(|digits| u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok())
            .ok_or_else(|| self.error(self.at, "expected four hexadecimal digits after \\u"))?;
        self.at += 4;
        Ok(code)
    }

    fn escape(&mut self, out: &mut String) -> Result<(), Error> {
        let start = self.at - 1; // the backslash
        let Some(kind) = self.peek() else {
            return Err(self.error(start, "unterminated escape"));
        };
        self.at += 1;
        out.push(match kind {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.hex4()?;
                let code = match first {
                    0xd800..=0xdbff => {
                        if !self.text[self.at..].starts_with("\\u") {
                            return Err(self.error(start, "unpaired surrogate in \\u escape"));
                        }
                        self.at += 2;
                        let second = self.hex4()?;
                        if !(0xdc00..=0xdfff).contains(&second) {
                            return Err(self.error(start, "unpaired surrogate in \\u escape"));
                        }
                        0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
                    }
                    0xdc00..=0xdfff => {
                        return Err(self.error(start, "unpaired surrogate in \\u escape"))
                    }
                    other => other,
                };
                char::from_u32(code).expect("surrogates were excluded above")
            }
            _ => {
                self.at -= 1;
                let character = self.text[self.at..].chars().next().unwrap_or(' ');
                return Err(self.error(start, format!("invalid escape \\{character}")));
            }
        });
        Ok(())
    }

    fn string(&mut self) -> Result<String, Error> {
        let open = self.at;
        self.at += 1;
        let mut out = String::new();
        let mut run = self.at;
        loop {
            match self.peek() {
                None => return Err(self.error(open, "unterminated string")),
                Some(b'"') => {
                    out.push_str(&self.text[run..self.at]);
                    self.at += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    out.push_str(&self.text[run..self.at]);
                    self.at += 1;
                    self.escape(&mut out)?;
                    run = self.at;
                }
                Some(control @ 0..=0x1f) => {
                    let message = format!("unescaped control character U+{control:04X} in string");
                    return Err(self.error(self.at, message));
                }
                Some(_) => self.at += 1,
            }
        }
    }

    fn nested(&self, depth: usize) -> Result<usize, Error> {
        if depth >= MAX_DEPTH {
            let message = format!("nesting deeper than {MAX_DEPTH} levels");
            return Err(self.error(self.at, message));
        }
        Ok(depth + 1)
    }

    fn array(&mut self, depth: usize) -> Result<Value, Error> {
        let depth = self.nested(depth)?;
        self.at += 1;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_whitespace();
            items.push(self.value(depth)?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Value::Array(items));
                }
                _ => {
                    let message = format!("expected ',' or ']', found {}", self.found());
                    return Err(self.error(self.at, message));
                }
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, Error> {
        let depth = self.nested(depth)?;
        self.at += 1;
        let mut members: Vec<(String, Value)> = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                let message = format!("expected a string member name, found {}", self.found());
                return Err(self.error(self.at, message));
            }
            let name_at = self.at;
            let name = self.string()?;
            if members.iter().any(|(existing, _)| *existing == name) {
                return Err(self.error(name_at, format!("duplicate member name {name:?}")));
            }
            self.skip_whitespace();
            if self.peek() != Some(b':') {
                let message = format!("expected ':' after a member name, found {}", self.found());
                return Err(self.error(self.at, message));
            }
            self.at += 1;
            self.skip_whitespace();
            let value = self.value(depth)?;
            members.push((name, value));
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(Value::Object(members));
                }
                _ => {
                    let message = format!("expected ',' or '}}', found {}", self.found());
                    return Err(self.error(self.at, message));
                }
            }
        }
    }
}

enum Step<'a> {
    Member(&'a str),
    Element(usize),
}

/// Splits `a.b[2].c` into member and element steps. A malformed path is a mistake in the
/// test, so it panics.
#[track_caller]
fn steps(path: &str) -> Vec<Step<'_>> {
    let mut steps = Vec::new();
    if path.is_empty() {
        return steps;
    }
    for segment in path.split('.') {
        let (name, mut indexes) = match segment.find('[') {
            Some(open) => (&segment[..open], &segment[open..]),
            None => (segment, ""),
        };
        assert!(
            (!name.is_empty() || !indexes.is_empty()) && !name.contains(']'),
            "empty or malformed segment in JSON path {path:?}"
        );
        if !name.is_empty() {
            steps.push(Step::Member(name));
        }
        while !indexes.is_empty() {
            let close = indexes.find(']').filter(|_| indexes.starts_with('['));
            let index = close.and_then(|close| indexes[1..close].parse().ok());
            let (Some(close), Some(index)) = (close, index) else {
                panic!("malformed index in JSON path {path:?}");
            };
            steps.push(Step::Element(index));
            indexes = &indexes[close + 1..];
        }
    }
    steps
}

impl Value {
    /// The JSON type name, for messages.
    pub fn kind(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }

    /// The member called `name`, whatever characters the name contains.
    pub fn member(&self, name: &str) -> Option<&Value> {
        self.as_object()?
            .iter()
            .find(|(member, _)| member == name)
            .map(|(_, value)| value)
    }

    fn walk(&self, path: &str) -> Result<&Value, String> {
        let mut current = self;
        let mut walked = String::new();
        for step in steps(path) {
            let here = if walked.is_empty() {
                "the document"
            } else {
                walked.as_str()
            };
            current = match (&step, current) {
                (Step::Member(name), Value::Object(members)) => {
                    current.member(name).ok_or_else(|| {
                        let names: Vec<&str> = members.iter().map(|(n, _)| n.as_str()).collect();
                        format!("{here} has no member {name:?}; it has {names:?}")
                    })?
                }
                (Step::Element(index), Value::Array(items)) => {
                    items.get(*index).ok_or_else(|| {
                        format!("{here} has {} elements, so no element {index}", items.len())
                    })?
                }
                (Step::Member(name), other) => {
                    return Err(format!(
                        "{here} is {}, not an object with {name:?}",
                        other.kind()
                    ))
                }
                (Step::Element(index), other) => {
                    return Err(format!(
                        "{here} is {}, not an array with [{index}]",
                        other.kind()
                    ))
                }
            };
            match step {
                Step::Member(name) if walked.is_empty() => walked.push_str(name),
                Step::Member(name) => {
                    walked.push('.');
                    walked.push_str(name);
                }
                Step::Element(index) => walked.push_str(&format!("[{index}]")),
            }
        }
        Ok(current)
    }

    /// The value at `path`, or `None` if any step is missing or has the wrong type.
    ///
    /// A path is member names joined by `.` with `[n]` for array elements, for example
    /// `flows[0].key.port`; the empty path is the value itself. Names that contain `.` or
    /// `[` cannot be written in a path: use [`member`](Self::member) for those.
    #[track_caller]
    pub fn get(&self, path: &str) -> Option<&Value> {
        self.walk(path).ok()
    }

    /// Whether [`get`](Self::get) finds a value, including `null`.
    #[track_caller]
    pub fn has(&self, path: &str) -> bool {
        self.get(path).is_some()
    }

    /// The value at `path`; panics naming the step that failed and what was there instead.
    #[track_caller]
    pub fn at(&self, path: &str) -> &Value {
        self.walk(path).unwrap_or_else(|reason| {
            panic!(
                "no JSON value at {path:?}: {reason}\nin {}",
                excerpt(&self.to_string())
            )
        })
    }

    #[track_caller]
    fn typed<'a, T>(&'a self, path: &str, kind: &str, convert: fn(&'a Value) -> Option<T>) -> T {
        let value = self.at(path);
        convert(value).unwrap_or_else(|| {
            panic!(
                "JSON value at {path:?} is not {kind}: {}",
                excerpt(&value.to_string())
            )
        })
    }

    /// The string at `path`; panics if it is missing or not a string.
    #[track_caller]
    pub fn str_at(&self, path: &str) -> &str {
        self.typed(path, "a string", Value::as_str)
    }

    /// The boolean at `path`; panics if it is missing or not a boolean.
    #[track_caller]
    pub fn bool_at(&self, path: &str) -> bool {
        self.typed(path, "a boolean", Value::as_bool)
    }

    /// The number at `path` as `u64`; panics if it is missing or not such a number.
    #[track_caller]
    pub fn u64_at(&self, path: &str) -> u64 {
        self.typed(path, "an unsigned 64-bit integer", Value::as_u64)
    }

    /// The decimal string at `path` as `u64` (a wide integer under the v2 rule);
    /// panics if it is missing or not such a string.
    #[track_caller]
    pub fn dec_at(&self, path: &str) -> u64 {
        self.typed(path, "an unsigned decimal string", Value::as_dec)
    }

    /// The number at `path` as `i64`; panics if it is missing or not such a number.
    #[track_caller]
    pub fn i64_at(&self, path: &str) -> i64 {
        self.typed(path, "a signed 64-bit integer", Value::as_i64)
    }

    /// The elements of the array at `path`; panics if it is missing or not an array.
    #[track_caller]
    pub fn array_at(&self, path: &str) -> &[Value] {
        self.typed(path, "an array", Value::as_array)
    }

    pub fn is_null(&self) -> bool {
        *self == Value::Null
    }

    /// Python truthiness, for assertions ported from Python: null, false, zero, and
    /// empty strings, arrays and objects are false; everything else is true.
    pub fn truthy(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Bool(value) => *value,
            Value::Number(_) => self.as_f64() != Some(0.0),
            Value::String(text) => !text.is_empty(),
            Value::Array(items) => !items.is_empty(),
            Value::Object(members) => !members.is_empty(),
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// The number as `u64` if it is written as an integer in range (no fraction or exponent).
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Number(text) => text.parse().ok(),
            _ => None,
        }
    }

    /// A wide unsigned integer under the v2 rule: a canonical decimal string in range.
    pub fn as_dec(&self) -> Option<u64> {
        match self {
            Value::String(text) => text.parse().ok().filter(|n: &u64| n.to_string() == *text),
            _ => None,
        }
    }

    /// The number as `i64` if it is written as an integer in range (no fraction or exponent).
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Number(text) => text.parse().ok(),
            _ => None,
        }
    }

    /// The number as the nearest `f64`.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Number(text) => text.parse().ok(),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Object(members) => Some(members),
            _ => None,
        }
    }

    /// Every value stored under a member called `name`, at any depth, in document order.
    /// This is the typed form of searching encoded output for `"name":`.
    pub fn find_all<'a>(&'a self, name: &str) -> Vec<&'a Value> {
        fn visit<'a>(value: &'a Value, name: &str, found: &mut Vec<&'a Value>) {
            match value {
                Value::Array(items) => items.iter().for_each(|item| visit(item, name, found)),
                Value::Object(members) => {
                    for (member, value) in members {
                        if member == name {
                            found.push(value);
                        }
                        visit(value, name, found);
                    }
                }
                _ => {}
            }
        }
        let mut found = Vec::new();
        visit(self, name, &mut found);
        found
    }

    /// Whether any member called `name`, at any depth, equals `expected`. This is the
    /// typed form of searching encoded output for `"name":value`, and unlike that search
    /// it cannot match a longer value or text inside a string.
    ///
    /// ```
    /// use pcap_evidence_testkit::json::{self, Value};
    /// let report = json::document(r#"{"rows":[{"status":"paired","quantity":9,"gap":null}]}"#);
    /// assert!(report.any_member("status", "paired"));
    /// assert!(report.any_member("quantity", &9u64));
    /// assert!(report.any_member("gap", &Value::Null));
    /// assert!(!report.any_member("status", "pair"));
    /// ```
    pub fn any_member<T: ?Sized>(&self, name: &str, expected: &T) -> bool
    where
        Value: PartialEq<T>,
    {
        self.find_all(name)
            .into_iter()
            .any(|value| value == expected)
    }

    /// Whether this is an object with a member `name` equal to `expected`.
    pub fn member_is<T: ?Sized>(&self, name: &str, expected: &T) -> bool
    where
        Value: PartialEq<T>,
    {
        self.member(name).is_some_and(|value| value == expected)
    }

    /// This value and every value inside it, depth first in document order. Use it to
    /// find an object by several of its members at once:
    /// `doc.descendants().iter().any(|v| v.member_is("start", "3") && v.member_is("end", "9"))`.
    pub fn descendants(&self) -> Vec<&Value> {
        fn visit<'a>(value: &'a Value, found: &mut Vec<&'a Value>) {
            found.push(value);
            match value {
                Value::Array(items) => items.iter().for_each(|item| visit(item, found)),
                Value::Object(members) => members.iter().for_each(|(_, item)| visit(item, found)),
                _ => {}
            }
        }
        let mut found = Vec::new();
        visit(self, &mut found);
        found
    }
}

impl PartialEq<str> for Value {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == Some(other)
    }
}

impl PartialEq<u64> for Value {
    fn eq(&self, other: &u64) -> bool {
        self.as_u64() == Some(*other)
    }
}

impl PartialEq<i64> for Value {
    fn eq(&self, other: &i64) -> bool {
        self.as_i64() == Some(*other)
    }
}

impl PartialEq<bool> for Value {
    fn eq(&self, other: &bool) -> bool {
        self.as_bool() == Some(*other)
    }
}

impl PartialEq<&str> for Value {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == Some(*other)
    }
}

fn write_string(f: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    f.write_str("\"")?;
    for character in text.chars() {
        match character {
            '"' => f.write_str("\\\"")?,
            '\\' => f.write_str("\\\\")?,
            '\n' => f.write_str("\\n")?,
            '\r' => f.write_str("\\r")?,
            '\t' => f.write_str("\\t")?,
            control if u32::from(control) < 0x20 => write!(f, "\\u{:04x}", u32::from(control))?,
            other => write!(f, "{other}")?,
        }
    }
    f.write_str("\"")
}

/// Compact JSON that [`parse`] reads back to an equal value.
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Null => f.write_str("null"),
            Value::Bool(value) => write!(f, "{value}"),
            Value::Number(text) => f.write_str(text),
            Value::String(text) => write_string(f, text),
            Value::Array(items) => {
                f.write_str("[")?;
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{item}")?;
                }
                f.write_str("]")
            }
            Value::Object(members) => {
                f.write_str("{")?;
                for (index, (name, value)) in members.iter().enumerate() {
                    if index > 0 {
                        f.write_str(",")?;
                    }
                    write_string(f, name)?;
                    write!(f, ":{value}")?;
                }
                f.write_str("}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(text: &str) -> Value {
        Value::String(text.into())
    }

    fn number(text: &str) -> Value {
        Value::Number(text.into())
    }

    /// `(line, column, message)` of the error for `text`.
    fn rejected(text: &str) -> (usize, usize, String) {
        match parse(text) {
            Ok(value) => panic!("{text:?} was accepted as {value}"),
            Err(error) => (error.line, error.column, error.message),
        }
    }

    #[test]
    fn scalars_and_surrounding_whitespace() {
        assert_eq!(parse("null").unwrap(), Value::Null);
        assert_eq!(parse(" \t\r\ntrue\n").unwrap(), Value::Bool(true));
        assert_eq!(parse("false").unwrap(), Value::Bool(false));
        assert_eq!(parse("\"\"").unwrap(), string(""));
        assert_eq!(parse("0").unwrap(), number("0"));
        for (text, reason) in [
            ("", "expected a value, found end of input"),
            ("   ", "expected a value, found end of input"),
            ("nul", "expected `null`"),
            ("True", "expected a value, found 'T'"),
            ("tru e", "expected `true`"),
            ("\u{feff}1", "expected a value, found '\\u{feff}'"),
            ("\u{a0}1", "expected a value, found '\\u{a0}'"),
            ("'x'", "expected a value, found '\\''"),
            ("NaN", "expected a value, found 'N'"),
            ("Infinity", "expected a value, found 'I'"),
            ("// c\n1", "expected a value, found '/'"),
        ] {
            assert_eq!(rejected(text).2, reason, "{text:?}");
        }
    }

    #[test]
    fn numbers_follow_the_grammar_and_keep_their_text() {
        for text in [
            "0",
            "-0",
            "7",
            "-12",
            "1234567890",
            "0.5",
            "-0.0",
            "1.25e3",
            "1E3",
            "1e+3",
            "1e-3",
            "0e0",
            "18446744073709551615",
            "123456789012345678901234567890",
            "1.7976931348623157e308",
        ] {
            assert_eq!(parse(text).unwrap(), number(text), "{text}");
        }
        for (text, reason) in [
            ("01", "a number cannot have a leading zero"),
            ("-01", "a number cannot have a leading zero"),
            ("00", "a number cannot have a leading zero"),
            ("-", "expected a digit in a number, found end of input"),
            ("-x", "expected a digit in a number, found 'x'"),
            ("+1", "expected a value, found '+'"),
            (".5", "expected a value, found '.'"),
            (
                "1.",
                "expected a digit after the decimal point, found end of input",
            ),
            (
                "1.e3",
                "expected a digit after the decimal point, found 'e'",
            ),
            ("1e", "expected a digit in the exponent, found end of input"),
            (
                "1e+",
                "expected a digit in the exponent, found end of input",
            ),
            ("1e1.5", "unexpected text after the document"),
            ("0x10", "unexpected text after the document"),
            ("1 2", "unexpected text after the document"),
            ("1_000", "unexpected text after the document"),
        ] {
            assert_eq!(rejected(text).2, reason, "{text:?}");
        }
    }

    #[test]
    fn number_accessors_are_exact() {
        let value = document(
            r#"[0,-1,18446744073709551615,18446744073709551616,1.0,1e2,-9223372036854775808,"7"]"#,
        );
        assert_eq!(value.u64_at("[0]"), 0);
        assert_eq!(value.at("[1]").as_u64(), None);
        assert_eq!(value.i64_at("[1]"), -1);
        assert_eq!(value.u64_at("[2]"), u64::MAX);
        assert_eq!(value.at("[2]").as_i64(), None);
        assert_eq!(value.at("[3]").as_u64(), None);
        assert_eq!(value.at("[3]").as_f64(), Some(18446744073709551616.0));
        assert_eq!(value.at("[4]").as_u64(), None);
        assert_eq!(value.at("[4]").as_f64(), Some(1.0));
        assert_eq!(value.at("[5]").as_f64(), Some(100.0));
        assert_eq!(value.i64_at("[6]"), i64::MIN);
        // A string that looks like a number is still a string.
        assert_eq!(value.at("[7]").as_u64(), None);
        assert_eq!(value.str_at("[7]"), "7");
    }

    #[test]
    fn string_escapes_decode_to_the_named_characters() {
        let text = r#""\" \\ \/ \b \f \n \r \t \u0041 \u00e9 \u20AC \ud83d\ude00 \u0000""#;
        assert_eq!(
            parse(text).unwrap(),
            string("\" \\ / \u{8} \u{c} \n \r \t A é € 😀 \0")
        );
        assert_eq!(parse("\"é€😀 raw\"").unwrap(), string("é€😀 raw"));
        assert_eq!(
            parse("\"\u{7f}\u{2028}\"").unwrap(),
            string("\u{7f}\u{2028}")
        );
        assert_eq!(parse(r#""\uD834\uDD1E""#).unwrap(), string("\u{1d11e}"));
        for (text, reason) in [
            ("\"abc", "unterminated string"),
            ("\"abc\\", "unterminated escape"),
            ("\"\\x41\"", "invalid escape \\x"),
            ("\"\\'\"", "invalid escape \\'"),
            ("\"\\U0041\"", "invalid escape \\U"),
            ("\"\\u12\"", "expected four hexadecimal digits after \\u"),
            ("\"\\u12g4\"", "expected four hexadecimal digits after \\u"),
            ("\"\\u+123\"", "expected four hexadecimal digits after \\u"),
            ("\"\\ud800\"", "unpaired surrogate in \\u escape"),
            ("\"\\ud800x\"", "unpaired surrogate in \\u escape"),
            ("\"\\ud800\\u0041\"", "unpaired surrogate in \\u escape"),
            ("\"\\ude00\"", "unpaired surrogate in \\u escape"),
            ("\"a\tb\"", "unescaped control character U+0009 in string"),
            ("\"a\nb\"", "unescaped control character U+000A in string"),
            ("\"\0\"", "unescaped control character U+0000 in string"),
            ("\"\u{1f}\"", "unescaped control character U+001F in string"),
        ] {
            assert_eq!(rejected(text).2, reason, "{text:?}");
        }
    }

    #[test]
    fn arrays_and_objects_nest_and_keep_order() {
        assert_eq!(parse("[]").unwrap(), Value::Array(vec![]));
        assert_eq!(parse("{ }").unwrap(), Value::Object(vec![]));
        let value =
            parse(r#" { "b" : [ 1 , [ ] , { "c" : null } ] , "a" : { "" : "empty name" } } "#)
                .unwrap();
        assert_eq!(
            value,
            Value::Object(vec![
                (
                    "b".into(),
                    Value::Array(vec![
                        number("1"),
                        Value::Array(vec![]),
                        Value::Object(vec![("c".into(), Value::Null)]),
                    ])
                ),
                (
                    "a".into(),
                    Value::Object(vec![("".into(), string("empty name"))])
                ),
            ])
        );
        assert_ne!(
            value,
            parse(r#"{"a":{"":"empty name"},"b":[1,[],{"c":null}]}"#).unwrap()
        );
        for (text, reason) in [
            ("[", "expected a value, found end of input"),
            ("[1", "expected ',' or ']', found end of input"),
            ("[1,", "expected a value, found end of input"),
            ("[1,]", "expected a value, found ']'"),
            ("[,1]", "expected a value, found ','"),
            ("[1 2]", "expected ',' or ']', found '2'"),
            ("[1}", "expected ',' or ']', found '}'"),
            ("]", "expected a value, found ']'"),
            ("{", "expected a string member name, found end of input"),
            (
                "{\"a\"",
                "expected ':' after a member name, found end of input",
            ),
            ("{\"a\":", "expected a value, found end of input"),
            ("{\"a\":1", "expected ',' or '}', found end of input"),
            ("{\"a\":1,}", "expected a string member name, found '}'"),
            ("{\"a\" 1}", "expected ':' after a member name, found '1'"),
            ("{a:1}", "expected a string member name, found 'a'"),
            ("{1:1}", "expected a string member name, found '1'"),
            ("{\"a\":1 \"b\":2}", "expected ',' or '}', found '\"'"),
            ("{\"a\":1,\"a\":2}", "duplicate member name \"a\""),
            ("{\"a\":1,\"\\u0061\":2}", "duplicate member name \"a\""),
            ("{}{}", "unexpected text after the document"),
            ("[] x", "unexpected text after the document"),
        ] {
            assert_eq!(rejected(text).2, reason, "{text:?}");
        }
    }

    #[test]
    fn nesting_is_bounded() {
        let deep = |levels: usize| format!("{}{}", "[".repeat(levels), "]".repeat(levels));
        assert!(parse(&deep(MAX_DEPTH)).is_ok());
        let error = parse(&deep(MAX_DEPTH + 1)).unwrap_err();
        assert_eq!(error.message, "nesting deeper than 128 levels");
        assert_eq!(error.offset, MAX_DEPTH);
        let mixed = format!(
            "{}1{}",
            "{\"k\":[".repeat(MAX_DEPTH / 2),
            "]}".repeat(MAX_DEPTH / 2)
        );
        assert!(parse(&mixed).is_ok());
        // Far past the bound the parser still returns an error instead of overflowing.
        assert!(parse(&"[".repeat(1_000_000)).is_err());
        assert!(parse(&"{\"a\":".repeat(1_000_000)).is_err());
    }

    #[test]
    fn errors_report_byte_line_and_character_column() {
        let error = parse("{\n  \"é\": [1,\n    oops]\n}").unwrap_err();
        assert_eq!((error.line, error.column, error.offset), (3, 5, 18));
        assert_eq!(
            error.to_string(),
            "expected a value, found 'o' at line 3 column 5 (byte 18)"
        );
        // Columns count characters, offsets count bytes.
        let error = parse("[\"€€\", x]").unwrap_err();
        assert_eq!((error.line, error.column, error.offset), (1, 8, 11));
        let position = |text: &str| {
            let (line, column, _) = rejected(text);
            (line, column)
        };
        assert_eq!(position("\"abc"), (1, 1));
        assert_eq!(position("[1,\n\"a\\qb\"]"), (2, 3));
        assert_eq!(position("{\"a\":1,\n \"a\":2}"), (2, 2));
    }

    #[test]
    fn bytes_must_be_utf8() {
        assert_eq!(parse_bytes(b"[1]").unwrap(), parse("[1]").unwrap());
        let error = parse_bytes(b"[\n\"ok\", \"\xff\"]").unwrap_err();
        assert_eq!(error.message, "input is not UTF-8");
        assert_eq!((error.line, error.column, error.offset), (2, 8, 9));
        // An encoded surrogate and an overlong form are not UTF-8 either.
        assert!(parse_bytes(b"\"\xed\xa0\x80\"").is_err());
        assert!(parse_bytes(b"\"\xc0\xaf\"").is_err());
    }

    #[test]
    fn lines_are_one_document_each() {
        assert!(parse_lines("").unwrap().is_empty());
        assert!(parse_lines("\n").unwrap().is_empty());
        let values = parse_lines("{\"n\":1}\n[2]\r\n3").unwrap();
        assert_eq!(values.len(), 3);
        assert_eq!(values[0].u64_at("n"), 1);
        assert_eq!(values[1].u64_at("[0]"), 2);
        assert_eq!(parse_lines("1\n2\n").unwrap().len(), 2);
        let error = parse_lines("1\n\n2\n").unwrap_err();
        assert_eq!(error.message, "empty line in newline-delimited JSON");
        assert_eq!((error.line, error.offset), (2, 2));
        let error = parse_lines("1\n2\n\n").unwrap_err();
        assert_eq!((error.line, error.offset), (3, 4));
        let error = parse_lines("{\"a\":1}\n{\"a\":}\n").unwrap_err();
        assert_eq!((error.line, error.column, error.offset), (2, 6, 13));
        assert_eq!(error.message, "expected a value, found '}'");
        // A document may not span lines, and two documents may not share one.
        assert!(parse_lines("[1,\n2]\n").is_err());
        assert!(parse_lines("1 2\n").is_err());
    }

    fn sample() -> Value {
        document(
            r#"{"kind":"flow","flows":[{"id":7,"key":{"port":502,"open":true}},{"id":8,"key":null}],
                "a.b":1,"nested":{"flows":"inner","deep":[{"id":"x"}]},"matrix":[[1,2],[3]]}"#,
        )
    }

    #[test]
    fn paths_reach_members_and_elements() {
        let value = sample();
        assert_eq!(value.get(""), Some(&value));
        assert_eq!(value.str_at("kind"), "flow");
        assert_eq!(value.u64_at("flows[0].id"), 7);
        assert_eq!(value.u64_at("flows[0].key.port"), 502);
        assert!(value.bool_at("flows[0].key.open"));
        assert!(value.at("flows[1].key").is_null());
        assert_eq!(value.array_at("flows").len(), 2);
        assert_eq!(value.u64_at("matrix[1][0]"), 3);
        assert_eq!(value.at("flows[1]").u64_at("id"), 8);
        assert_eq!(value.at("matrix").u64_at("[0][1]"), 2);
        assert!(value.has("flows[1].key"));
        for missing in [
            "nope",
            "flows[2]",
            "flows.id",
            "kind.x",
            "kind[0]",
            "flows[1].key.port",
            "a.b",
        ] {
            assert_eq!(value.get(missing), None, "{missing}");
            assert!(!value.has(missing));
        }
        assert_eq!(value.member("a.b").and_then(Value::as_u64), Some(1));
        assert_eq!(value.member("kind"), Some(&string("flow")));
        assert_eq!(value.at("kind").member("x"), None);
        assert_eq!(value.at("flows[0].key").as_object().unwrap().len(), 2);
        assert_eq!(value.at("kind").kind(), "string");
    }

    #[test]
    fn string_comparisons_read_naturally() {
        let value = sample();
        assert_eq!(value.at("kind"), "flow");
        assert!(*value.at("kind") == "flow");
        assert!(*value.at("kind") != "flows");
        assert!(*value.at("flows[0].id") != "7");
    }

    fn panic_message(action: impl FnOnce() + std::panic::UnwindSafe) -> String {
        let payload = std::panic::catch_unwind(action).expect_err("expected a panic");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|text| text.to_string()))
            .unwrap()
    }

    #[test]
    fn failed_lookups_say_where_and_why() {
        // Runs a lookup that is expected to panic and discards whatever it returns.
        macro_rules! failing {
            ($lookup:expr) => {
                panic_message(|| {
                    let _ = $lookup;
                })
            };
        }
        let message = failing!(sample().at("flows[0].key.host"));
        assert!(
            message.starts_with(
                "no JSON value at \"flows[0].key.host\": flows[0].key has no member \"host\"; \
                 it has [\"port\", \"open\"]\nin {\"kind\":\"flow\","
            ),
            "{message}"
        );
        for (path, reason) in [
            ("flows[2].id", "flows has 2 elements, so no element 2"),
            ("kind.x", "kind is string, not an object with \"x\""),
            ("flows.id", "flows is array, not an object with \"id\""),
            ("nested[0]", "nested is object, not an array with [0]"),
            ("missing", "the document has no member \"missing\"; it has [\"kind\", \"flows\", \"a.b\", \"nested\", \"matrix\"]"),
            ("[0]", "the document is object, not an array with [0]"),
        ] {
            let message = failing!(sample().at(path));
            assert!(message.contains(reason), "{path}: {message}");
        }
        let message = failing!(sample().str_at("flows[0].id"));
        assert_eq!(message, "JSON value at \"flows[0].id\" is not a string: 7");
        let message = failing!(sample().u64_at("kind"));
        assert_eq!(
            message,
            "JSON value at \"kind\" is not an unsigned 64-bit integer: \"flow\""
        );
        assert!(failing!(sample().bool_at("kind")).contains("is not a boolean"));
        assert!(failing!(sample().array_at("kind")).contains("is not an array"));
        assert!(failing!(sample().i64_at("kind")).contains("signed 64-bit"));
        for path in ["a..b", ".a", "a.", "a[", "a[x]", "a[1]b", "a[-1]", "a]"] {
            let message = failing!(sample().get(path));
            assert!(message.contains("JSON path"), "{path}: {message}");
        }
        let message = failing!(document("{\"a\":}"));
        assert!(message.starts_with(
            "invalid JSON: expected a value, found '}' at line 1 column 6 (byte 5)\n{\"a\":}"
        ));
        assert!(failing!(lines("1\n\n")).starts_with("invalid newline-delimited JSON: empty line"));
        assert!(failing!(lines(b"\xff")).contains("input is not UTF-8"));
    }

    #[test]
    fn any_member_and_descendants_match_whole_typed_values() {
        let value = sample();
        assert!(value.any_member("id", &7u64));
        assert!(value.any_member("id", &8i64));
        assert!(value.any_member("id", "x"));
        assert!(value.any_member("open", &true));
        assert!(value.any_member("key", &Value::Null));
        assert!(value.any_member("flows", "inner"));
        // Whole values only: no prefix, no other type, no text inside a string.
        assert!(!value.any_member("port", &50u64));
        assert!(!value.any_member("port", "502"));
        assert!(!value.any_member("id", "7"));
        assert!(!value.any_member("open", &false));
        assert!(!value.any_member("kind", "flo"));
        assert!(!document(r#"{"note":"\"id\":7"}"#).any_member("id", &7u64));

        assert!(value.member_is("kind", "flow"));
        assert!(!value.member_is("kind", "other") && !value.member_is("id", &7u64));
        assert!(!value.at("kind").member_is("kind", "flow"));
        let all = value.descendants();
        assert_eq!(all[0], &value);
        assert_eq!(all[1], "flow");
        assert_eq!(all.len(), 23);
        let both = |v: &Value| v.member_is("port", &502u64) && v.member_is("open", &true);
        assert_eq!(all.iter().filter(|v| both(v)).count(), 1);
        assert_eq!(Value::Null.descendants(), [&Value::Null]);
    }

    #[test]
    fn find_all_and_where_str_search_without_substrings() {
        let value = sample();
        let ids = value.find_all("id");
        assert_eq!(ids, [&number("7"), &number("8"), &string("x")]);
        // A member is found whether it holds a scalar or a container, at any depth.
        assert_eq!(value.find_all("flows").len(), 2);
        assert_eq!(value.find_all("flows")[1], "inner");
        assert_eq!(value.find_all("port"), [&number("502")]);
        // A string value that merely contains the name is not a member.
        assert!(document(r#"{"note":"\"id\":7"}"#).find_all("id").is_empty());
        assert!(value.find_all("absent").is_empty());

        let events = lines("{\"kind\":\"a\",\"n\":1}\n{\"kind\":\"b\"}\n{\"kind\":\"a\",\"n\":2}\n{\"kind\":7}\n[]\n");
        let matched = where_str(&events, "kind", "a");
        assert_eq!(matched.len(), 2);
        assert_eq!(matched[1].u64_at("n"), 2);
        assert!(where_str(&events, "kind", "7").is_empty());
        assert!(where_str(&events, "missing", "a").is_empty());
        assert_eq!(count_members(&events, "kind", "a"), 2);
        assert_eq!(count_members(&events, "kind", &7u64), 1);
        assert_eq!(count_members(&events, "n", &2u64), 1);
        assert_eq!(count_members(&events, "kind", "c"), 0);
        assert_eq!(count_members(std::slice::from_ref(&value), "id", &8u64), 1);
    }

    #[test]
    fn display_round_trips() {
        for text in [
            r#"{"a":[1,-2.5e3,true,false,null,"x"],"":{},"e":[]}"#,
            r#""quote \" slash \\ newline \n tab \t nul \u0000 bell \u0007 é 😀""#,
            "[[[[]]]]",
        ] {
            let value = parse(text).unwrap();
            assert_eq!(parse(&value.to_string()).unwrap(), value, "{text}");
        }
        assert_eq!(
            parse("[ 1 , { \"k\" : \"v\\/\" } ]").unwrap().to_string(),
            r#"[1,{"k":"v/"}]"#
        );
        let long = Value::String("é".repeat(500));
        let shown = excerpt(&long.to_string());
        assert!(shown.ends_with("... (1002 bytes)") && shown.len() < 430);
    }

    #[test]
    fn truthiness_matches_python() {
        let value =
            parse(r#"[null,false,0,0.0,-0,"",[],{},true,1,-1,0.5,"0",[0],{"":null}]"#).unwrap();
        let truthy: Vec<bool> = value
            .as_array()
            .unwrap()
            .iter()
            .map(Value::truthy)
            .collect();
        assert_eq!(truthy[..8], [false; 8]);
        assert_eq!(truthy[8..], [true; 7]);
    }
}
