//! SIP/2.0 framing and selected header observations (RFC 3261 §§7, 18.3, 25).
//! No request matching, dialog state, identity or payload interpretation.
use super::line;
use crate::{
    framing::{admit, bad, need, over_bound, Frame, MAX_FRAME},
    sha256, ErrorCode, ProbeInput, ProbeResult, ProbeTransport, Result,
};

const HEADER_BYTES: usize = 16_384;
const HEADER_ROWS: usize = 128;
const VERSION: &str = "SIP/2.0";
const METHODS: [&str; 14] = [
    "INVITE",
    "ACK",
    "OPTIONS",
    "BYE",
    "CANCEL",
    "REGISTER",
    "PRACK",
    "SUBSCRIBE",
    "NOTIFY",
    "PUBLISH",
    "INFO",
    "REFER",
    "MESSAGE",
    "UPDATE",
];

/// Decode one stream message. Content-Length is mandatory, even for an empty body.
pub fn sip(b: &[u8]) -> Result<Frame> {
    decode(b, ProbeTransport::Tcp)
}

/// Decode one UDP message. The caller retains any bytes after an explicit body.
pub fn sip_datagram(b: &[u8]) -> Result<Frame> {
    decode(b, ProbeTransport::Udp)
}

fn decode(b: &[u8], transport: ProbeTransport) -> Result<Frame> {
    admit(b)?;
    let prefix = &b[..b.len().min(HEADER_BYTES)];
    let at = message_start(prefix, transport);
    let (start, first_end) = start_line(prefix, at)?;
    let head = headers(prefix, start, first_end, transport)?;
    let length = head.length.map_or(b.len() - head.end, |(n, _)| n);
    let total = head.end + length;
    need(b, total, "sip_body")?;
    let frame = match start {
        Start::Request(method) => Frame::new(total).text("method", method, at, at + method.len()),
        Start::Response(code) => Frame::new(total).text("status", code, at + 8, at + 11),
    };
    let mut frame = frame
        .num("header_count", head.rows as u64, first_end, head.end)
        .num("body_length", length as u64, head.end, total);
    if at != 0 {
        frame = frame.num("leading_crlf_count", (at / 2) as u64, 0, at);
    }
    if let Some((n, digits)) = head.length {
        frame = frame.num("content_length", n as u64, digits.at, digits.end());
    }
    if head.repeated_length {
        frame.issues.push("sip_repeated_content_length");
    }
    if let Some((n, digits, method)) = head.cseq {
        frame = frame
            .num("cseq_number", n as u64, digits.at, digits.end())
            .text("cseq_method", method.raw, method.at, method.end());
    }
    if let Some(id) = head.call_id {
        frame = frame.text(
            "call_id_sha256",
            sha256::hex(&sha256::digest(id.raw.as_bytes())),
            id.at,
            id.end(),
        );
    }
    if let Some(via) = head.via {
        frame = frame.text(
            "via_transport",
            via.raw.to_ascii_uppercase(),
            via.at,
            via.end(),
        );
    }
    if head.cseq.is_some() || head.call_id.is_some() {
        frame.support = "implemented-partial";
    }
    frame.issues.push("body_and_authorization_headers_opaque");
    Ok(frame)
}

fn message_start(b: &[u8], transport: ProbeTransport) -> usize {
    if transport != ProbeTransport::Tcp {
        return 0;
    }
    b.chunks_exact(2)
        .take_while(|pair| *pair == b"\r\n")
        .count()
        * 2
}

/// A complete supported start line. No port is required or sufficient.
pub fn sip_signature(b: &[u8]) -> bool {
    let b = &b[..b.len().min(HEADER_BYTES)];
    let at = message_start(b, ProbeTransport::Tcp);
    candidate(&b[at..]) && start_line(b, at).is_ok()
}

/// A probe may end inside a long header or body. Validate all complete header
/// rows in the prefix; only the decoder can establish the final body extent.
pub fn sip_probe(input: &ProbeInput<'_>) -> ProbeResult {
    let b = &input.prefix[..input.prefix.len().min(HEADER_BYTES)];
    let at = message_start(b, input.transport);
    if input.transport == ProbeTransport::Tcp && &b[at..] == b"\r" && b.len() < HEADER_BYTES {
        return ProbeResult::NeedMore {
            minimum_total: b.len() + 1,
        };
    }
    if !candidate(&b[at..]) {
        return ProbeResult::NoMatch;
    }
    let (start, first_end) = match start_line(b, at) {
        Ok(line) => line,
        Err(e) if e.code == ErrorCode::Truncated => {
            return ProbeResult::NeedMore {
                minimum_total: b.len() + 1,
            };
        }
        Err(_) => return ProbeResult::NoMatch,
    };
    match headers(b, start, first_end, input.transport) {
        Ok(h) => ProbeResult::structural("sip", h.end),
        Err(e) if e.code == ErrorCode::Truncated => ProbeResult::structural("sip", b.len()),
        Err(_) => ProbeResult::NoMatch,
    }
}

fn read_line(b: &[u8], at: usize) -> Result<(&str, usize)> {
    let (raw, len) = match line(&b[at..]) {
        Err(e) if e.code == ErrorCode::Truncated && b.len() == HEADER_BYTES => {
            return Err(over_bound("sip_headers", HEADER_BYTES));
        }
        result => result?,
    };
    let text = std::str::from_utf8(raw).map_err(|_| bad("sip_line", "invalid text"))?;
    Ok((text, at + len))
}

#[derive(Clone, Copy)]
enum Start<'a> {
    Request(&'a str),
    Response(&'a str),
}

// Rule out unrelated binary datagrams without allocating an error or scanning for CRLF.
fn candidate(b: &[u8]) -> bool {
    let begins = |word: &str| {
        let n = word.len().min(b.len());
        b[..n].eq_ignore_ascii_case(&word.as_bytes()[..n])
            && b.get(word.len()).is_none_or(|byte| *byte == b' ')
    };
    begins(VERSION) || METHODS.iter().any(|m| begins(m))
}

fn start_line(b: &[u8], at: usize) -> Result<(Start<'_>, usize)> {
    let (line, end) = read_line(b, at)?;
    let invalid = || bad("sip_line", "invalid start line");
    let (first, tail) = line.split_once(' ').ok_or_else(invalid)?;
    let (second, third) = tail.split_once(' ').ok_or_else(invalid)?;
    if first.eq_ignore_ascii_case(VERSION) {
        if second.len() != 3
            || !matches!(second.as_bytes()[0], b'1'..=b'6')
            || !second.bytes().all(|c| c.is_ascii_digit())
        {
            return Err(bad("sip_status", "expected a status in 100..699"));
        }
        return Ok((Start::Response(second), end));
    }
    if !METHODS.contains(&first) || !third.eq_ignore_ascii_case(VERSION) {
        return Err(bad("sip_method", "unknown method or version"));
    }
    let (scheme, target) = second.split_once(':').ok_or_else(invalid)?;
    if !scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        || !scheme
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c))
        || target.is_empty()
        || target.contains(['\t', '<', '>'])
    {
        return Err(invalid());
    }
    Ok((Start::Request(first), end))
}

#[derive(Clone, Copy)]
struct Value<'a> {
    raw: &'a str,
    at: usize,
}

impl Value<'_> {
    fn end(self) -> usize {
        self.at + self.raw.len()
    }

    fn cseq(self, start: Start<'_>) -> Result<(usize, Self, Self)> {
        let invalid = || bad("sip_cseq", "invalid sequence number or method");
        let (digits, tail) = self.raw.split_once([' ', '\t']).ok_or_else(invalid)?;
        let method = tail.trim_ascii_start();
        let number = decimal(digits, i32::MAX as usize, "sip_cseq")?;
        if !METHODS.contains(&method) || matches!(start, Start::Request(m) if m != method) {
            return Err(invalid());
        }
        Ok((
            number,
            Self {
                raw: digits,
                at: self.at,
            },
            Self {
                raw: method,
                at: self.end() - method.len(),
            },
        ))
    }

    fn top_transport(self) -> Result<Self> {
        let invalid = || bad("sip_via", "invalid top Via or unsupported transport");
        let (protocol, tail) = self.raw.split_once('/').ok_or_else(invalid)?;
        let (version, tail) = tail.split_once('/').ok_or_else(invalid)?;
        let tail = tail.trim_ascii_start();
        let (transport, rest) = tail.split_once([' ', '\t']).ok_or_else(invalid)?;
        let peer = rest.trim_ascii_start();
        if !protocol.trim_ascii_end().eq_ignore_ascii_case("SIP")
            || version.trim_ascii() != "2.0"
            || !["UDP", "TCP", "TLS", "SCTP"]
                .iter()
                .any(|t| transport.eq_ignore_ascii_case(t))
            || !peer
                .as_bytes()
                .first()
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'[')
        {
            return Err(invalid());
        }
        Ok(Self {
            raw: transport,
            at: self.end() - tail.len(),
        })
    }
}

fn token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"-.!%*_+\x60'~".contains(&c)
}

fn call_id(text: &str) -> bool {
    let word = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|c| token(c) || b"()<>:\\\"/[]?{}".contains(&c))
    };
    match text.split_once('@') {
        Some((local, host)) => word(local) && word(host),
        None => word(text),
    }
}

fn decimal(text: &str, max: usize, field: &'static str) -> Result<usize> {
    if text.is_empty() || !text.bytes().all(|c| c.is_ascii_digit()) {
        return Err(bad(field, "expected decimal digits"));
    }
    text.parse::<usize>()
        .ok()
        .filter(|n| *n <= max)
        .ok_or_else(|| over_bound(field, max))
}

#[derive(Default)]
struct Headers<'a> {
    end: usize,
    rows: usize,
    length: Option<(usize, Value<'a>)>,
    repeated_length: bool,
    cseq: Option<(usize, Value<'a>, Value<'a>)>,
    call_id: Option<Value<'a>>,
    via: Option<Value<'a>>,
}

fn headers<'a>(
    b: &'a [u8],
    start: Start<'_>,
    mut at: usize,
    transport: ProbeTransport,
) -> Result<Headers<'a>> {
    let mut h = Headers::default();
    loop {
        let (row, next) = read_line(b, at)?;
        at = next;
        if row.is_empty() {
            break;
        }
        h.rows += 1;
        if h.rows > HEADER_ROWS {
            return Err(over_bound("sip_headers", HEADER_ROWS));
        }
        if row.starts_with([' ', '\t']) {
            return Err(bad(
                "sip_folding",
                "folded headers outside supported subset",
            ));
        }
        let (name, value) = row
            .split_once(':')
            .ok_or_else(|| bad("sip_header", "missing colon"))?;
        let name = name.trim_ascii_end();
        if name.is_empty() || !name.bytes().all(token) {
            return Err(bad("sip_header", "invalid header name"));
        }
        // The common line reader has already rejected controls except HTAB.
        let tail = value.trim_ascii_start();
        let v = Value {
            raw: tail.trim_ascii_end(),
            at: next - 2 - tail.len(),
        };
        let is = |key: &str| name.eq_ignore_ascii_case(key);
        if is("Content-Length") || is("l") {
            let number = decimal(v.raw, MAX_FRAME, "sip_length")?;
            if let Some((old, _)) = h.length {
                if old != number {
                    return Err(bad("sip_length", "conflicting Content-Length values"));
                }
                h.repeated_length = true;
            } else {
                h.length = Some((number, v));
            }
        } else if is("CSeq") {
            if h.cseq.is_some() {
                return Err(bad("sip_cseq", "duplicate CSeq"));
            }
            h.cseq = Some(v.cseq(start)?);
        } else if is("Call-ID") || is("i") {
            if h.call_id.is_some() || !call_id(v.raw) {
                return Err(bad("sip_call_id", "invalid or duplicate Call-ID"));
            }
            h.call_id = Some(v);
        } else if (is("Via") || is("v")) && h.via.is_none() {
            h.via = Some(v.top_transport()?);
        }
    }
    if let Some((length, _)) = h.length {
        if length > MAX_FRAME - at {
            return Err(over_bound("protocol_frame", MAX_FRAME));
        }
    } else if transport == ProbeTransport::Tcp {
        return Err(bad(
            "sip_length",
            "Content-Length required by this stream subset",
        ));
    }
    h.end = at;
    Ok(h)
}
