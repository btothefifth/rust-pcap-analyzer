//! HTTP/1 message boundaries from a known starting byte (RFC 9112 §§2–7).
//! Body bytes remain opaque. No search for the next start line on failure.
mod chunked;
mod header;
mod report;

use crate::{framing::bad, ProbeInput, ProbeResult, ProbeStrength, ProbeTransport, Result};
pub use chunked::Chunks;
pub use header::{header, Header, StartLine};

/// Request context for a response. Never infer this from the status code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseTo {
    Unknown,
    Head,
    Connect,
    Other,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Body {
    None,
    Fixed(usize),
    Chunked(Chunks),
    Ambiguous,
    MissingMethod,
    CloseDelimited,
    Incomplete,
}

#[derive(Debug)]
pub struct Message<'a> {
    header: Header<'a>,
    body: Body,
    terminal: bool,
}

impl<'a> Message<'a> {
    pub fn header(&self) -> &Header<'a> {
        &self.header
    }
    pub fn body(&self) -> Body {
        self.body
    }
    /// A partial observation covers the header alone.
    pub fn wire_size(&self) -> usize {
        self.header.size
            + match self.body {
                Body::Fixed(n) => n,
                Body::Chunked(c) => c.wire_size,
                _ => 0,
            }
    }
    /// Issue to report if this is the final extent available for the message.
    pub fn issue(&self) -> Option<&'static str> {
        match self.body {
            Body::Ambiguous => Some("ambiguous_http_message_framing"),
            Body::MissingMethod => Some("http_response_method_unknown"),
            Body::CloseDelimited => Some("http_close_delimiter_unverified"),
            Body::Incomplete => Some("incomplete_http_body_at_gap_or_window_end"),
            _ => None,
        }
    }
    /// A terminal observation allows no further HTTP interpretation in this run.
    pub fn terminal(&self) -> bool {
        self.terminal || self.issue().is_some()
    }
}

/// Parse exactly the first observation. Ok(None) awaits a header, while
/// Body::Incomplete awaits more bytes following an already validated header.
pub fn frame(b: &[u8], context: ResponseTo) -> Result<Option<Message<'_>>> {
    let Some(header) = header(b)? else {
        return Ok(None);
    };
    let mut terminal = header.stop;
    let body = if header.ambiguous {
        Body::Ambiguous
    } else if let StartLine::Status { status, .. } = header.start {
        let success = (200..300).contains(&status);
        if status < 200
            || matches!(status, 204 | 304)
            || context == ResponseTo::Head
            || (context == ResponseTo::Connect && success)
        {
            // 204 also ends the headers of a possible successful CONNECT.
            terminal |= status == 101
                || (success && matches!(context, ResponseTo::Connect | ResponseTo::Unknown));
            Body::None
        } else if context == ResponseTo::Unknown && (success || header.length != Some(0)) {
            Body::MissingMethod
        } else {
            body(&header, &b[header.size..])?
        }
    } else {
        body(&header, &b[header.size..])?
    };
    Ok(Some(Message {
        header,
        body,
        terminal,
    }))
}

fn body(header: &Header<'_>, tail: &[u8]) -> Result<Body> {
    if header.chunked {
        return Ok(chunked::read(tail)?.map_or(Body::Incomplete, Body::Chunked));
    }
    if let Some(n) = header.length {
        let len = usize::try_from(n).map_err(|_| bad("http", "Content-Length overflow"))?;
        return Ok(if tail.len() < len {
            Body::Incomplete
        } else {
            Body::Fixed(len)
        });
    }
    Ok(if header.response() {
        Body::CloseDelimited
    } else {
        Body::None
    })
}

fn matched(examined_bytes: usize) -> ProbeResult {
    ProbeResult::Match {
        protocol: "http1",
        strength: ProbeStrength::HeaderStructure,
        examined_bytes,
        reason: "bounded_structural_candidate_not_authenticated_identity",
    }
}

/// An HTTP/1 status line, or a request line that ends in an HTTP/1 version: a
/// SIP request (`OPTIONS sip:x SIP/2.0`) shares the method but not the version.
pub fn probe(input: &ProbeInput<'_>) -> ProbeResult {
    if input.transport != ProbeTransport::Tcp {
        return ProbeResult::NoMatch;
    }
    let b = input.prefix;
    const METHODS: [&[u8]; 9] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"CONNECT ",
        b"TRACE ",
        b"PATCH ",
    ];
    if b.len() < 8 {
        return ProbeResult::NeedMore { minimum_total: 8 };
    }
    if b.starts_with(b"HTTP/1.") {
        if b.len() < 9 {
            return ProbeResult::NeedMore { minimum_total: 9 };
        }
        return if b.starts_with(b"HTTP/1.0 ") || b.starts_with(b"HTTP/1.1 ") {
            matched(9)
        } else {
            ProbeResult::NoMatch
        };
    }
    if !METHODS.iter().any(|m| b.starts_with(m)) {
        return ProbeResult::NoMatch;
    }
    // The request line is printable up to its CRLF.
    let Some(end) = b
        .iter()
        .position(|&c| c == b'\r' || !(c == b' ' || c.is_ascii_graphic()))
    else {
        return ProbeResult::NeedMore {
            minimum_total: b.len() + 1,
        };
    };
    if b[end] != b'\r' {
        return ProbeResult::NoMatch;
    }
    if b.len() < end + 2 {
        return ProbeResult::NeedMore {
            minimum_total: end + 2,
        };
    }
    let line = &b[..end];
    if b[end + 1] == b'\n' && (line.ends_with(b" HTTP/1.0") || line.ends_with(b" HTTP/1.1")) {
        matched(end + 2)
    } else {
        ProbeResult::NoMatch
    }
}
