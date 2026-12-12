//! Passive, cleartext SMTP greeting and status metadata (RFC 5321 §§4.1.1.1,
//! 4.2 and 4.5.3.1). Directions are independent. No envelope or content reader.
use crate::{
    framing::{admit, bad, over_bound, short, Frame, MAX_FRAME},
    ErrorCode, ProbeInput, ProbeResult, ProbeTransport, Result,
};

const LINE_BYTES: usize = 512;
const REPLY_LINES: usize = 32;

pub fn service_port(port: u16) -> bool {
    matches!(port, 25 | 587)
}

fn prefix(bytes: &[u8], token: &[u8]) -> bool {
    let n = bytes.len().min(token.len());
    bytes[..n].eq_ignore_ascii_case(&token[..n])
}

fn hello(bytes: &[u8]) -> bool {
    prefix(bytes, b"EHLO ") || prefix(bytes, b"HELO ")
}

/// A service port selects a possible direction. Only a complete, distinctive
/// opening in that direction supplies a match. A numeric reply alone never does.
pub fn probe(input: &ProbeInput<'_>) -> ProbeResult {
    let b = input.prefix;
    let candidate = match (
        service_port(input.source_port),
        service_port(input.destination_port),
    ) {
        (false, true) => hello(b),
        (true, false) => prefix(b, b"220 ") || prefix(b, b"220-"),
        _ => false,
    };
    if input.transport != ProbeTransport::Tcp || !candidate {
        return ProbeResult::NoMatch;
    }
    match decode(&b[..b.len().min(MAX_FRAME)]) {
        Ok(frame) => ProbeResult::structural("smtp", frame.consumed),
        Err(e) if e.code == ErrorCode::Truncated && b.len() < MAX_FRAME => ProbeResult::NeedMore {
            minimum_total: b.len() + 1,
        },
        _ => ProbeResult::NoMatch,
    }
}

// Limit the search itself. A trailing CR may be the first half of a split CRLF.
fn line(bytes: &[u8]) -> Result<&str> {
    let bytes = &bytes[..bytes.len().min(LINE_BYTES)];
    let end = bytes.windows(2).position(|s| s == b"\r\n");
    let text = match end {
        Some(n) => &bytes[..n],
        None => bytes.strip_suffix(b"\r").unwrap_or(bytes),
    };
    if text.len() > LINE_BYTES - 2 {
        return Err(over_bound("smtp_line", LINE_BYTES));
    }
    if !text.iter().all(|c| matches!(*c, b'\t' | 0x20..=0x7e)) {
        return Err(bad("smtp_line", "invalid text or line ending"));
    }
    if end.is_none() {
        return Err(short("smtp_line", bytes.len() + 1));
    }
    std::str::from_utf8(text).map_err(|_| bad("smtp_line", "invalid text"))
}

fn domain(name: &str) -> bool {
    name.len() <= 255
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn banner(text: &str) -> bool {
    let Some((name, rest)) = text.split_once(' ') else {
        return false;
    };
    domain(name)
        && rest.split_ascii_whitespace().next().is_some_and(|word| {
            word.eq_ignore_ascii_case("SMTP") || word.eq_ignore_ascii_case("ESMTP")
        })
}

fn reply(bytes: &[u8]) -> Result<Frame> {
    let code = std::str::from_utf8(&bytes[..3]).map_err(|_| bad("smtp_reply", "invalid code"))?;
    let mut at = 0;
    for count in 1..=REPLY_LINES {
        let row = line(&bytes[at..])?;
        let suffix = row
            .strip_prefix(code)
            .ok_or_else(|| bad("smtp_reply", "mixed reply codes"))?;
        let more = suffix.starts_with('-');
        if !(more || suffix.is_empty() || (suffix.starts_with(' ') && suffix.len() > 1)) {
            return Err(bad("smtp_reply", "invalid separator or empty text"));
        }
        if count == 1 && code == "220" && !banner(suffix.get(1..).unwrap_or_default()) {
            return Err(bad("smtp_greeting", "missing domain or SMTP marker"));
        }
        at += row.len() + 2;
        if !more {
            return Ok(Frame::new(at)
                .text("reply_code", code, 0, 3)
                .text("reply_class", &code[..1], 0, 1)
                .num("reply_line_count", count as u64, 0, at));
        }
    }
    Err(over_bound("smtp_reply_lines", REPLY_LINES))
}

/// Decode a single independently delimited observation. Only the stream
/// adapter may decide whether it follows another observation in this direction.
pub fn decode(bytes: &[u8]) -> Result<Frame> {
    admit(bytes)?;
    let mut frame = if hello(bytes) {
        let row = line(bytes)?;
        let Some((command, name)) = row.split_once(' ') else {
            return Err(bad("smtp_hello", "missing domain"));
        };
        if !domain(name) {
            return Err(bad("smtp_hello", "unsupported domain"));
        }
        Frame::new(row.len() + 2).text("command", command.to_ascii_uppercase(), 0, 4)
    } else {
        // Refuse unsupported prefixes before looking for a line boundary.
        if ![
            b"220", b"221", b"250", b"421", b"500", b"501", b"502", b"503", b"504", b"550", b"554",
        ]
        .into_iter()
        .any(|code| prefix(bytes, code))
        {
            return Err(bad("smtp_profile", "outside the cleartext subset"));
        }
        if bytes.len() < 3 {
            return Err(short("smtp_reply", 3));
        }
        reply(bytes)?
    };
    frame.issues.push("smtp_arguments_and_reply_text_opaque");
    Ok(frame)
}

#[derive(Default)]
enum Phase {
    #[default]
    Opening,
    Client,
    Server,
    Opaque,
}

/// One SYN-anchored, contiguous direction. A failed framing attempt ends the
/// subset permanently except when the caller can supply a longer prefix.
#[derive(Default)]
pub struct Direction(Phase);

impl Direction {
    pub fn decode(&mut self, bytes: &[u8]) -> Result<Frame> {
        admit(bytes)?;
        let client = hello(bytes);
        let greeting = prefix(bytes, b"220");
        let valid = match self.0 {
            Phase::Opening => client || greeting,
            Phase::Client => client,
            Phase::Server => !client && !bytes.starts_with(b"220"),
            Phase::Opaque => false,
        };
        if !valid {
            self.0 = Phase::Opaque;
            return Err(bad(
                "smtp_direction",
                "outside this direction's cleartext subset",
            ));
        }
        let frame = match decode(bytes) {
            Ok(frame) => frame,
            Err(e) => {
                if e.code != ErrorCode::Truncated {
                    self.0 = Phase::Opaque;
                }
                return Err(e);
            }
        };
        self.0 = if client {
            Phase::Client
        } else if bytes.starts_with(b"221") || bytes.starts_with(b"421") {
            Phase::Opaque
        } else {
            Phase::Server
        };
        Ok(frame)
    }
}
