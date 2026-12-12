//! RFC 9112 §7.1. Count octets without materializing the chunk contents.
use super::header::{field, token, valid_text, FIELDS, HEADER_BYTES};
use crate::{
    framing::{bad, over_bound},
    Result,
};

const CHUNKS: usize = 4096;
const SIZE_LINE: usize = 8192;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Chunks {
    /// All bytes after the header, including the final empty line.
    pub wire_size: usize,
    /// Sum of the nonzero chunk sizes before any other transfer decoding.
    pub data_size: usize,
    pub count: usize,
    /// Relative to the start of the chunked body, immediately after the zero line.
    pub trailers_start: usize,
    pub trailer_count: usize,
}

fn line<'a>(b: &'a [u8], limit: usize, name: &'static str) -> Result<Option<&'a [u8]>> {
    let prefix = &b[..b.len().min(limit)];
    if let Some(n) = prefix.windows(2).position(|w| w == b"\r\n") {
        return Ok(Some(&prefix[..n]));
    }
    if b.len() >= limit {
        return Err(over_bound(name, limit));
    }
    Ok(None)
}

fn ows(b: &[u8]) -> &[u8] {
    &b[b.iter().take_while(|c| matches!(c, b' ' | b'\t')).count()..]
}

fn take_token(b: &[u8]) -> Result<&[u8]> {
    let n = b.iter().take_while(|&&c| token(c)).count();
    if n == 0 {
        return Err(bad("http_chunk_extension", "missing token"));
    }
    Ok(&b[n..])
}

fn quoted(mut b: &[u8]) -> Result<&[u8]> {
    while let Some((&first, rest)) = b.split_first() {
        match first {
            b'"' => return Ok(rest),
            b'\\' if !rest.is_empty() => b = &rest[1..],
            _ => b = rest,
        }
    }
    Err(bad("http_chunk_extension", "unterminated quoted string"))
}

fn size(line: &[u8]) -> Result<usize> {
    let n = line.iter().take_while(|c| c.is_ascii_hexdigit()).count();
    if n == 0 || !valid_text(line) {
        return Err(bad("http_chunk_size", "invalid size line"));
    }
    let size = std::str::from_utf8(&line[..n])
        .ok()
        .and_then(|s| usize::from_str_radix(s, 16).ok())
        .ok_or_else(|| bad("http_chunk_size", "chunk size overflow"))?;
    let mut b = &line[n..];
    while !b.is_empty() {
        b = ows(b)
            .strip_prefix(b";")
            .ok_or_else(|| bad("http_chunk_extension", "expected extension"))?;
        b = take_token(ows(b))?;
        if let Some(value) = ows(b).strip_prefix(b"=") {
            let value = ows(value);
            b = if let Some(rest) = value.strip_prefix(b"\"") {
                quoted(rest)?
            } else {
                take_token(value)?
            };
        }
    }
    Ok(size)
}

fn trailers(b: &[u8], mut result: Chunks) -> Result<Option<Chunks>> {
    let mut used = 0;
    loop {
        let Some(raw) = line(&b[used..], HEADER_BYTES - used, "http_trailers")? else {
            return Ok(None);
        };
        used += raw.len() + 2;
        if raw.is_empty() {
            result.wire_size += used;
            return Ok(Some(result));
        }
        result.trailer_count += 1;
        if result.trailer_count > FIELDS {
            return Err(over_bound("http_trailer_fields", FIELDS));
        }
        let (name, _) = field(raw)?;
        if matches!(
            name.as_str(),
            "content-length"
                | "transfer-encoding"
                | "host"
                | "connection"
                | "upgrade"
                | "trailer"
                | "te"
        ) {
            return Err(bad("http_trailers", "framing or routing field in trailer"));
        }
    }
}

pub(super) fn read(b: &[u8]) -> Result<Option<Chunks>> {
    let mut result = Chunks {
        wire_size: 0,
        data_size: 0,
        count: 0,
        trailers_start: 0,
        trailer_count: 0,
    };
    let mut line_bytes = 0;
    loop {
        let Some(raw) = line(&b[result.wire_size..], SIZE_LINE, "http_chunk_line")? else {
            return Ok(None);
        };
        line_bytes += raw.len() + 2;
        if line_bytes > HEADER_BYTES {
            return Err(over_bound("http_chunk_lines", HEADER_BYTES));
        }
        let n = size(raw)?;
        result.wire_size += raw.len() + 2;
        if n == 0 {
            result.trailers_start = result.wire_size;
            return trailers(&b[result.wire_size..], result);
        }
        result.count += 1;
        if result.count > CHUNKS {
            return Err(over_bound("http_chunks", CHUNKS));
        }
        let end = result
            .wire_size
            .checked_add(n)
            .ok_or_else(|| bad("http_chunk_size", "chunk end overflow"))?;
        let Some(rest) = b.get(end..) else {
            return Ok(None);
        };
        if !rest.starts_with(b"\r\n") {
            if b"\r\n".starts_with(rest) {
                return Ok(None);
            }
            return Err(bad("http_chunk_data", "missing data terminator"));
        }
        result.data_size += n;
        result.wire_size = end + 2;
    }
}
