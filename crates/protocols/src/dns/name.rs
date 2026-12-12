//! RFC 1035 §§2.3.4, 4.1.4. Offsets always refer to the start of the ID.
use crate::framing::{bad, over_bound};
use crate::Result;
use std::{fmt::Write, ops::Range};

const MAX_STEPS: usize = 128;
const POINTER_SPACE: usize = 1 << 14;
// Each followed pointer also creates one reported suffix range. Bound the
// total expansion even when many short names reuse a long pointer chain.
const MAX_POINTER_FOLLOWS: usize = 4096;

/// A lossless presentation name (decimal escapes) and its wire pieces.
/// The first range is the actual field. Each following range is reached by
/// the preceding piece's compression pointer, in expansion order.
#[derive(Debug)]
pub struct Name {
    text: String,
    ranges: Vec<Range<usize>>,
}
impl Name {
    pub fn text(&self) -> &str {
        &self.text
    }
    pub fn ranges(&self) -> &[Range<usize>] {
        &self.ranges
    }
    pub(super) fn wire(&self) -> &Range<usize> {
        &self.ranges[0]
    }
}

/// A standalone name has no section context to verify prior label boundaries.
/// Decode a complete message with [super::decode] for that additional check.
pub fn decode_name(bytes: &[u8], start: usize) -> Result<(String, usize)> {
    let mut boundaries = Boundaries::new();
    boundaries.seen.fill(u64::MAX);
    let name = boundaries.read(bytes, start)?;
    let next = name.wire().end;
    Ok((name.text, next))
}

/// A bit for every possible compression target, independent of packet size.
/// Opaque RDATA and bytes inside labels never become compression targets.
pub(super) struct Boundaries {
    seen: [u64; POINTER_SPACE / 64],
    remaining: usize,
}

impl Boundaries {
    pub(super) fn new() -> Self {
        Self {
            seen: [0; POINTER_SPACE / 64],
            remaining: MAX_POINTER_FOLLOWS,
        }
    }

    /// To constrain a name in RDATA, pass the message prefix ending at the
    /// RDLENGTH boundary. Earlier suffixes remain addressable in that prefix.
    pub(super) fn read(&mut self, mut bytes: &[u8], start: usize) -> Result<Name> {
        let mut text = String::new();
        let mut ranges = Vec::new();
        let mut expanded = 1; // root label
        let mut piece = start;
        let mut p = start;
        for _ in 0..MAX_STEPS {
            let Some(&n) = bytes.get(p) else {
                return Err(bad("dns_name", "missing label length"));
            };
            if p < POINTER_SPACE {
                self.seen[p / 64] |= 1 << (p % 64);
            }
            if n & 0xc0 == 0xc0 {
                let low = *bytes
                    .get(p + 1)
                    .ok_or_else(|| bad("dns_pointer", "short pointer"))?;
                let target = (usize::from(n & 63) << 8) | usize::from(low);
                if target >= piece || self.seen[target / 64] & (1 << (target % 64)) == 0 {
                    return Err(bad("dns_pointer", "target is not a prior name boundary"));
                }
                self.remaining = self
                    .remaining
                    .checked_sub(1)
                    .ok_or_else(|| over_bound("dns_pointer_follows", MAX_POINTER_FOLLOWS))?;
                ranges.push(piece..p + 2);
                // The next piece must be wholly before this one. This excludes
                // a loop through literal labels as well as pointer-only loops.
                bytes = &bytes[..piece];
                piece = target;
                p = target;
                continue;
            }
            if n & 0xc0 != 0 {
                return Err(bad("dns_name", "unsupported extended label type"));
            }
            p += 1;
            if n == 0 {
                ranges.push(piece..p);
                if text.is_empty() {
                    text.push('.');
                }
                return Ok(Name { text, ranges });
            }
            let n = usize::from(n);
            expanded += n + 1;
            if expanded > 255 {
                return Err(bad("dns_name", "expanded name exceeds 255 octets"));
            }
            let label = bytes
                .get(p..p + n)
                .ok_or_else(|| bad("dns_label", "short label"))?;
            if !text.is_empty() {
                text.push('.');
            }
            for &x in label {
                if x.is_ascii_alphanumeric() || [b'-', b'_'].contains(&x) {
                    text.push(char::from(x));
                } else {
                    let _ = write!(&mut text, "\\{x:03}");
                }
            }
            p += n;
        }
        Err(over_bound("dns_name_steps", MAX_STEPS))
    }
}
