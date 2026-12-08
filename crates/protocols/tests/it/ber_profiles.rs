//! The one BER reader keeps both former readers' observable behaviour.
//!
//! `old` holds the two readers it replaced, verbatim apart from names and one
//! deliberate change: the framing subset's tree and length bounds report a
//! framing finding (`framing::over_bound`), as every framer's fixed bounds do.
//! The readers are the framing subset (`framing::ber`) and the depth reader
//! (`ber::parse`). Every
//! input below must give the same elements, or the same error code, offset,
//! field and detail, from the old reader and the matching profile.
use pcap_evidence_core::{Error, Result};
use pcap_evidence_protocols::ber::{self, Element};
use pcap_evidence_protocols::depth::Limits;

#[allow(dead_code)]
mod old {
    use pcap_evidence_core::{Error, ErrorCode, Result};
    use pcap_evidence_protocols::depth::model::{bad as depth_bad, uint, Limits};
    use pcap_evidence_protocols::framing::{bad, over_bound, short, MAX_FRAME};
    use std::ops::Range;

    #[derive(Debug)]
    pub(super) struct BerElement {
        pub tag: u8,
        pub start: usize,
        pub value_start: usize,
        pub end: usize,
        pub children: Vec<BerElement>,
    }
    /// Definite-length BER subset. Indefinite encoding is UNSUPPORTED, not malformed.
    /// Constructed data is walked with independent depth/node/work limits.
    pub(super) fn ber(b: &[u8]) -> Result<BerElement> {
        if b.len() > MAX_FRAME {
            return Err(Error::limit("ber_input"));
        }
        fn element(
            b: &[u8],
            start: usize,
            limit: usize,
            depth: usize,
            nodes: &mut usize,
        ) -> Result<BerElement> {
            if depth > 16 || *nodes >= 1024 {
                return Err(over_bound("ber_tree", 1024));
            }
            *nodes += 1;
            if start.checked_add(2).is_none_or(|n| n > limit) {
                return Err(short("ber_header", start + 2));
            }
            let tag = b[start];
            if tag & 31 == 31 {
                return Err(Error::new(
                    ErrorCode::UnsupportedTransport,
                    start as u64,
                    "ber_tag",
                    "high-tag-number BER is outside this subset",
                ));
            }
            let len = b[start + 1];
            let mut p = start + 2;
            if len == 0x80 {
                return Err(Error::new(
                    ErrorCode::UnsupportedTransport,
                    start as u64,
                    "ber_length",
                    "indefinite BER not implemented",
                ));
            }
            let n = if len & 0x80 == 0 {
                usize::from(len)
            } else {
                let width = usize::from(len & 0x7f);
                if width == 0 || width > 4 {
                    return Err(bad("ber_length", "invalid or excessive length width"));
                }
                if p + width > limit {
                    return Err(short("ber_length", p + width));
                }
                let mut value = 0usize;
                for &v in &b[p..p + width] {
                    value = value
                        .checked_mul(256)
                        .and_then(|x| x.checked_add(v as usize))
                        .ok_or_else(|| over_bound("ber_length", MAX_FRAME))?;
                }
                p += width;
                value
            };
            let end = p
                .checked_add(n)
                .ok_or_else(|| over_bound("ber_length", MAX_FRAME))?;
            if end > limit {
                return Err(short("ber_value", end));
            }
            let mut children = Vec::new();
            if tag & 0x20 != 0 {
                let mut at = p;
                while at < end {
                    let c = element(b, at, end, depth + 1, nodes)?;
                    at = c.end;
                    children.push(c);
                }
            }
            Ok(BerElement {
                tag,
                start,
                value_start: p,
                end,
                children,
            })
        }
        let mut nodes = 0;
        element(b, 0, b.len(), 0, &mut nodes)
    }
    pub(super) fn ber_uint(b: &[u8], e: &BerElement) -> Result<u64> {
        let x = &b[e.value_start..e.end];
        if x.is_empty() || x.len() > 8 || x[0] & 0x80 != 0 {
            return Err(bad(
                "ber_integer",
                "unsupported negative or oversized integer",
            ));
        }
        Ok(x.iter().fold(0u64, |a, v| (a << 8) | u64::from(*v)))
    }

    #[derive(Debug)]
    pub(super) struct OldElement {
        pub class: u8,
        pub tag: u32,
        pub constructed: bool,
        pub header: Range<usize>,
        pub content: Range<usize>,
        pub end: usize,
        pub indefinite: bool,
        pub children: Vec<OldElement>,
    }
    fn bad3(field: &'static str, offset: usize, detail: &'static str) -> Error {
        depth_bad(field, offset, detail)
    }
    pub(super) fn parse(b: &[u8], limits: &Limits) -> Result<Vec<OldElement>> {
        limits.validate()?;
        if b.len() > limits.input_bytes {
            return Err(Error::limit("ber_input"));
        }
        let mut out = Vec::new();
        let (mut at, mut count) = (0, 0);
        while at < b.len() {
            let e = one(b, at, b.len(), 0, &mut count, limits)?;
            at = e.end;
            out.push(e);
        }
        Ok(out)
    }
    fn one(
        b: &[u8],
        start: usize,
        ceiling: usize,
        depth: usize,
        count: &mut usize,
        l: &Limits,
    ) -> Result<OldElement> {
        if depth >= l.depth || *count >= l.elements {
            return Err(Error::limit("ber_structure"));
        }
        *count += 1;
        if start >= ceiling {
            return Err(bad3("ber", start, "missing tag"));
        }
        let first = b[start];
        let mut at = start + 1;
        let mut tag = u32::from(first & 31);
        if tag == 31 {
            tag = 0;
            let mut n = 0;
            loop {
                if at >= ceiling {
                    return Err(bad3("ber_tag", at, "unterminated high tag"));
                }
                let v = b[at];
                at += 1;
                n += 1;
                if n == 1 && v & 127 == 0 {
                    return Err(bad3("ber_tag", at - 1, "nonminimal high tag"));
                }
                if n > 5 || tag > u32::MAX >> 7 {
                    return Err(Error::limit("ber_tag"));
                }
                tag = (tag << 7) | u32::from(v & 127);
                if v & 128 == 0 {
                    break;
                }
            }
            if tag < 31 {
                return Err(bad3("ber_tag", start, "unnecessary high tag"));
            }
        }
        if at >= ceiling {
            return Err(bad3("ber_length", at, "missing length"));
        }
        let length_byte = b[at];
        at += 1;
        let constructed = first & 32 != 0;
        let class = first >> 6;
        let indefinite = length_byte == 128;
        if class == 0 && tag == 0 {
            return Err(bad3("ber_eoc", start, "EOC outside indefinite terminator"));
        }
        let len = if length_byte < 128 {
            usize::from(length_byte)
        } else if indefinite {
            0
        } else {
            let n = usize::from(length_byte & 127);
            if n == 0 || n > 8 || at.checked_add(n).is_none_or(|x| x > ceiling) {
                return Err(bad3("ber_length", at, "invalid long-form length"));
            }
            let value = usize::try_from(uint(&b[at..at + n], false)?)
                .map_err(|_| Error::limit("ber_length"))?;
            at += n;
            value
        };
        let value_start = at;
        let mut children = Vec::new();
        let content_end;
        let end;
        if indefinite {
            if !constructed {
                return Err(bad3("ber_indefinite", start, "primitive indefinite length"));
            }
            loop {
                if at.checked_add(2).is_none_or(|n| n > ceiling) {
                    return Err(bad3("ber_indefinite", at, "missing EOC"));
                }
                if b[at..at + 2] == [0, 0] {
                    content_end = at;
                    end = at + 2;
                    break;
                }
                let child = one(b, at, ceiling, depth + 1, count, l)?;
                at = child.end;
                children.push(child);
            }
        } else {
            content_end = at
                .checked_add(len)
                .filter(|n| *n <= ceiling)
                .ok_or_else(|| bad3("ber_length", at, "value exceeds parent"))?;
            end = content_end;
            if constructed {
                while at < content_end {
                    let child = one(b, at, content_end, depth + 1, count, l)?;
                    at = child.end;
                    children.push(child);
                }
            }
        }
        Ok(OldElement {
            class,
            tag,
            constructed,
            header: start..value_start,
            content: value_start..content_end,
            end,
            indefinite,
            children,
        })
    }
}

fn same_error(old: &Error, new: &Error) -> bool {
    old.code == new.code
        && old.offset == new.offset
        && old.field == new.field
        && old.detail == new.detail
}
fn same_envelope(old: &old::BerElement, new: &Element) -> bool {
    old.tag == new.identifier
        && old.start == new.header.start
        && old.value_start == new.content.start
        && old.end == new.end
        && new.content.end == new.end
        && old.children.len() == new.children.len()
        && old
            .children
            .iter()
            .zip(&new.children)
            .all(|(a, b)| same_envelope(a, b))
}
fn same_element(old: &old::OldElement, new: &Element) -> bool {
    old.class == new.class
        && old.tag == new.tag
        && old.constructed == new.constructed
        && old.header == new.header
        && old.content == new.content
        && old.end == new.end
        && old.indefinite == new.indefinite
        && old.children.len() == new.children.len()
        && old
            .children
            .iter()
            .zip(&new.children)
            .all(|(a, b)| same_element(a, b))
}
fn check(input: &[u8], limits: &[Limits]) {
    match (old::ber(input), ber::envelope(input)) {
        (Ok(a), Ok(b)) => assert!(same_envelope(&a, &b), "envelope {input:02x?}"),
        (Err(a), Err(b)) => assert!(same_error(&a, &b), "envelope {input:02x?}: {a} / {b}"),
        (a, b) => panic!("envelope {input:02x?}: {a:?} / {b:?}"),
    }
    for l in limits {
        let (a, b): (Result<Vec<old::OldElement>>, Result<Vec<Element>>) =
            (old::parse(input, l), ber::parse(input, l));
        match (a, b) {
            (Ok(a), Ok(b)) => assert!(
                a.len() == b.len() && a.iter().zip(&b).all(|(x, y)| same_element(x, y)),
                "parse {input:02x?}"
            ),
            (Err(a), Err(b)) => assert!(same_error(&a, &b), "parse {input:02x?}: {a} / {b}"),
            (a, b) => panic!("parse {input:02x?}: {a:?} / {b:?}"),
        }
    }
}
fn limits() -> Vec<Limits> {
    let tight = Limits {
        depth: 3,
        elements: 6,
        ..Limits::default()
    };
    vec![Limits::default(), tight]
}
const ALPHABET: [u8; 22] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x1f, 0x20, 0x21, 0x30, 0x3f, 0x60, 0x7f, 0x80, 0x81,
    0x82, 0x84, 0x85, 0x89, 0xa0, 0xff,
];

#[test]
fn every_short_input_reads_as_before() {
    let limits = limits();
    check(&[], &limits);
    for a in 0..=255u8 {
        check(&[a], &limits);
        for b in 0..=255u8 {
            check(&[a, b], &limits);
        }
    }
    for &a in &ALPHABET {
        for &b in &ALPHABET {
            for &c in &ALPHABET {
                check(&[a, b, c], &limits);
                for &d in &ALPHABET {
                    check(&[a, b, c, d], &limits);
                }
            }
        }
    }
}

#[test]
fn generated_nested_inputs_read_as_before() {
    let limits = limits();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..40_000 {
        let length = (next() % 48) as usize;
        let mut input = Vec::with_capacity(length);
        while input.len() < length {
            let r = next();
            // Mostly plausible headers: constructed/primitive tags and short lengths.
            input.push(match r % 4 {
                0 => ALPHABET[(r >> 8) as usize % ALPHABET.len()],
                1 => (r >> 8) as u8 % 8,
                2 => [0x30, 0x31, 0xa0, 0xa1, 0x61, 0x60, 0x02, 0x04][(r >> 8) as usize % 8],
                _ => (r >> 16) as u8,
            });
        }
        check(&input, &limits);
        // Wrap the input in definite and indefinite constructed headers.
        if input.len() < 120 {
            let mut wrapped = vec![0x30, input.len() as u8];
            wrapped.extend_from_slice(&input);
            check(&wrapped, &limits);
            let mut wrapped = vec![0x30, 0x80];
            wrapped.extend_from_slice(&input);
            wrapped.extend_from_slice(&[0, 0]);
            check(&wrapped, &limits);
            let mut wrapped = vec![0x30, 0x81, input.len() as u8];
            wrapped.extend_from_slice(&input);
            check(&wrapped, &limits);
        }
    }
}

#[test]
fn deep_trees_hit_both_budgets_as_before() {
    let limits = limits();
    for depth in [1usize, 2, 3, 4, 16, 17, 18, 40] {
        let mut definite = vec![0x02, 0x01, 0x05];
        let mut indefinite = definite.clone();
        for _ in 0..depth {
            let mut outer = vec![0x30];
            if definite.len() < 128 {
                outer.push(definite.len() as u8);
            } else {
                outer.extend_from_slice(&[0x82, (definite.len() >> 8) as u8, definite.len() as u8]);
            }
            outer.extend_from_slice(&definite);
            definite = outer;
            let mut outer = vec![0x30, 0x80];
            outer.extend_from_slice(&indefinite);
            outer.extend_from_slice(&[0, 0]);
            indefinite = outer;
        }
        check(&definite, &limits);
        check(&indefinite, &limits);
    }
    let mut wide = vec![0x30, 0x82, 0x0c, 0x03];
    for _ in 0..1025 {
        wide.extend_from_slice(&[0x05, 0x00, 0x05]);
    }
    wide.truncate(4 + 0x0c03);
    check(&wide, &limits);
}
