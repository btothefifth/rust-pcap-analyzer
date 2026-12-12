//! The one X.690 BER structural reader. Definite and constructed-indefinite
//! forms, bounded depth and element count; no schema-free guess that a context
//! tag is a number.
//!
//! Two profiles share the grammar and differ only in what they admit and how a
//! defect is reported. [`parse`] is the depth profile: high tag numbers,
//! constructed indefinite lengths, up to eight length octets, a sequence of
//! elements, limits from the depth budget. [`envelope`] is the framing subset:
//! low tag numbers, definite lengths of at most four octets, one element, a fixed
//! tree budget, and the framers' error vocabulary.
use crate::depth::model::*;
use crate::framing::{self, MAX_FRAME};
use pcap_evidence_core::{json::Json, Error, ErrorCode, Result};
use std::ops::Range;
#[derive(Clone, Debug)]
pub struct Element {
    /// The first identifier octet: class, constructed bit and low tag number.
    pub identifier: u8,
    pub class: u8,
    pub tag: u32,
    pub constructed: bool,
    pub header: Range<usize>,
    pub content: Range<usize>,
    pub end: usize,
    pub indefinite: bool,
    pub children: Vec<Element>,
}
impl Element {
    pub fn is(&self, class: u8, tag: u32) -> bool {
        self.class == class && self.tag == tag
    }
    pub fn integer(&self, b: &[u8]) -> Result<i64> {
        signed(&b[self.content.clone()], false)
    }
    pub fn unsigned(&self, b: &[u8]) -> Result<u64> {
        uint(&b[self.content.clone()], false)
    }
    pub fn json(&self, b: &[u8]) -> Json {
        self.node(
            b,
            (
                "children",
                Json::array(self.children.iter().map(|x| x.json(b))),
            ),
        )
    }

    /// A service inside a presentation report can start 13 levels into a
    /// depth event. Five more child arrays fit the v1 TLV depth limit of 24.
    /// For a deeper tree, child counts preserve the same structure in preorder.
    pub(crate) fn iso_json(&self, b: &[u8]) -> Json {
        fn fits(e: &Element, remaining: usize) -> bool {
            e.children.is_empty()
                || (remaining > 0 && e.children.iter().all(|c| fits(c, remaining - 1)))
        }
        fn append(e: &Element, b: &[u8], rows: &mut Vec<Json>) {
            rows.push(e.node(b, ("child_count", Json::int(e.children.len()))));
            for c in &e.children {
                append(c, b, rows);
            }
        }
        if fits(self, 5) {
            return self.json(b);
        }
        let mut rows = Vec::new();
        append(self, b, &mut rows);
        Json::object([("preorder", Json::Array(rows))])
    }

    fn node(&self, b: &[u8], children: (&'static str, Json)) -> Json {
        Json::object([
            ("class", self.class.into()),
            ("tag", self.tag.into()),
            ("constructed", self.constructed.into()),
            ("indefinite", self.indefinite.into()),
            ("start", self.header.start.to_string().into()),
            ("value_start", self.content.start.to_string().into()),
            ("value_end", self.content.end.to_string().into()),
            ("end", self.end.to_string().into()),
            (
                "raw_value_sha256",
                pcap_evidence_core::sha256::hex(&pcap_evidence_core::sha256::digest(
                    &b[self.content.clone()],
                ))
                .into(),
            ),
            children,
        ])
    }
}

/// What a profile admits beyond the common grammar.
#[derive(Clone, Copy, Debug)]
struct Rules {
    /// Depth at which an element is refused (exclusive bound).
    max_depth: usize,
    max_elements: usize,
    /// Refuse before reading the tag unless two octets (identifier and length)
    /// are present.
    two_octet_header: bool,
    high_tags: bool,
    indefinite: bool,
    /// Class 0 tag 0 is the end-of-contents marker, not an element.
    reject_eoc: bool,
    max_length_octets: usize,
}

/// The first rule an element broke. `at` is the offset the rule names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Defect {
    Budget,
    ShortHeader { need: usize },
    MissingTag { at: usize },
    HighTagUnsupported { at: usize },
    UnterminatedHighTag { at: usize },
    NonminimalHighTag { at: usize },
    HighTagTooLong,
    UnnecessaryHighTag { at: usize },
    MissingLength { at: usize },
    EndOfContents { at: usize },
    IndefiniteUnsupported { at: usize },
    LengthOctets { at: usize },
    ShortLengthOctets { at: usize, need: usize },
    LengthOverflow,
    ValueOverflow { at: usize },
    ShortValue { at: usize, need: usize },
    PrimitiveIndefinite { at: usize },
    MissingEndOfContents { at: usize },
}

struct Walker<'a> {
    b: &'a [u8],
    rules: Rules,
    elements: usize,
}
impl Walker<'_> {
    fn element(
        &mut self,
        start: usize,
        ceiling: usize,
        depth: usize,
    ) -> std::result::Result<Element, Defect> {
        let (b, rules) = (self.b, self.rules);
        if depth >= rules.max_depth || self.elements >= rules.max_elements {
            return Err(Defect::Budget);
        }
        self.elements += 1;
        if rules.two_octet_header && start.checked_add(2).is_none_or(|n| n > ceiling) {
            return Err(Defect::ShortHeader { need: start + 2 });
        }
        if start >= ceiling {
            return Err(Defect::MissingTag { at: start });
        }
        let first = b[start];
        let mut at = start + 1;
        let mut tag = u32::from(first & 31);
        if tag == 31 {
            if !rules.high_tags {
                return Err(Defect::HighTagUnsupported { at: start });
            }
            tag = 0;
            let mut n = 0;
            loop {
                if at >= ceiling {
                    return Err(Defect::UnterminatedHighTag { at });
                }
                let v = b[at];
                at += 1;
                n += 1;
                if n == 1 && v & 127 == 0 {
                    return Err(Defect::NonminimalHighTag { at: at - 1 });
                }
                if n > 5 || tag > u32::MAX >> 7 {
                    return Err(Defect::HighTagTooLong);
                }
                tag = (tag << 7) | u32::from(v & 127);
                if v & 128 == 0 {
                    break;
                }
            }
            if tag < 31 {
                return Err(Defect::UnnecessaryHighTag { at: start });
            }
        }
        if at >= ceiling {
            return Err(Defect::MissingLength { at });
        }
        let length_byte = b[at];
        let constructed = first & 32 != 0;
        let class = first >> 6;
        let indefinite = length_byte == 128;
        if indefinite && !rules.indefinite {
            return Err(Defect::IndefiniteUnsupported { at: start });
        }
        at += 1;
        if rules.reject_eoc && class == 0 && tag == 0 {
            return Err(Defect::EndOfContents { at: start });
        }
        let len = if length_byte < 128 {
            usize::from(length_byte)
        } else if indefinite {
            0
        } else {
            let n = usize::from(length_byte & 127);
            if n == 0 || n > rules.max_length_octets {
                return Err(Defect::LengthOctets { at });
            }
            if at.checked_add(n).is_none_or(|x| x > ceiling) {
                return Err(Defect::ShortLengthOctets { at, need: at + n });
            }
            // At most eight octets: the fold cannot overflow a u64.
            let value = b[at..at + n]
                .iter()
                .fold(0u64, |v, x| (v << 8) | u64::from(*x));
            at += n;
            usize::try_from(value).map_err(|_| Defect::LengthOverflow)?
        };
        let value_start = at;
        let mut children = Vec::new();
        let (content_end, end) = if indefinite {
            if !constructed {
                return Err(Defect::PrimitiveIndefinite { at: start });
            }
            loop {
                if at.checked_add(2).is_none_or(|n| n > ceiling) {
                    return Err(Defect::MissingEndOfContents { at });
                }
                if b[at..at + 2] == [0, 0] {
                    break (at, at + 2);
                }
                let child = self.element(at, ceiling, depth + 1)?;
                at = child.end;
                children.push(child);
            }
        } else {
            let content_end = at.checked_add(len).ok_or(Defect::ValueOverflow { at })?;
            if content_end > ceiling {
                return Err(Defect::ShortValue {
                    at,
                    need: content_end,
                });
            }
            if constructed {
                while at < content_end {
                    let child = self.element(at, content_end, depth + 1)?;
                    at = child.end;
                    children.push(child);
                }
            }
            (content_end, content_end)
        };
        Ok(Element {
            identifier: first,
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

/// The depth profile: every element of `b`, in order.
pub fn parse(b: &[u8], limits: &Limits) -> Result<Vec<Element>> {
    limits.validate()?;
    if b.len() > limits.input_bytes {
        return Err(Error::limit("ber_input"));
    }
    let mut walker = Walker {
        b,
        rules: Rules {
            max_depth: limits.depth,
            max_elements: limits.elements,
            two_octet_header: false,
            high_tags: true,
            indefinite: true,
            reject_eoc: true,
            max_length_octets: 8,
        },
        elements: 0,
    };
    let mut out = Vec::new();
    let mut at = 0;
    while at < b.len() {
        let e = walker.element(at, b.len(), 0).map_err(depth_error)?;
        at = e.end;
        out.push(e);
    }
    Ok(out)
}
fn depth_error(defect: Defect) -> Error {
    match defect {
        Defect::Budget => Error::limit("ber_structure"),
        Defect::MissingTag { at } => bad("ber", at, "missing tag"),
        Defect::UnterminatedHighTag { at } => bad("ber_tag", at, "unterminated high tag"),
        Defect::NonminimalHighTag { at } => bad("ber_tag", at, "nonminimal high tag"),
        Defect::HighTagTooLong => Error::limit("ber_tag"),
        Defect::UnnecessaryHighTag { at } => bad("ber_tag", at, "unnecessary high tag"),
        Defect::MissingLength { at } => bad("ber_length", at, "missing length"),
        Defect::EndOfContents { at } => bad("ber_eoc", at, "EOC outside indefinite terminator"),
        Defect::LengthOctets { at } | Defect::ShortLengthOctets { at, .. } => {
            bad("ber_length", at, "invalid long-form length")
        }
        Defect::LengthOverflow => Error::limit("ber_length"),
        Defect::ValueOverflow { at } | Defect::ShortValue { at, .. } => {
            bad("ber_length", at, "value exceeds parent")
        }
        Defect::PrimitiveIndefinite { at } => {
            bad("ber_indefinite", at, "primitive indefinite length")
        }
        Defect::MissingEndOfContents { at } => bad("ber_indefinite", at, "missing EOC"),
        // The depth profile admits what these refuse and reads one octet at a time.
        Defect::ShortHeader { .. }
        | Defect::HighTagUnsupported { .. }
        | Defect::IndefiniteUnsupported { .. } => Error::new(
            ErrorCode::Invariant,
            0,
            "ber_profile",
            "framing-subset defect in the depth profile",
        ),
    }
}

/// The framing subset: exactly one element at the start of `b`. Indefinite
/// encoding and high tag numbers are UNSUPPORTED, not malformed. Constructed
/// data is walked with a fixed depth/element budget.
pub fn envelope(b: &[u8]) -> Result<Element> {
    if b.len() > MAX_FRAME {
        return Err(Error::limit("ber_input"));
    }
    let mut walker = Walker {
        b,
        rules: Rules {
            max_depth: 17,
            max_elements: 1024,
            two_octet_header: true,
            high_tags: false,
            indefinite: false,
            reject_eoc: false,
            max_length_octets: 4,
        },
        elements: 0,
    };
    walker.element(0, b.len(), 0).map_err(envelope_error)
}
fn envelope_error(defect: Defect) -> Error {
    match defect {
        Defect::Budget => framing::over_bound("ber_tree", 1024),
        Defect::ShortHeader { need } => framing::short("ber_header", need),
        Defect::HighTagUnsupported { at } => Error::new(
            ErrorCode::UnsupportedTransport,
            at as u64,
            "ber_tag",
            "high-tag-number BER is outside this subset",
        ),
        Defect::IndefiniteUnsupported { at } => Error::new(
            ErrorCode::UnsupportedTransport,
            at as u64,
            "ber_length",
            "indefinite BER not implemented",
        ),
        Defect::LengthOctets { .. } => {
            framing::bad("ber_length", "invalid or excessive length width")
        }
        Defect::ShortLengthOctets { need, .. } => framing::short("ber_length", need),
        Defect::LengthOverflow | Defect::ValueOverflow { .. } => {
            framing::over_bound("ber_length", MAX_FRAME)
        }
        Defect::ShortValue { need, .. } => framing::short("ber_value", need),
        // Two octets are present before the tag is read, high tags and
        // indefinite lengths are refused first, and EOC is not checked.
        Defect::MissingTag { .. }
        | Defect::UnterminatedHighTag { .. }
        | Defect::NonminimalHighTag { .. }
        | Defect::HighTagTooLong
        | Defect::UnnecessaryHighTag { .. }
        | Defect::MissingLength { .. }
        | Defect::EndOfContents { .. }
        | Defect::PrimitiveIndefinite { .. }
        | Defect::MissingEndOfContents { .. } => Error::new(
            ErrorCode::Invariant,
            0,
            "ber_profile",
            "depth-profile defect in the framing subset",
        ),
    }
}
/// A non-negative INTEGER of at most eight content octets (framing subset).
pub fn envelope_uint(b: &[u8], e: &Element) -> Result<u64> {
    let x = &b[e.content.clone()];
    if x.is_empty() || x.len() > 8 || x[0] & 0x80 != 0 {
        return Err(framing::bad(
            "ber_integer",
            "unsupported negative or oversized integer",
        ));
    }
    Ok(x.iter().fold(0u64, |a, v| (a << 8) | u64::from(*v)))
}
/// ASN.1 OBJECT IDENTIFIER, including a multi-octet first subidentifier.
pub fn oid(b: &[u8]) -> Result<Vec<u64>> {
    oid_bounded(b, 128)
}
/// Decode an OID with the caller's protocol-specific encoded size bound.
/// Some profiles separately limit the number and width of decoded arcs.
pub(crate) fn oid_bounded(b: &[u8], byte_limit: usize) -> Result<Vec<u64>> {
    if b.is_empty() || b.len() > byte_limit {
        return Err(bad("oid", 0, "invalid OID size"));
    }
    let mut values = Vec::new();
    let (mut value, mut count) = (0u64, 0usize);
    for &v in b {
        if count == 0 && v == 128 {
            return Err(bad("oid", 0, "nonminimal subidentifier"));
        }
        if value > u64::MAX >> 7 || count >= 10 {
            return Err(Error::limit("oid_arc"));
        }
        value = (value << 7) | u64::from(v & 127);
        count += 1;
        if v & 128 == 0 {
            values.push(value);
            value = 0;
            count = 0;
        }
    }
    if count != 0 {
        return Err(bad("oid", 0, "truncated subidentifier"));
    }
    let first = values.remove(0);
    let a = if first < 40 {
        0
    } else if first < 80 {
        1
    } else {
        2
    };
    let mut out = vec![a, first - 40 * a];
    out.extend(values);
    Ok(out)
}
/// A leading zero can carry the sign bit of an eight-octet unsigned value.
pub(crate) fn mms_unsigned_bytes(raw: &[u8]) -> &[u8] {
    match raw {
        [0, value @ ..] if value.len() == 8 => value,
        _ => raw,
    }
}

/// Split an MMS bit string only when the count and trailing padding agree.
pub(crate) fn mms_bit_string(raw: &[u8]) -> Option<(u8, &[u8])> {
    let (&unused, bytes) = raw.split_first()?;
    if unused > 7 || (unused != 0 && bytes.last().is_none_or(|v| v & ((1 << unused) - 1) != 0)) {
        return None;
    }
    Some((unused, bytes))
}

/// Preserve a typed MMS Data tree. Context tags are interpreted only at this
/// schema boundary; floats remain raw IEEE encodings, time quality stays raw.
pub fn mms_data(e: &Element, b: &[u8], l: &Limits) -> Result<Json> {
    mms_data_at(e, b, l, 0, &|_| None)
}

/// Project body-relative BER elements in the enclosing APDU. A protocol may
/// substitute an opaque observation for an unsupported choice at any depth.
pub(crate) fn mms_data_at(
    e: &Element,
    b: &[u8],
    l: &Limits,
    origin: usize,
    opaque: &dyn Fn(&Element) -> Option<Json>,
) -> Result<Json> {
    fn visit(
        e: &Element,
        b: &[u8],
        depth: usize,
        l: &Limits,
        origin: usize,
        opaque: &dyn Fn(&Element) -> Option<Json>,
    ) -> Result<Json> {
        if depth >= l.depth {
            return Err(Error::limit("mms_data_depth"));
        }
        if let Some(summary) = opaque(e) {
            return Ok(summary);
        }
        let raw = &b[e.content.clone()];
        let (kind, value) = if e.class != 2 {
            ("unknown_class", hex(raw))
        } else {
            match e.tag {
                1 | 2 if e.constructed => (
                    if e.tag == 1 { "array" } else { "structure" },
                    Json::array(
                        e.children
                            .iter()
                            .map(|c| visit(c, b, depth + 1, l, origin, opaque))
                            .collect::<Result<Vec<_>>>()?,
                    ),
                ),
                3 if !e.constructed && raw.len() == 1 => ("boolean", (raw[0] != 0).into()),
                4 if !e.constructed && !raw.is_empty() => {
                    let (unused, bytes) = mms_bit_string(raw).ok_or_else(|| {
                        bad(
                            "mms_bit_string",
                            origin + e.content.start,
                            "invalid unused bits",
                        )
                    })?;
                    (
                        "bit_string",
                        Json::object([("unused", unused.into()), ("hex", hex(bytes))]),
                    )
                }
                5 if !e.constructed && raw.len() <= 8 && !raw.is_empty() => {
                    ("integer", signed(raw, false)?.to_string().into())
                }
                6 if !e.constructed && raw.len() <= 9 && !raw.is_empty() => {
                    let value = uint(mms_unsigned_bytes(raw), false)?;
                    ("unsigned", value.to_string().into())
                }
                7 if !e.constructed => ("floating_point_encoding", hex(raw)),
                9 if !e.constructed => ("octet_string", hex(raw)),
                10 | 16 if !e.constructed => ("string_bytes", hex(raw)),
                12 if !e.constructed => ("binary_time_raw", hex(raw)),
                17 if !e.constructed => ("utc_time_raw", hex(raw)),
                _ => ("unsupported_data_choice", hex(raw)),
            }
        };
        Ok(Json::object([
            ("kind", kind.into()),
            ("value", value),
            ("start", Json::int(origin + e.header.start)),
            ("end", Json::int(origin + e.end)),
        ]))
    }
    visit(e, b, 0, l, origin, opaque)
}
