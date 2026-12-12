//! MMS confirmed Read and Write (ISO 9506-2). The supplied BER tree defines
//! every extent. Do not search arbitrary descendants for service tags.
use crate::{
    ber::{self, Element},
    depth::{Report, Status},
    framing::{item::Item, over_bound, Field, Frame},
    report::digest,
};
use pcap_evidence_core::{depth::bad, json::Json, Result};
use std::ops::Range;

// Each list has its own cap in addition to the enclosing BER tree budget.
const MAX_ITEMS: usize = 128;

struct Confirmed<'a> {
    invoke: &'a Element,
    id: u32,
    service: &'a Element,
    modifiers: Option<&'a Element>,
    detail: Option<&'a Element>,
}

pub(super) fn confirmed_header<'a>(
    b: &[u8],
    root: &'a Element,
) -> Result<(u32, &'a Element, &'a [Element])> {
    let Some((invoke, tail)) = root.children.split_first() else {
        return Err(bad("mms", root.content.start, "missing invoke ID"));
    };
    if invoke.identifier != 2 || invoke.content.len() > 5 {
        return Err(bad("mms_invoke", invoke.header.start, "invalid invoke ID"));
    }
    integer_encoding(b, invoke)?;
    let id = u32::try_from(invoke.integer(b)?)
        .map_err(|_| bad("mms_invoke", invoke.content.start, "invoke range"))?;
    Ok((id, invoke, tail))
}

impl<'a> Confirmed<'a> {
    fn parse(b: &[u8], root: &'a Element) -> Result<Self> {
        let (id, invoke, tail) = confirmed_header(b, root)?;
        let (modifiers, tail) = match tail {
            [m, rest @ ..] if root.tag == 0 && m.identifier == 0x30 => (Some(m), rest),
            _ => (None, tail),
        };
        let (service, detail) = match tail {
            [s] => (s, None),
            [s, d] if d.is(2, 79) && d.constructed => (s, Some(d)),
            _ => {
                return Err(bad(
                    "mms_service",
                    invoke.end,
                    "expected one confirmed service",
                ))
            }
        };
        if service.class != 2 || service.tag == 79 {
            return Err(bad(
                "mms_service",
                service.header.start,
                "invalid service wrapper",
            ));
        }
        Ok(Self {
            invoke,
            id,
            service,
            modifiers,
            detail,
        })
    }

    fn name(&self) -> Option<&'static str> {
        Some(match self.service.tag {
            0 => "status",
            1 => "get_name_list",
            2 => "identify",
            4 => "read",
            5 => "write",
            6 => "get_variable_access_attributes",
            11 => "define_named_variable_list",
            12 => "get_named_variable_list_attributes",
            13 => "delete_named_variable_list",
            _ => return None,
        })
    }
}

// X.690 INTEGER is signed, including when the MMS type is Unsigned32.
fn integer_encoding(b: &[u8], e: &Element) -> Result<()> {
    match &b[e.content.clone()] {
        [] | [0, 0..=127, ..] | [255, 128..=255, ..] => Err(bad(
            "mms_integer",
            e.content.start,
            "empty or redundant sign octet",
        )),
        _ => Ok(()),
    }
}

fn only_child(e: &Element) -> Result<&Element> {
    match e.children.as_slice() {
        [one] => Ok(one),
        _ => Err(bad(
            "mms_choice",
            e.header.start,
            "expected one explicit choice",
        )),
    }
}

fn list(e: &Element) -> Result<&[Element]> {
    if e.children.is_empty() {
        return Err(bad("mms_items", e.content.start, "empty service list"));
    }
    if e.children.len() > MAX_ITEMS {
        let mut error = over_bound("mms_items", MAX_ITEMS);
        error.offset = e.header.start as u64;
        return Err(error);
    }
    Ok(&e.children)
}

fn boolean(b: &[u8], e: &Element) -> Result<bool> {
    match &b[e.content.clone()] {
        [v] => Ok(*v != 0),
        _ => Err(bad("mms_boolean", e.content.start, "expected one octet")),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum List {
    WriteData,
    ReadResults,
    WriteResults,
}

// A single projection for both readers. Only projection shifts coordinates.
// Errors remain relative to b until the product boundary.
struct Fields<'a> {
    b: &'a [u8],
    base: usize,
    fields: Vec<Field>,
    issues: Vec<(&'static str, Range<usize>)>,
}

impl<'a> Fields<'a> {
    fn read(b: &'a [u8], root: &Element, c: &Confirmed<'_>, base: usize) -> Result<Self> {
        let mut out = Self {
            b,
            base,
            fields: Vec::new(),
            issues: Vec::new(),
        };
        if let Some(m) = c.modifiers {
            out.opaque("mms_modifiers_opaque", m);
        }
        if let Some(d) = c.detail {
            out.opaque("mms_companion_detail_opaque", d);
        }
        let s = c.service;
        if !matches!(s.tag, 4 | 5) {
            out.opaque("mms_service_body_opaque", s);
            return Ok(out);
        }
        out.add(
            "mms_direction",
            if root.tag == 0 { "request" } else { "response" },
            out.tag(root),
        );
        out.add("mms_service", s.tag.to_string(), out.tag(s));
        out.add(
            "mms_service_name",
            c.name().unwrap_or("unsupported_service"),
            out.tag(s),
        );
        match (root.tag, s.identifier, s.children.as_slice()) {
            // Read wraps VariableAccessSpecification explicitly. A defaulted
            // specificationWithResult has no octets to project.
            (0, 0xa4, [v]) if v.identifier == 0xa1 => {
                out.access(only_child(v)?)?;
            }
            (0, 0xa4, [flag, v]) if flag.identifier == 0x80 && v.identifier == 0xa1 => {
                out.add(
                    "mms_specification_with_result",
                    boolean(b, flag)?,
                    out.content(flag),
                );
                out.access(only_child(v)?)?;
            }
            (1, 0xa4, [results]) if results.identifier == 0xa1 => {
                out.values(results, List::ReadResults, None)?;
            }
            (1, 0xa4, [v, results]) if v.identifier == 0xa0 && results.identifier == 0xa1 => {
                let count = out.access(only_child(v)?)?;
                out.values(results, List::ReadResults, count)?;
            }
            // Write carries the CHOICE directly, followed by listOfData.
            // Both identifiers can be 0xa0. Their order is significant.
            (0, 0xa5, [v, data]) if data.identifier == 0xa0 => {
                let count = out.access(v)?;
                out.values(data, List::WriteData, count)?;
            }
            (1, 0xa5, _) => out.values(s, List::WriteResults, None)?,
            _ => {
                return Err(bad(
                    "mms_service",
                    s.header.start,
                    "invalid Read or Write wrapper",
                ))
            }
        }
        Ok(out)
    }

    fn tag(&self, e: &Element) -> Range<usize> {
        let start = self.base + e.header.start;
        // The depth BER profile also admits minimally encoded high tags.
        let extra = if e.tag < 31 {
            0
        } else {
            (32 - e.tag.leading_zeros() as usize).div_ceil(7)
        };
        start..start + 1 + extra
    }

    fn content(&self, e: &Element) -> Range<usize> {
        self.base + e.content.start..self.base + e.content.end
    }

    fn extent(&self, e: &Element) -> Range<usize> {
        self.base + e.header.start..self.base + e.end
    }

    fn add(&mut self, name: &'static str, value: impl Into<Json>, range: Range<usize>) {
        self.fields.push(Field {
            name,
            value: value.into(),
            start: range.start,
            end: range.end,
        });
    }

    fn opaque(&mut self, code: &'static str, e: &Element) {
        self.issues.push((code, self.extent(e)));
    }

    fn summary(&self, item: &mut Item, e: &Element, length: &'static str, hash: &'static str) {
        let bytes = &self.b[e.content.clone()];
        let range = if e.indefinite {
            self.extent(e)
        } else {
            self.tag(e).end..self.base + e.content.start
        };
        item.add(length, Json::int(bytes.len()), range);
        // No nonempty source range exists for a digest of zero octets.
        if !bytes.is_empty() {
            item.add(hash, digest(bytes), self.content(e));
        }
    }

    // Return a cardinality only for an explicit list. A named list may refer
    // to any number of variables, which this PDU cannot establish.
    fn access(&mut self, v: &Element) -> Result<Option<usize>> {
        let (choice, rows, count) = match v.identifier {
            0xa0 => {
                let entries = list(v)?;
                let mut rows = Vec::with_capacity(entries.len());
                for entry in entries {
                    rows.push(self.variable(entry)?);
                }
                ("list_of_variable", rows, Some(entries.len()))
            }
            0xa1 => {
                let name = only_child(v)?;
                let mut item = Item::default();
                self.object_name(&mut item, name)?;
                let row = item.finish(self.extent(name), crate::claims::DEVICE_EFFECT);
                ("variable_list_name", vec![row], None)
            }
            _ => {
                return Err(bad(
                    "mms_access",
                    v.header.start,
                    "invalid variable access specification",
                ))
            }
        };
        self.add("mms_access_specification", choice, self.tag(v));
        if let Some(n) = count {
            self.add("mms_variable_count", n.to_string(), self.content(v));
        }
        self.add("mms_variables", Json::Array(rows), self.content(v));
        Ok(count)
    }

    fn variable(&mut self, entry: &Element) -> Result<Json> {
        let mut item = Item::default();
        let spec = match (entry.identifier, entry.children.as_slice()) {
            (0x30, [spec]) => spec,
            (0x30, [spec, alt]) if alt.identifier == 0xa5 => {
                self.opaque("mms_alternate_access_opaque", alt);
                self.summary(
                    &mut item,
                    alt,
                    "alternate_access_bytes",
                    "alternate_access_sha256",
                );
                spec
            }
            _ => {
                return Err(bad(
                    "mms_variable",
                    entry.header.start,
                    "invalid variable list entry",
                ))
            }
        };
        item.add("variable_specification", spec.tag, self.tag(spec));
        match spec.identifier {
            0xa0 => self.object_name(&mut item, only_child(spec)?)?,
            0xa1..=0xa3 | 0x84 => {
                match spec.identifier {
                    0xa1 => {
                        only_child(spec)?;
                    }
                    0x84 if !spec.content.is_empty() => {
                        return Err(bad(
                            "mms_variable",
                            spec.content.start,
                            "invalidated must be NULL",
                        ))
                    }
                    _ => {}
                }
                self.opaque("mms_variable_specification_opaque", spec);
                self.summary(
                    &mut item,
                    spec,
                    "specification_bytes",
                    "specification_sha256",
                );
            }
            _ => {
                return Err(bad(
                    "mms_variable",
                    spec.header.start,
                    "invalid variable specification",
                ))
            }
        }
        Ok(item.finish(self.extent(entry), crate::claims::DEVICE_EFFECT))
    }

    fn object_name(&mut self, item: &mut Item, e: &Element) -> Result<()> {
        let (scope, domain, name) = match (e.identifier, e.children.as_slice()) {
            (0x80, _) => ("vmd_specific", None, e),
            (0x82, _) => ("aa_specific", None, e),
            (0xa1, [d, n]) if d.identifier == 0x1a && n.identifier == 0x1a => {
                ("domain_specific", Some(d), n)
            }
            (0xa0 | 0xa2, _) | (0xa1, [_, _]) if e.children.iter().all(|c| c.is(0, 26)) => {
                self.opaque("mms_constructed_identifier_opaque", e);
                self.summary(item, e, "specification_bytes", "specification_sha256");
                return Ok(());
            }
            _ => {
                return Err(bad(
                    "mms_object_name",
                    e.header.start,
                    "invalid object name",
                ))
            }
        };
        for id in domain.into_iter().chain([name]) {
            if id.content.is_empty()
                || !self.b[id.content.clone()]
                    .iter()
                    .all(|x| (32..=126).contains(x))
            {
                return Err(bad(
                    "mms_identifier",
                    id.content.start,
                    "expected visible identifier",
                ));
            }
        }
        item.add("scope", scope, self.tag(e));
        if let Some(d) = domain {
            self.summary(item, d, "domain_bytes", "domain_sha256");
        }
        self.summary(item, name, "name_bytes", "name_sha256");
        Ok(())
    }

    fn values(&mut self, v: &Element, kind: List, expected: Option<usize>) -> Result<()> {
        let entries = list(v)?;
        if expected.is_some_and(|n| n != entries.len()) {
            return Err(bad(
                "mms_items",
                v.header.start,
                "variable and value counts disagree",
            ));
        }
        let mut rows = Vec::with_capacity(entries.len());
        for e in entries {
            let mut item = Item::default();
            match (kind, e.identifier) {
                (List::ReadResults | List::WriteResults, 0x80) => {
                    item.add("result", "failure", self.tag(e));
                    integer_encoding(self.b, e)?;
                    let raw = &self.b[e.content.clone()];
                    if let [code @ 0..=11] = raw {
                        item.add("data_access_error", *code, self.content(e));
                    } else {
                        self.opaque("mms_data_access_error_opaque", e);
                        self.summary(&mut item, e, "error_bytes", "error_sha256");
                    }
                }
                (List::WriteResults, 0x81) if e.content.is_empty() => {
                    item.add("result", "success", self.tag(e));
                }
                (List::WriteResults, _) => {
                    return Err(bad(
                        "mms_write_result",
                        e.header.start,
                        "expected failure or NULL success",
                    ))
                }
                _ => {
                    let data = Data::read(self.b, e)?;
                    item.add("data_tag", e.tag, self.tag(e));
                    item.add("data_type", data.name(), self.tag(e));
                    if kind == List::ReadResults && !matches!(data, Data::Opaque) {
                        item.add("result", "success", self.tag(e));
                    }
                    match data {
                        Data::Boolean(v) => item.add("value", v, self.content(e)),
                        Data::Integer(v) => item.add("value", v.to_string(), self.content(e)),
                        Data::Unsigned(v) => item.add("value", v.to_string(), self.content(e)),
                        Data::Bytes(_) | Data::Opaque => {
                            if matches!(data, Data::Opaque) {
                                self.opaque("mms_data_choice_opaque", e);
                            }
                            self.summary(&mut item, e, "value_bytes", "value_sha256");
                        }
                    }
                }
            }
            rows.push(item.finish(self.extent(e), crate::claims::DEVICE_EFFECT));
        }
        let (count, array) = if kind == List::WriteData {
            ("mms_data_count", "mms_data")
        } else {
            ("mms_result_count", "mms_results")
        };
        self.add(count, rows.len().to_string(), self.content(v));
        self.add(array, Json::Array(rows), self.content(v));
        Ok(())
    }
}

enum Data {
    Boolean(bool),
    Integer(i64),
    Unsigned(u64),
    Bytes(&'static str),
    Opaque,
}

impl Data {
    fn read(b: &[u8], e: &Element) -> Result<Self> {
        if e.class != 2 || e.tag == 0 {
            return Err(bad("mms_data", e.header.start, "expected a Data choice"));
        }
        let raw = &b[e.content.clone()];
        match (e.tag, e.constructed) {
            (3, false) => Ok(Self::Boolean(boolean(b, e)?)),
            (5 | 6, false) => {
                integer_encoding(b, e)?;
                if e.tag == 5 {
                    return if raw.len() <= 8 {
                        Ok(Self::Integer(e.integer(b)?))
                    } else {
                        Ok(Self::Opaque)
                    };
                }
                if raw[0] & 0x80 != 0 {
                    return Err(bad(
                        "mms_unsigned",
                        e.content.start,
                        "negative unsigned value",
                    ));
                }
                let magnitude = ber::mms_unsigned_bytes(raw);
                if magnitude.len() > 8 {
                    return Ok(Self::Opaque);
                }
                Ok(Self::Unsigned(crate::depth::model::uint(magnitude, false)?))
            }
            (1 | 2, false) | (3 | 5 | 6, true) => Err(bad(
                "mms_data",
                e.header.start,
                "invalid primitive or constructed form",
            )),
            (4, false) => {
                if ber::mms_bit_string(raw).is_none() {
                    return Err(bad("mms_bit_string", e.content.start, "invalid padding"));
                }
                Ok(Self::Bytes("bit_string"))
            }
            (9, false) => Ok(Self::Bytes("octet_string")),
            (10, false) if raw.iter().all(|b| (32..=126).contains(b)) => {
                Ok(Self::Bytes("visible_string"))
            }
            (16, false) if std::str::from_utf8(raw).is_ok() => Ok(Self::Bytes("mms_string")),
            (10 | 16, false) => Err(bad(
                "mms_string",
                e.content.start,
                "invalid character encoding",
            )),
            _ => Ok(Self::Opaque),
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Boolean(_) => "boolean",
            Self::Integer(_) => "integer",
            Self::Unsigned(_) => "unsigned",
            Self::Bytes(name) => name,
            Self::Opaque => "opaque",
        }
    }
}

pub(super) fn depth(r: &mut Report, b: &[u8], root: &Element) -> Result<()> {
    let c = Confirmed::parse(b, root)?;
    let fields = Fields::read(b, root, &c, 0)?;
    r.u("invoke_id", u64::from(c.id), c.invoke.content.clone())?;
    let s = c.service;
    r.add(
        "service",
        Json::object([
            ("id", s.tag.into()),
            ("name", c.name().unwrap_or("unsupported_service").into()),
            ("tree", s.iso_json(b)),
        ]),
        s.header.start..s.end,
        "mms_confirmed_service_choice",
    )?;
    for f in fields.fields {
        r.add(
            f.name,
            f.value,
            f.start..f.end,
            "mms_confirmed_service_subset",
        )?;
    }
    for (code, range) in fields.issues {
        r.note(Status::Unsupported, code, range.start, range.end)?;
    }
    Ok(())
}

/// Append a direct or embedded MMS PDU. The BER offsets in root refer to b,
/// and b begins at base in the enclosing frame.
pub(super) fn project(mut d: Frame, b: &[u8], root: &Element, base: usize) -> Result<Frame> {
    let at = base + root.header.start;
    d = d.num("pdu_tag", root.identifier, at, at + 1);
    if matches!(root.tag, 0 | 1) {
        let shift = |mut error: pcap_evidence_core::Error| {
            error.offset += base as u64;
            error
        };
        let c = Confirmed::parse(b, root).map_err(shift)?;
        d = d.num(
            "invoke_id",
            c.id,
            base + c.invoke.content.start,
            base + c.invoke.content.end,
        );
        let fields = Fields::read(b, root, &c, base).map_err(shift)?;
        for (code, _) in fields.issues {
            if !d.issues.contains(&code) {
                d.issues.push(code);
            }
        }
        if !fields.fields.is_empty() {
            d.fields.extend(fields.fields);
            d.support = "implemented-partial";
            return Ok(d);
        }
    }
    if base == 0 {
        d.issues
            .push("mms_service_and_iso_presentation_layers_not_decoded");
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_envelope_and_nested_values_share_the_outer_origin() {
        let b = [0x30, 12, 0xa1, 10, 2, 1, 9, 0xa4, 5, 0xa1, 3, 0x85, 1, 43];
        let root = ber::envelope(&b).unwrap();
        let base = 11;
        let d = project(Frame::new(base + b.len()), &b, &root.children[0], base).unwrap();
        let field = |name| d.fields.iter().find(|f| f.name == name).unwrap();
        assert_eq!(field("pdu_tag").start, base + 2);
        assert_eq!(field("invoke_id").start, base + 6);
        assert_eq!(field("mms_service").start, base + 7);
        let f = field("mms_results");
        assert_eq!(f.start..f.end, base + 11..base + 14);
        let Json::Array(rows) = &f.value else {
            panic!("expected results")
        };
        use crate::depth::model::get;
        assert_eq!(get(&rows[0], "start"), Some(&Json::int(base + 11)));
        assert_eq!(get(&rows[0], "end"), Some(&Json::int(base + 14)));
        let Some(Json::Array(ranges)) = get(&rows[0], "field_ranges") else {
            panic!("expected ranges")
        };
        let scalar = ranges
            .iter()
            .find(|v| get(v, "name") == Some(&Json::string("value")))
            .unwrap();
        assert_eq!(get(scalar, "start"), Some(&Json::int(base + 13)));
        assert_eq!(get(scalar, "end"), Some(&Json::int(base + 14)));
    }
}
