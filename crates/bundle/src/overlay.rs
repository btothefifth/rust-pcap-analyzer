//! An optional model sees a bounded list of decoded words. It cannot
//! change the decoder's fields or establish an absent read address.
use super::*;
use model::{Maps, Selection};
use pcap_evidence_core::{sealed, tcp::FlowResult, wire::Endpoint};
use pcap_evidence_index::config::IndexEncoder;
use pcap_evidence_protocols::modbus::registers::{convert, Conversion, RegisterField};
use reference::Model;
use std::ops::Range;

pub(super) struct Group {
    pub fields: Range<usize>,
    pub role: &'static str,
    pub direction: usize,
    pub function: u8,
    pub unit: u8,
    pub first: u64,
}
impl Group {
    fn read(&self) -> bool {
        self.role == "response"
    }
    fn instant(&self, book: &Book<'_>) -> Option<i128> {
        book.packets
            .get(self.first as usize - 1)?
            .instant
            .as_ref()?
            .parse()
            .ok()
    }
    fn space(&self) -> &'static str {
        if self.function == 4 {
            "input"
        } else {
            "holding"
        }
    }
}
struct Observed<'a> {
    field: &'a Field,
    address: Option<u32>,
    basis: Option<Digest>,
}

struct Assignment<'a> {
    group: &'a Group,
    selection: Selection<'a>,
    request: Option<i128>,
    response: Option<i128>,
    context: Digest,
    file: Digest,
}
fn optional(text: Option<&str>) -> J {
    text.map_or(J::Null, J::string)
}

#[derive(Default)]
struct Reading {
    bits: Option<String>,
    raw: Option<String>,
    value: Option<String>,
    conversion: &'static str,
}
fn engineering(field: &RegisterField, words: &[Observed<'_>]) -> Result<Reading> {
    let mut wire = Vec::with_capacity(8);
    for word in words {
        let J::Number(n) = word.field.value else {
            return Err(bad("register_value"));
        };
        wire.extend_from_slice(
            &u16::try_from(n)
                .map_err(|_| bad("register_value"))?
                .to_be_bytes(),
        );
    }
    let (bits, converted) = convert(field, &wire)?;
    let conversion = converted.label();
    let (raw, value) = match converted {
        Conversion::Rational {
            raw,
            numerator,
            denominator,
        } => (
            Some(raw.to_string()),
            Some(if denominator == 1 {
                numerator.to_string()
            } else {
                format!("{numerator}/{denominator}")
            }),
        ),
        Conversion::Float { raw, scaled } => (
            raw.is_finite().then(|| raw.to_string()),
            scaled.map(|n| n.to_string()),
        ),
    };
    Ok(Reading {
        bits: Some(format!("{bits:0width$x}", width = wire.len() * 2)),
        raw,
        value,
        conversion,
    })
}

impl Assignment<'_> {
    fn row(
        &self,
        book: &mut Book<'_>,
        words: &[Observed<'_>],
        field: Option<&RegisterField>,
        reason: Option<&str>,
    ) -> Result<J> {
        let s = &self.selection;
        let reading = match (field, reason) {
            (Some(f), None) => engineering(f, words)?,
            _ => Reading::default(),
        };
        let address = words[0].address;
        let status = if reason.is_some() {
            "unavailable"
        } else {
            "interpreted"
        };
        let refs: Vec<_> = words.iter().map(|w| w.field.reference).collect();
        let inputs = words
            .iter()
            .flat_map(|w| std::iter::once(w.field.reference).chain(w.basis))
            .collect();
        let time =
            |value: Option<i128>| value.map_or_else(|| "unknown".to_string(), |n| n.to_string());
        let mut params = BTreeMap::from([
            ("conversion".into(), reading.conversion.to_string()),
            ("role".into(), self.group.role.into()),
            ("function".into(), self.group.function.to_string()),
            ("unit".into(), self.group.unit.to_string()),
            ("space".into(), self.group.space().into()),
            ("request_unix_ns".into(), time(self.request)),
            ("observation".into(), name(&self.context)),
            ("map_file".into(), name(&self.file)),
        ]);
        if self.group.read() {
            params.insert("response_unix_ns".into(), time(self.response));
        }
        if let Some(v) = s.response {
            params.insert("response_map_sha256".into(), name(&v.sha256));
        }
        if let Some(f) = field {
            params.insert("field".into(), f.name.clone());
        }
        let mut output = IndexEncoder::default();
        output.text(status)?;
        output.text(reason.unwrap_or(""))?;
        output.option_u32(address);
        for text in [&reading.bits, &reading.raw, &reading.value] {
            output.text(text.as_deref().unwrap_or(""))?;
        }
        let model = s.request.map(|v| Model {
            id: v.identifier.clone(),
            version: v.version.clone(),
            sha256: v.sha256,
            scope: name(&self.context),
            time_rule: format!("first_request_packet:{}", time(self.request)),
        });
        let id = book.insert(Reference::Derived(Derived {
            kind: Kind::Interpretation,
            component: PRODUCER.into(),
            version: VERSION.into(),
            profile_sha256: book.profile,
            model,
            inputs,
            parameters: params,
            output_sha256: sealed::digest(&[b"pcap-evidence.interpretation.v2\0", &output.0]),
        }))?;
        Ok(J::object([
            ("reference", name(&id).into()),
            ("field_references", ids(&refs)),
            ("role", self.group.role.into()),
            ("space", self.group.space().into()),
            ("status", status.into()),
            ("reason", optional(reason)),
            ("name", optional(field.map(|f| f.name.as_str()))),
            ("unit", optional(field.map(|f| f.unit.as_str()))),
            ("address", address.map_or(J::Null, J::from)),
            ("value", optional(reading.value.as_deref())),
            ("raw_bits", optional(reading.bits.as_deref())),
            ("raw_decimal", optional(reading.raw.as_deref())),
            (
                "conversion",
                optional(reason.is_none().then_some(reading.conversion)),
            ),
            ("map_id", optional(s.request.map(|v| v.identifier.as_str()))),
            ("version", optional(s.request.map(|v| v.version.as_str()))),
            (
                "response_version",
                optional(s.response.map(|v| v.version.as_str())),
            ),
            (
                "map_sha256",
                s.request.map_or(J::Null, |v| name(&v.sha256).into()),
            ),
            ("matched_scope", optional(s.scope.as_deref())),
            ("request_unix_ns", J::opt_int(self.request)),
            ("response_unix_ns", J::opt_int(self.response)),
        ]))
    }

    fn project(&self, book: &mut Book<'_>, words: &[Observed<'_>], out: &mut Vec<J>) -> Result<()> {
        if let Some(reason) = self.selection.reason {
            out.push(self.row(book, words, None, Some(reason))?);
            return Ok(());
        }
        let v = self.selection.request.ok_or_else(|| bad("map_selection"))?;
        let entries = if self.group.function == 4 {
            &v.input
        } else {
            &v.holding
        };
        let start = words[0].address.ok_or_else(|| bad("register_address"))?;
        let end = start + words.len() as u32;
        let before = out.len();
        for f in &entries.fields {
            let base = u32::from(f.address);
            let limit = base + f.scalar.words() as u32;
            let (left, right) = (start.max(base), end.min(limit));
            if left >= right {
                continue;
            }
            let selected = &words[(left - start) as usize..(right - start) as usize];
            let partial =
                (left != base || right != limit).then_some("model_field_not_fully_observed");
            out.push(self.row(book, selected, Some(f), partial)?);
        }
        if before == out.len() {
            out.push(self.row(book, words, None, Some("no_matching_field"))?);
        }
        Ok(())
    }
}

fn observation(flow: &FlowResult, point: &str, server: Endpoint) -> Result<Digest> {
    let scope = &flow.key.scope;
    let mut e = IndexEncoder::default();
    e.text(point)?;
    server.encode(&mut e);
    e.u32(scope.section);
    e.u32(scope.interface);
    e.option_u32(scope.link_interface);
    e.u32(scope.vlans.len() as u32);
    for &tag in &scope.vlans {
        e.u16(tag);
    }
    e.u32(scope.tunnel.len() as u32);
    for hop in scope.tunnel.hops() {
        hop.encode(&mut e)?;
    }
    Ok(sealed::digest(&[
        b"pcap-evidence.observation-scope.v1\0",
        &e.0,
    ]))
}

pub(super) fn apply(
    book: &mut Book<'_>,
    groups: &[Group],
    fields: &[Field],
    flow: &FlowResult,
    maps: &Maps,
    point: &str,
) -> Result<Vec<J>> {
    let mut out = vec![];
    let paired = groups.iter().find(|g| g.role == "request");
    for group in groups {
        if !matches!(
            (group.role, group.function),
            ("request", 6 | 16 | 23) | ("response", 3 | 4 | 23)
        ) {
            continue;
        }
        let message = &fields[group.fields.clone()];
        let mut words = vec![];
        for f in message {
            if group.function == 6 && f.name == "wire_value" {
                let address = message
                    .iter()
                    .find(|f| f.name == "address_zero_based")
                    .ok_or_else(|| bad("write_address"))?;
                let J::Number(n) = address.value else {
                    return Err(bad("write_address"));
                };
                words.push(Observed {
                    field: f,
                    address: Some(n as u32),
                    basis: Some(address.reference),
                });
            } else if f.name == "register_u16" {
                words.push(Observed {
                    field: f,
                    address: f.address,
                    basis: f.address_reference,
                });
            }
        }
        if words.is_empty() {
            continue;
        }
        let read = group.read();
        let no_address = words
            .iter()
            .any(|w| w.address.is_none() || w.basis.is_none());
        let request = if no_address {
            None
        } else if read {
            paired.and_then(|g| g.instant(book))
        } else {
            group.instant(book)
        };
        let response = if read { group.instant(book) } else { None };
        let server = if (group.direction == 0) == read {
            flow.key.a
        } else {
            flow.key.b
        };
        let selection = if no_address {
            for word in &mut words {
                word.address = None;
                word.basis = None;
            }
            Selection {
                reason: Some("address_not_established"),
                ..Default::default()
            }
        } else {
            maps.select(
                server,
                group.unit,
                point,
                &flow.key.scope,
                request,
                read.then_some(response),
            )
        };
        let assignment = Assignment {
            group,
            selection,
            request,
            response,
            context: observation(flow, point, server)?,
            file: maps.sha256(),
        };
        assignment.project(book, &words, &mut out)?;
    }
    Ok(out)
}
