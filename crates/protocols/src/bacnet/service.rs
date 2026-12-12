//! One service grammar for the product and depth observers. A response is
//! evidence of its own contents only. No invoke-ID pairing or device effects.
use super::depth::{application, tags, Apdu, Tag};
use super::value;
use crate::depth::model::{bad, Limits, Status};
use crate::framing::{
    service::{number as unsigned, take},
    Field, Frame,
};
use crate::report::{digest, range_json as span};
use pcap_evidence_core::{json::Json, Error, ErrorCode, Result};
use std::ops::Range;

#[derive(Clone, Copy)]
pub(super) enum Disposition {
    Observed,
    Opaque,
    Segmented,
    OpaqueValue,
}

impl Disposition {
    pub(super) fn note(self) -> Option<(Status, &'static str)> {
        match self {
            Self::Observed => None,
            Self::Opaque => Some((Status::Unsupported, "service_semantics_opaque")),
            Self::Segmented => Some((
                Status::Incomplete,
                "segmented_service_requires_scoped_reassembly",
            )),
            Self::OpaqueValue => Some((Status::Unsupported, "property_value_semantics_opaque")),
        }
    }
}

pub(super) struct Item {
    pub name: &'static str,
    pub value: Json,
    pub range: Range<usize>,
    pub basis: &'static str,
}

impl Item {
    pub(super) fn unsigned(name: &'static str, n: impl Into<u64>, range: Range<usize>) -> Self {
        Self {
            name,
            value: n.into().to_string().into(),
            range,
            basis: "wire_unsigned",
        }
    }
}

impl From<Item> for Field {
    fn from(f: Item) -> Self {
        Self {
            name: f.name,
            value: f.value,
            start: f.range.start,
            end: f.range.end,
        }
    }
}

pub(super) struct Observation {
    pub fields: Vec<Item>,
    pub tags: Option<Vec<Tag>>,
    pub disposition: Disposition,
    has_value: bool,
}

impl Observation {
    fn add(&mut self, name: &'static str, value: Json, range: Range<usize>, basis: &'static str) {
        self.fields.push(Item {
            name,
            value,
            range,
            basis,
        });
    }

    fn number(&mut self, name: &'static str, n: u64, range: Range<usize>) {
        self.fields.push(Item::unsigned(name, n, range));
    }

    fn label(&mut self, name: &'static str, label: Option<&'static str>, range: Range<usize>) {
        if let Some(label) = label {
            self.add(name, label.into(), range, "bacnet_identifier");
        }
    }

    fn object(&mut self, id: &Number) {
        self.number("object_type", id.value >> 22, id.range.clone());
        self.number("object_instance", id.value & 0x3fffff, id.range.clone());
        self.label(
            "object_type_name",
            value::object_name(id.value >> 22),
            id.range.clone(),
        );
    }

    fn value(&mut self, b: &[u8], container: &Tag, property: u64) -> Result<Json> {
        self.has_value = true;
        let value = value::property(b, container, property)?;
        if value.opaque {
            self.disposition = Disposition::OpaqueValue;
        }
        Ok(value.json)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Form {
    Application,
    Context,
    Constructed,
}

struct Number {
    value: u64,
    range: Range<usize>,
}

struct Cursor<'a> {
    b: &'a [u8],
    rest: &'a [Tag],
    end: usize,
}

impl<'a> Cursor<'a> {
    fn inside(&self, container: &'a Tag) -> Self {
        Self {
            b: self.b,
            rest: &container.children,
            end: container.value.end,
        }
    }

    fn at(&self) -> usize {
        self.rest.first().map_or(self.end, |t| t.range.start)
    }

    fn finish(&self) -> Result<()> {
        if !self.rest.is_empty() {
            return Err(bad(
                "bacnet_service",
                self.at(),
                "trailing or duplicated fields",
            ));
        }
        Ok(())
    }

    fn next_is(&self, number: u32) -> bool {
        self.rest
            .first()
            .is_some_and(|t| t.context && t.number == number)
    }

    fn expect(&mut self, form: Form, number: u32) -> Result<&'a Tag> {
        let Some((t, rest)) = self.rest.split_first() else {
            return Err(bad("bacnet_service", self.end, "missing service field"));
        };
        if t.number != number
            || t.context != (form != Form::Application)
            || t.constructed() != (form == Form::Constructed)
        {
            return Err(bad(
                "bacnet_service",
                t.range.start,
                "unexpected field or tag form",
            ));
        }
        self.rest = rest;
        Ok(t)
    }

    fn number(&mut self, form: Form, number: u32) -> Result<Number> {
        let t = self.expect(form, number)?;
        Ok(Number {
            value: unsigned(&self.b[t.value.clone()]).map_err(|mut e| {
                e.offset = t.value.start as u64;
                e
            })?,
            range: t.value.clone(),
        })
    }

    fn object(&mut self) -> Result<Number> {
        let id = self.number(Form::Context, 0)?;
        if id.range.len() != 4 {
            return Err(bad(
                "bacnet_object",
                id.range.start,
                "object identifier requires four octets",
            ));
        }
        Ok(id)
    }

    fn optional(&mut self, number: u32) -> Result<Option<Number>> {
        self.next_is(number)
            .then(|| self.number(Form::Context, number))
            .transpose()
    }

    fn error_pair(&mut self) -> Result<(Number, Number)> {
        let class = self.number(Form::Application, 9)?;
        let code = self.number(Form::Application, 9)?;
        if class.value > 65535 || code.value > 65535 {
            return Err(bad(
                "bacnet_error",
                class.range.start,
                "error enumeration exceeds 16 bits",
            ));
        }
        self.finish()?;
        Ok((class, code))
    }
}

fn who_is(c: &mut Cursor<'_>, out: &mut Observation) -> Result<()> {
    if !c.rest.is_empty() {
        let low = c.number(Form::Context, 0)?;
        let high = c.number(Form::Context, 1)?;
        if low.value > high.value || high.value > 0x3fffff {
            return Err(bad(
                "who_is_range",
                low.range.start,
                "invalid device interval",
            ));
        }
        out.number("device_instance_low", low.value, low.range);
        out.number("device_instance_high", high.value, high.range);
    }
    Ok(())
}

fn i_am(c: &mut Cursor<'_>, out: &mut Observation) -> Result<()> {
    let id = c.number(Form::Application, 12)?;
    let size = c.number(Form::Application, 2)?;
    let segmentation = c.number(Form::Application, 9)?;
    let vendor = c.number(Form::Application, 2)?;
    if id.value >> 22 != 8 || id.value & 0x3fffff == 0x3fffff {
        return Err(bad(
            "i_am_object",
            id.range.start,
            "expected a device object",
        ));
    }
    if size.value == 0 || segmentation.value > 3 || vendor.value > 65535 {
        return Err(bad(
            "i_am_fields",
            size.range.start,
            "invalid I-Am declaration",
        ));
    }
    out.object(&id);
    out.number("maximum_apdu", size.value, size.range);
    out.number(
        "segmentation_supported",
        segmentation.value,
        segmentation.range,
    );
    out.number("vendor_id", vendor.value, vendor.range);
    Ok(())
}

fn single(c: &mut Cursor<'_>, out: &mut Observation, kind: u8, service: Service) -> Result<()> {
    out.object(&c.object()?);
    let id = c.number(Form::Context, 1)?;
    out.number("property_identifier", id.value, id.range.clone());
    out.label("property_name", value::property_name(id.value), id.range);
    if let Some(index) = c.optional(2)? {
        out.number("property_array_index", index.value, index.range);
    }
    if kind == 3 || service == Service::Write {
        let container = c.expect(Form::Constructed, 3)?;
        let range = container.value.clone();
        out.add(
            "property_value_tags",
            value::trace(container)?,
            range.clone(),
            "bacnet_tag_trace",
        );
        out.add(
            "property_value_sha256",
            digest(&c.b[range.clone()]),
            range.clone(),
            "sha256",
        );
        let value = out.value(c.b, container, id.value)?;
        out.add("property_value", value, range, "bacnet_application_value");
    }
    if service == Service::Write {
        let Some(priority) = c.optional(4)? else {
            return Ok(());
        };
        if !(1..=16).contains(&priority.value) {
            return Err(bad(
                "write_priority",
                priority.range.start,
                "priority outside 1..16",
            ));
        }
        out.number("write_priority", priority.value, priority.range);
    }
    Ok(())
}

fn reference(c: &mut Cursor<'_>, out: &mut Observation, ack: bool) -> Result<Json> {
    let start = c.at();
    let base = if ack { 2 } else { 0 };
    let id = c.number(Form::Context, base)?;
    let mut fields = vec![
        ("property_identifier", id.value.to_string().into()),
        ("property_range", span(&id.range)),
    ];
    if let Some(name) = value::property_name(id.value) {
        fields.push(("property_name", name.into()));
    }
    if let Some(index) = c.optional(base + 1)? {
        fields.push(("array_index", index.value.to_string().into()));
        fields.push(("index_range", span(&index.range)));
    }
    if ack {
        if c.next_is(5) {
            let error = c.expect(Form::Constructed, 5)?;
            let (class, code) = c.inside(error).error_pair()?;
            if let Some(name) = value::error_class_name(class.value) {
                fields.push(("error_class_name", name.into()));
            }
            if let Some(name) = value::error_code_name(code.value) {
                fields.push(("error_code_name", name.into()));
            }
            fields.extend([
                ("error_class", class.value.to_string().into()),
                ("error_class_range", span(&class.range)),
                ("error_code", code.value.to_string().into()),
                ("error_code_range", span(&code.range)),
            ]);
        } else {
            let container = c.expect(Form::Constructed, 4)?;
            fields.push(("property_value", out.value(c.b, container, id.value)?));
            fields.push(("value_range", span(&container.value)));
        }
    }
    fields.push(("range", span(&(start..c.at()))));
    Ok(Json::object(fields))
}

/// Preserve list order, duplicates, per-result access errors and the valid
/// empty OPTIONAL result list (ASHRAE 135-2016 addendum bl, section 2).
fn multiple(c: &mut Cursor<'_>, out: &mut Observation, ack: bool) -> Result<()> {
    let start = c.at();
    let mut groups = Vec::new();
    let mut count = 0;
    while !c.rest.is_empty() {
        if groups.len() >= 64 {
            return Err(Error::limit("bacnet_access_objects"));
        }
        let begin = c.at();
        let object = c.object()?;
        let list = c.expect(Form::Constructed, 1)?;
        let mut items = c.inside(list);
        let mut entries = Vec::new();
        while !items.rest.is_empty() {
            if count >= 256 {
                return Err(Error::limit("bacnet_access_properties"));
            }
            count += 1;
            entries.push(reference(&mut items, out, ack)?);
        }
        if !ack && entries.is_empty() {
            return Err(bad(
                "bacnet_access",
                list.range.start,
                "missing property references",
            ));
        }
        groups.push(Json::object([
            ("object_type", (object.value >> 22).to_string().into()),
            (
                "object_instance",
                (object.value & 0x3fffff).to_string().into(),
            ),
            (
                "object_type_name",
                value::object_name(object.value >> 22).map_or(Json::Null, Json::from),
            ),
            ("object_range", span(&object.range)),
            ("properties", Json::Array(entries)),
            ("range", span(&(begin..c.at()))),
        ]));
    }
    if groups.is_empty() {
        return Err(bad("bacnet_access", start, "missing read access list"));
    }
    let name = if ack {
        "read_access_results"
    } else {
        "read_access_specifications"
    };
    out.add(
        name,
        Json::Array(groups),
        start..c.at(),
        "bacnet_read_access_list",
    );
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum Service {
    IAm,
    WhoIs,
    Read,
    ReadMultiple,
    Write,
}

impl Service {
    fn select(a: &Apdu) -> Option<Self> {
        match (a.kind, a.service?) {
            (1, 0) => Some(Self::IAm),
            (1, 8) => Some(Self::WhoIs),
            (0 | 3 | 5, 12) => Some(Self::Read),
            (0 | 3 | 5, 14) => Some(Self::ReadMultiple),
            (0 | 2 | 5, 15) => Some(Self::Write),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::IAm => "I-Am",
            Self::WhoIs => "Who-Is",
            Self::Read => "ReadProperty",
            Self::ReadMultiple => "ReadPropertyMultiple",
            Self::Write => "WriteProperty",
        }
    }
}

pub(super) fn observe(b: &[u8], a: &Apdu, l: &Limits) -> Result<Observation> {
    let mut out = Observation {
        fields: Vec::new(),
        tags: None,
        disposition: Disposition::Observed,
        has_value: false,
    };
    let name = match a.kind {
        0 => "confirmed-request",
        1 => "unconfirmed-request",
        2 => "simple-ack",
        3 => "complex-ack",
        4 => "segment-ack",
        5 => "error",
        6 => "reject",
        _ => "abort",
    };
    out.label("apdu_name", Some(name), a.at..a.at + 1);
    let service = Service::select(a);
    if a.kind == 0 {
        out.add(
            "segmented_response_accepted",
            (b[a.at] & 2 != 0).into(),
            a.at..a.at + 1,
            "wire_bit",
        );
        let capabilities = a.at + 1..a.at + 2;
        out.number(
            "max_segments_code",
            u64::from(b[a.at + 1] >> 4),
            capabilities.clone(),
        );
        out.number("max_apdu_code", u64::from(b[a.at + 1] & 15), capabilities);
    }
    if let Some(id) = a.invoke {
        let offset = a.at + if a.kind == 0 { 2 } else { 1 };
        out.number("invoke_id", u64::from(id), offset..offset + 1);
    }
    if let Some(choice) = a.service {
        let range = a.payload.start - 1..a.payload.start;
        out.number("service_choice", u64::from(choice), range.clone());
        out.label("service_name", service.map(Service::as_str), range);
    }
    if let Some(sequence) = a.sequence {
        out.add(
            "segment",
            Json::object([
                ("sequence", sequence.into()),
                ("window", a.window.map_or(Json::Null, Json::from)),
                ("more", a.more.into()),
            ]),
            a.at..a.payload.start,
            "apdu_segmentation_header",
        );
        if a.kind != 4 {
            out.disposition = Disposition::Segmented;
        } else {
            out.add(
                "negative_ack",
                (b[a.at] & 2 != 0).into(),
                a.at..a.at + 1,
                "wire_bit",
            );
            out.add(
                "server",
                (b[a.at] & 1 != 0).into(),
                a.at..a.at + 1,
                "wire_bit",
            );
        }
        return Ok(out);
    }
    if matches!(a.kind, 6 | 7) {
        out.number(
            "reject_or_abort_reason",
            u64::from(b[a.at + 2]),
            a.at + 2..a.at + 3,
        );
        if a.kind == 7 {
            out.add(
                "server",
                (b[a.at] & 1 != 0).into(),
                a.at..a.at + 1,
                "wire_bit",
            );
        }
        return Ok(out);
    }
    let Some(service) = service else {
        out.disposition = Disposition::Opaque;
        return Ok(out);
    };
    if a.kind == 2 {
        return Ok(out);
    }
    let tree = tags(b, a.payload.start, l).map_err(|mut error| {
        // The envelope fixed the NPDU end. A tag cannot continue into the
        // next packet or a link trailer.
        if error.code == ErrorCode::Truncated {
            error.code = ErrorCode::ProtocolFraming;
        }
        error
    })?;
    let mut c = Cursor {
        b,
        rest: &tree,
        end: b.len(),
    };
    match service {
        Service::IAm => i_am(&mut c, &mut out)?,
        Service::WhoIs => who_is(&mut c, &mut out)?,
        _ if a.kind == 5 => {
            let (class, code) = c.error_pair()?;
            out.label(
                "error_class_name",
                value::error_class_name(class.value),
                class.range.clone(),
            );
            out.label(
                "error_code_name",
                value::error_code_name(code.value),
                code.range.clone(),
            );
            out.number("error_class", class.value, class.range);
            out.number("error_code", code.value, code.range);
        }
        Service::ReadMultiple => multiple(&mut c, &mut out, a.kind == 3)?,
        Service::Read | Service::Write => single(&mut c, &mut out, a.kind, service)?,
    }
    c.finish()?;
    out.tags = Some(tree);
    Ok(out)
}

/// Extend a framed BACnet/IP unit before the product facade checks duplicate
/// field names and extents. Each field refers to the original BVLC unit.
pub fn extend_bacnet_ip(bytes: &[u8], decoded: &mut Frame) -> Result<()> {
    let b = take(bytes, 0, decoded.consumed)?;
    let Some(a) = application(b)? else {
        return Ok(());
    };
    extend_service(b, &a, decoded)
}

pub(super) fn extend_service(b: &[u8], a: &Apdu, decoded: &mut Frame) -> Result<()> {
    // These bounds apply to one APDU. A configured depth budget is handled
    // separately by the depth reader, which calls observe directly.
    let observation = observe(b, a, &Limits::default()).map_err(|e| {
        if e.code == ErrorCode::LimitExceeded {
            crate::framing::bad(e.field, "unit exceeds fixed BACnet decoder bounds")
        } else {
            e
        }
    })?;
    decoded
        .fields
        .extend(observation.fields.into_iter().map(Field::from));
    match observation.disposition {
        Disposition::Opaque => return Ok(()),
        Disposition::Segmented => {
            decoded
                .issues
                .push("segmented_bacnet_service_requires_reassembly");
            return Ok(());
        }
        Disposition::OpaqueValue => decoded.issues.push("property_value_semantics_opaque"),
        Disposition::Observed => {}
    }
    if observation.has_value {
        decoded
            .issues
            .push("property_value_type_and_device_effect_not_established");
    }
    decoded.support = "implemented-partial";
    decoded
        .issues
        .retain(|issue| *issue != "bacnet_service_and_object_semantics_opaque");
    decoded
        .issues
        .push("bacnet_service_subset_not_device_semantics");
    crate::framing::service::n(
        decoded,
        "service_payload_start",
        a.payload.start as u64,
        a.at,
        a.payload.start,
    );
    Ok(())
}
