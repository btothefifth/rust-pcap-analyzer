//! Only protocol reports define wire fields. Subranges are projected back
//! through the sweep so that duplicate witnesses survive normalization.
use super::*;
use crate::observed::Layer;
use pcap_evidence::{
    correlate::{MessageRef, Transaction},
    engine::{Analysis, ApplicationData},
};
use pcap_evidence_core::{provenance::EvidenceBytes, sealed};
use pcap_evidence_protocols::{
    dnp3, iec104, modbus,
    report::{Limits, Report, Value},
};

fn digest(v: &Value) -> Digest {
    let bytes = match v {
        Value::Unsigned(n) | Value::Milliseconds48(n) | Value::Float64Bits(n) => {
            n.to_le_bytes().to_vec()
        }
        Value::Signed(n) => n.to_le_bytes().to_vec(),
        Value::Boolean(b) => vec![u8::from(*b)],
        Value::RelativeMilliseconds16(n) => n.to_le_bytes().to_vec(),
        Value::Float32Bits(n) => n.to_le_bytes().to_vec(),
        Value::OctetsSha256 { length, digest } => {
            [&(*length as u64).to_le_bytes()[..], digest].concat()
        }
    };
    sealed::digest(&[b"pcap-evidence.field.v1\0", v.kind().as_bytes(), &bytes])
}
/// What the link header of a DNP3 message adds to its fields. The others describe the frame.
const LINK: [&str; 3] = ["direction_bit", "source", "destination"];
/// Places that a bundle keeps free beside the fields, for the bytes around its messages.
const SPARE: usize = 128;

/// A report on bytes of a message, and the names of the fields it adds, if not all.
type Part<'a> = (Report<'a>, Option<&'static [&'static str]>);

/// The reports on one message. The last one reads its objects.
fn reports(data: &ApplicationData, message: usize) -> Result<Vec<Part<'_>>> {
    let limits = Limits::default;
    Ok(match data {
        ApplicationData::Modbus(m) => {
            let m = &m.messages[message];
            let report = modbus::fields::decode(m.raw(), m.role(), limits())?;
            vec![(report, None)]
        }
        ApplicationData::Dnp3(d) => {
            let m = &d.messages()[message];
            let fragments = || m.fragments().iter().map(|&i| &d.fragments()[i]);
            let mut out = vec![];
            // All frames of a message have the same addresses.
            let mut frames = fragments().flat_map(|f| f.frames());
            if let Some(frame) = frames.next().and_then(|&i| d.frames().get(i)) {
                let link = dnp3::workflow::link(frame.raw(), limits())?;
                out.push((link, Some(&LINK[..])));
            }
            for fragment in fragments() {
                let report = dnp3::workflow::application(fragment.raw(), limits())?;
                out.push((report, None));
            }
            if m.fragments().len() > 1 && !m.objects().is_empty() {
                let context = dnp3::objects::Context::from_function(m.function());
                let report = dnp3::objects::decode(m.objects(), context, limits())?;
                out.push((report, None));
            }
            out
        }
        ApplicationData::Iec104(m) => {
            let raw = m.messages[message].raw();
            vec![(iec104::semantic::decode_report(raw, limits())?, None)]
        }
        _ => return Err(bad("application")),
    })
}

fn sides(t: &Transaction) -> [(&'static str, &[MessageRef]); 3] {
    [
        ("request", &t.requests),
        ("response", &t.responses),
        ("unknown", &t.unclassified),
    ]
}

/// The bytes of messages that no field describes.
#[derive(Default)]
pub(super) struct Unread {
    /// Their places in the stream of each direction, and why.
    pub places: [Vec<(std::ops::Range<i64>, &'static str)>; 2],
    /// How many records of a message have fields, if the bundle has no room for all.
    kept: BTreeMap<(usize, usize), usize>,
}

/// Where the last byte of a message ends in the stream.
fn end(data: &ApplicationData, message: usize) -> Option<i64> {
    let after = |at: i64, raw: &EvidenceBytes| at + raw.len() as i64;
    match data {
        ApplicationData::Dnp3(d) => {
            let fragments = d.messages()[message].fragments().iter();
            let frames = fragments.flat_map(|&i| d.fragments()[i].frames());
            let frames = frames.filter_map(|&i| d.frames().get(i));
            frames.map(|f| after(f.stream_offset(), f.raw())).max()
        }
        ApplicationData::Iec104(m) => {
            let m = &m.messages[message];
            Some(after(m.stream_offset(), m.raw()))
        }
        _ => None,
    }
}

/// Why a message says less than it announces, if nothing in its own bytes tells.
fn shortened(data: &ApplicationData, message: usize) -> Option<&'static str> {
    match data {
        ApplicationData::Dnp3(d) if !d.messages()[message].complete() => {
            Some("application_fragments_missing")
        }
        _ => None,
    }
}

/// The places that the fields of a report take in a bundle: one each, and one for the bytes
/// that they were read from in each copy of the packet.
struct Room {
    left: usize,
    copies: usize,
}
impl Room {
    fn new(layer: &Layer, messages: &[&EvidenceBytes]) -> Self {
        let touched: BTreeSet<_> = messages.iter().flat_map(|m| layer.touched(m)).collect();
        let copies = || touched.iter().map(|&i| layer.ranges[i].witnesses.len());
        Self {
            left: MAX_REFERENCES.saturating_sub(SPARE + copies().sum::<usize>()),
            copies: copies().max().unwrap_or(1),
        }
    }

    /// How many records of a report there is room for.
    fn take(&mut self, (report, only): &Part<'_>) -> usize {
        let mut seen = BTreeSet::new();
        let spans = report.source().spans();
        for (n, record) in report.records().iter().enumerate() {
            let mut cost = 0;
            for f in record.fields() {
                if only.is_some_and(|names| !names.contains(&f.name())) {
                    continue;
                }
                let (start, end) = (f.range().start, f.range().end);
                cost += 1;
                if seen.insert((start, end)) {
                    let first = spans.partition_point(|s| s.end <= start);
                    let held = spans[first..].iter().take_while(|s| s.start < end);
                    cost += held.count() * self.copies;
                }
            }
            match self.left.checked_sub(cost) {
                Some(left) => self.left = left,
                None => return n,
            }
        }
        report.records().len()
    }
}

/// What the evidence of the candidates of one flow cannot say about their messages. Modbus
/// has an own rule: a message with an unknown function has no fields of its data.
pub(super) fn unread(a: &Analysis, group: &[&Transaction], layer: &Layer) -> Result<Unread> {
    let mut out = Unread::default();
    for t in group.iter().filter(|t| t.protocol != "modbus") {
        let mut room = Room::new(layer, &scope::messages(a, t)?);
        for r in sides(t).into_iter().flat_map(|(_, refs)| refs) {
            let app = &a.applications()[r.application];
            let parts = reports(&app.data, r.message)?;
            let mut kept = usize::MAX;
            for part in &parts {
                kept = room.take(part);
            }
            let Some((last, _)) = parts.last() else {
                continue;
            };
            let stop = match last.records().get(kept) {
                Some(record) => {
                    out.kept.insert((r.application, r.message), kept);
                    room.left = 0;
                    Some((record.range().start, "evidence_references"))
                }
                None => last.stopped().or_else(|| {
                    let why = shortened(&app.data, r.message)?;
                    Some((last.source().len(), why))
                }),
            };
            let Some((at, reason)) = stop else { continue };
            let rest = last.source().slice(at..last.source().len())?;
            let end = end(&app.data, r.message).ok_or_else(|| bad("field_range"))?;
            // If more should follow, its last byte says where.
            let start = match rest.is_empty() {
                true => end - 1,
                false => layer.offset(&rest).ok_or_else(|| bad("field_range"))?,
            };
            out.places[app.direction].push((start..end, reason));
        }
    }
    Ok(out)
}

fn project(
    out: &mut Vec<Field>,
    book: &mut Book<'_>,
    layer: &Layer,
    (report, only): &Part<'_>,
    kept: usize,
    (role, direction): (&str, usize),
) -> Result<()> {
    for (record, item) in report.records().iter().enumerate().take(kept) {
        for (position, f) in item.fields().iter().enumerate() {
            // The wire address is observed. An ordinal-adjusted register
            // address belongs to a separate reference below.
            if f.basis() == "starting_address_plus_record_ordinal"
                || only.is_some_and(|names| !names.contains(&f.name()))
            {
                continue;
            }
            let bytes = report.source().slice(f.range())?;
            let witnesses = layer.field(book, &bytes)?;
            let mut params = BTreeMap::from([
                ("record".into(), item.kind().into()),
                ("position".into(), position.to_string()),
                ("ordinal".into(), record.to_string()),
                ("role".into(), role.into()),
                ("direction".into(), direction.to_string()),
                ("name".into(), f.name().into()),
                ("value_type".into(), f.value().kind().into()),
                ("basis".into(), f.basis().into()),
            ]);
            if let Some(bit) = f.bit() {
                params.insert("bit".into(), bit.to_string());
            }
            let reference =
                book.derived(Kind::Field, witnesses.clone(), params, digest(f.value()))?;
            let value = match f.value() {
                Value::Unsigned(n) if *n <= u64::from(u32::MAX) => J::Number(*n),
                v => v.json(),
            };
            out.push(Field {
                name: f.name().into(),
                role: role.into(),
                value,
                reference,
                witnesses,
                address: None,
                address_reference: None,
            });
        }
    }
    Ok(())
}
pub(super) fn collect(
    a: &Analysis,
    t: &Transaction,
    book: &mut Book<'_>,
    layer: &Layer,
    unread: &Unread,
    groups: &mut Vec<super::overlay::Group>,
) -> Result<Vec<Field>> {
    let mut out = Vec::new();
    for (role, refs) in sides(t) {
        for r in refs {
            let app = &a.applications()[r.application];
            let begin = out.len();
            let parts = reports(&app.data, r.message)?;
            let kept = unread.kept.get(&(r.application, r.message)).copied();
            for (i, part) in parts.iter().enumerate() {
                let kept = kept.filter(|_| i + 1 == parts.len()).unwrap_or(usize::MAX);
                let of = (role, app.direction);
                project(&mut out, book, layer, part, kept, of)?;
            }
            if let ApplicationData::Modbus(m) = &app.data {
                let msg = &m.messages[r.message];
                groups.push(super::overlay::Group {
                    fields: begin..out.len(),
                    role,
                    direction: app.direction,
                    unit: msg.unit(),
                    function: msg.function(),
                    first: msg
                        .raw()
                        .spans()
                        .iter()
                        .map(|s| s.packet.frame)
                        .min()
                        .ok_or_else(|| bad("message_source"))?,
                });
            }
        }
    }
    Ok(out)
}
pub(super) fn addresses(
    book: &mut Book<'_>,
    fields: &mut [Field],
    pair: Option<Digest>,
) -> Result<()> {
    let mut write = None;
    let mut read = None;
    let mut reads = 0;
    let mut writes = 0;
    for f in fields {
        if f.role == "request" {
            if let J::Number(n) = f.value {
                let item = (n as u32, f.reference);
                match f.name.as_str() {
                    "read_start_zero_based" => {
                        read = Some(item);
                        reads = 0;
                    }
                    "write_start_zero_based" => {
                        write = Some(item);
                        writes = 0;
                    }
                    "starting_address_zero_based" => {
                        write = Some(item);
                        read = Some(item);
                        reads = 0;
                        writes = 0;
                    }
                    _ => {}
                }
            }
        }
        if f.name != "register_u16" {
            continue;
        }
        let mut inputs = vec![];
        let (first, ordinal) = match f.role.as_str() {
            "request" => (write, &mut writes),
            "response" if pair.is_some() => (read, &mut reads),
            _ => continue,
        };
        let Some((base, input)) = first else { continue };
        inputs.push(input);
        if let ("response", Some(id)) = (f.role.as_str(), pair) {
            inputs.push(id);
        }
        let value = base
            .checked_add(*ordinal)
            .filter(|x| *x <= 65535)
            .ok_or_else(|| bad("address"))?;
        f.address = Some(value);
        f.address_reference = Some(book.derived(
            Kind::Address,
            inputs,
            BTreeMap::from([
                ("role".into(), f.role.clone()),
                ("ordinal".into(), ordinal.to_string()),
            ]),
            sealed::digest(&[b"pcap-evidence.address.v1\0", &value.to_le_bytes()]),
        )?);
        *ordinal += 1;
    }
    Ok(())
}
