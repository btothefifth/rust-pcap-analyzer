//! Only protocol reports define wire fields. Subranges are projected back
//! through the sweep so that duplicate witnesses survive normalization.
use super::*;
use crate::observed::Layer;
use pcap_evidence::{
    correlate::Transaction,
    engine::{Analysis, ApplicationData},
};
use pcap_evidence_core::sealed;
use pcap_evidence_protocols::{
    dnp3, modbus,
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
fn project(
    out: &mut Vec<Field>,
    book: &mut Book<'_>,
    layer: &Layer,
    report: Report<'_>,
    role: &str,
    direction: usize,
) -> Result<()> {
    for (record, item) in report.records().iter().enumerate() {
        for (position, f) in item.fields().iter().enumerate() {
            // The wire address is observed. An ordinal-adjusted register
            // address belongs to a separate reference below.
            if f.basis() == "starting_address_plus_record_ordinal" {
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
    groups: &mut Vec<super::overlay::Group>,
) -> Result<Vec<Field>> {
    let mut out = Vec::new();
    for (role, refs) in [
        ("request", &t.requests),
        ("response", &t.responses),
        ("unknown", &t.unclassified),
    ] {
        for r in refs {
            let app = &a.applications()[r.application];
            let begin = out.len();
            let mut add = |report| project(&mut out, book, layer, report, role, app.direction);
            match &app.data {
                ApplicationData::Modbus(m) => {
                    let msg = &m.messages[r.message];
                    add(modbus::fields::decode(
                        msg.raw(),
                        msg.role(),
                        Limits::default(),
                    )?)?;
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
                ApplicationData::Dnp3(d) => {
                    let msg = &d.messages()[r.message];
                    for &idx in msg.fragments() {
                        let frag = &d.fragments()[idx];
                        add(dnp3::workflow::application(frag.raw(), Limits::default())?)?;
                    }
                    if msg.fragments().len() > 1 && !msg.objects().is_empty() {
                        add(dnp3::objects::decode(
                            msg.objects(),
                            dnp3::objects::Context::from_function(msg.function()),
                            Limits::default(),
                        )?)?;
                    }
                }
                _ => return Err(bad("application")),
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
