//! Data Sets use only unique, earlier templates from this same datagram.
use super::{
    templates::{Catalog, Spec, Template, TemplateError},
    Set, Version,
};
use crate::{
    framing::{be16, over_bound},
    json::Json,
    Result,
};
use pcap_evidence_core::depth::bad;

const MAX_RECORDS: usize = 512;
const MAX_VALUES: usize = 2048;

#[derive(Default)]
pub(super) struct Data {
    pub records: usize,
    pub opaque: usize,
    pub ambiguous_padding: bool,
    pub missing_template: bool,
    total_fields: usize,
}

impl Data {
    pub(super) fn read(
        &mut self,
        b: &[u8],
        v: Version,
        s: &Set,
        catalog: &Catalog,
        fields: &mut Vec<(&'static str, Json)>,
    ) -> Result<()> {
        let t = match catalog.lookup(s) {
            Ok(t) => t,
            Err(reason) => {
                self.missing_template |= reason != TemplateError::Duplicate;
                self.opaque += 1;
                fields.push(("status", reason.as_str().into()));
                return Ok(());
            }
        };
        fields.push(("template_start", Json::int(t.start)));
        fields.push(("template_end", Json::int(t.end)));
        let mut p = s.start + 4;
        let b = &b[..s.end];
        if v == Version::V9 && ambiguous_v9_padding(&b[p..], t.minimum) {
            self.ambiguous_padding = true;
            self.opaque += 1;
            fields.push(("status", "ambiguous_padding".into()));
            return Ok(());
        }
        let mut records = Vec::new();
        while b.len() - p >= t.minimum {
            records.push(self.record(b, t, &mut p)?);
        }
        if records.is_empty() {
            return Err(bad("flow_data_record", p, "missing complete data record"));
        }
        let padding = b.len() - p;
        if (v == Version::V9 && padding > 3) || b[p..].iter().any(|&x| x != 0) {
            return Err(bad("netflow_padding", p, "invalid trailing data padding"));
        }
        fields.extend([
            ("status", "decoded".into()),
            ("records", Json::Array(records)),
            ("padding_bytes", Json::int(padding)),
        ]);
        Ok(())
    }

    fn record(&mut self, b: &[u8], t: &Template, p: &mut usize) -> Result<Json> {
        if self.records == MAX_RECORDS {
            return Err(over_bound("flow_data_records", MAX_RECORDS));
        }
        self.records += 1;
        self.total_fields += t.specs.len();
        if self.total_fields > MAX_VALUES {
            return Err(over_bound("flow_data_values", MAX_VALUES));
        }
        let start = *p;
        let mut values = Vec::with_capacity(t.specs.len());
        for spec in &t.specs {
            values.push(value(b, spec, p)?);
        }
        Ok(Json::object([
            ("start", Json::int(start)),
            ("end", Json::int(*p)),
            ("fields", Json::Array(values)),
        ]))
    }
}

// RFC 3954 does not impose IPFIX's rule that padding be shorter than
// the smallest record. An all-zero final record can also be alignment
// padding if at least one other record remains.
fn ambiguous_v9_padding(b: &[u8], width: usize) -> bool {
    let padding = b.len() % width;
    let alternative = padding + width;
    b.len() >= 2 * width && alternative <= 3 && b[b.len() - alternative..].iter().all(|&x| x == 0)
}

fn value(b: &[u8], spec: &Spec, p: &mut usize) -> Result<Json> {
    let start = *p;
    let length = if spec.variable {
        let first = *b
            .get(*p)
            .ok_or_else(|| bad("ipfix_variable", *p, "missing length"))?;
        *p += 1;
        if first == 255 {
            if *p + 2 > b.len() {
                return Err(bad("ipfix_variable", *p, "short extended length"));
            }
            let n = usize::from(be16(b, *p));
            *p += 2;
            n
        } else {
            usize::from(first)
        }
    } else {
        usize::from(spec.length)
    };
    let value_start = *p;
    let end = value_start + length;
    let bytes = b
        .get(value_start..end)
        .ok_or_else(|| bad("flow_data_field", value_start, "field exceeds its Set"))?;
    *p = end;
    let mut fields = Vec::with_capacity(8 + usize::from(spec.enterprise.is_some()));
    fields.extend([
        ("id", spec.id.into()),
        ("name", spec.format.name().into()),
        ("role", spec.role.name().into()),
        ("specifier_start", Json::int(spec.start)),
        ("start", Json::int(start)),
        ("value_start", Json::int(value_start)),
        ("end", Json::int(end)),
    ]);
    if let Some(number) = spec.enterprise {
        fields.push(("enterprise", number.into()))
    }
    if let Some(value) = spec.format.visible(bytes) {
        fields.push(("value", value.into()));
    } else {
        fields.push(("value_withheld", true.into()));
    }
    Ok(Json::Object(fields))
}
