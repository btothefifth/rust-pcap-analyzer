//! Field ranges in product frames include the enclosing TPKT and COTP
//! headers. A depth report's evidence starts at the S7 protocol identifier.
use super::{function, parse, Address, Data, Item, Service};
use crate::{
    depth::{Report, Status},
    framing::{service::add, Frame},
    iso::S7Header,
};
use pcap_evidence_core::{json::Json, sha256, Result};

impl Address {
    fn json(&self, base: usize) -> Json {
        let at = base + self.at;
        Json::object([
            ("start", Json::int(at)),
            ("end", Json::int(at + 12)),
            ("transport_size", self.transport_size.into()),
            ("elements", self.elements.into()),
            ("element_bits", self.element_bits.into()),
            ("db_number", self.db.into()),
            ("area", self.area.into()),
            ("bit_address", self.bit_address.to_string().into()),
            ("byte_address", (self.bit_address >> 3).into()),
            ("bit_offset", (self.bit_address & 7).into()),
            ("address_start", Json::int(at + 9)),
            ("address_end", Json::int(at + 12)),
        ])
    }
}

impl Data<'_> {
    fn json(&self, base: usize, write: bool, include_raw: bool) -> Json {
        let at = base + self.at;
        let end = base + self.end();
        let mut fields = vec![
            ("start", Json::int(at)),
            ("end", Json::int(end)),
            (
                if write { "reserved" } else { "return_code" },
                self.code.into(),
            ),
            ("transport_size", self.transport.into()),
            ("declared_length", self.declared.into()),
            ("length_unit", self.unit.as_str().into()),
            ("value_start", Json::int(at + 4)),
            ("value_end", Json::int(end)),
            ("value_bytes", Json::int(self.bytes.len())),
            (
                "value_sha256",
                sha256::hex(&sha256::digest(self.bytes)).into(),
            ),
        ];
        if let Some(pad) = self.pad {
            fields.push(("alignment_byte", pad.into()));
            fields.push(("alignment_offset", Json::int(end)));
        }
        if include_raw {
            // Preserve the pre-existing opt-in depth field only.
            fields.push(("raw", sha256::hex(self.bytes).into()));
        }
        Json::Object(fields)
    }
}

impl Item<'_> {
    fn json(&self, ordinal: usize, base: usize) -> Json {
        let mut fields = vec![("ordinal", Json::int(ordinal))];
        match self {
            Self::Read(a) => fields.push(("address", a.json(base))),
            Self::Write(a, data) => {
                fields.push(("address", a.json(base)));
                fields.push(("data", data.json(base, true, false)));
            }
            Self::ReadResult(data) => fields.push(("data", data.json(base, false, false))),
            Self::WriteResult { code, at } => fields.push((
                "result",
                Json::object([
                    ("start", Json::int(base + at)),
                    ("end", Json::int(base + at + 1)),
                    ("return_code", (*code).into()),
                ]),
            )),
        }
        Json::Object(fields)
    }

    fn nonzero_fill(&self) -> Option<usize> {
        match self {
            Self::ReadResult(data) | Self::Write(_, data) if data.pad.is_some_and(|n| n != 0) => {
                Some(data.end())
            }
            _ => None,
        }
    }

    fn report(&self, r: &mut Report, i: usize) -> Result<()> {
        if let Self::Read(a) | Self::Write(a, _) = self {
            r.add(
                format!("item[{i}].address"),
                a.json(0),
                a.at..a.at + 12,
                "s7any_wire_address_not_device_map",
            )?;
        }
        match self {
            Self::Read(_) => {}
            Self::ReadResult(data) | Self::Write(_, data) => {
                r.add(
                    format!("item[{i}].data"),
                    data.json(0, matches!(self, Self::Write(_, _)), true),
                    data.at..data.end() + usize::from(data.pad.is_some()),
                    "s7_data_unit",
                )?;
                if let Some(at) = self.nonzero_fill() {
                    r.note(Status::Ambiguous, "nonzero_s7_alignment_byte", at, at + 1)?;
                }
            }
            Self::WriteResult { code, at } => {
                r.u(
                    format!("item[{i}].return_code"),
                    u64::from(*code),
                    *at..at + 1,
                )?;
            }
        }
        Ok(())
    }
}

fn pdu_length_name(h: S7Header) -> &'static str {
    if h.rosctr == 1 {
        "requested_pdu_length"
    } else {
        "negotiated_pdu_length"
    }
}

pub(in crate::iso) fn frame(mut d: Frame, b: &[u8], h: S7Header, base: usize) -> Result<Frame> {
    let header = base + h.length;
    if h.length == 12 {
        d = d.num("error_class", b[10], base + 10, base + 11).num(
            "error_code",
            b[11],
            base + 11,
            base + 12,
        );
    }
    if let Some(f) = function(b, h) {
        d = d.num("function", f, header, header + 1);
    }
    // The count is an octet. No frame can allocate more than 255 items.
    let service = parse(b, h, usize::from(u8::MAX)).map_err(|mut e| {
        e.offset += base as u64;
        e
    })?;
    match service {
        Service::Opaque(reason, _) => {
            d.issues.push(reason.code());
            return Ok(d);
        }
        Service::Setup {
            caller,
            callee,
            pdu_length,
        } => {
            d = d
                .num("max_amq_calling", caller, header + 2, header + 4)
                .num("max_amq_called", callee, header + 4, header + 6)
                .num(pdu_length_name(h), pdu_length, header + 6, header + 8);
        }
        Service::Variables(items) => {
            d = d.num("item_count", items.len() as u64, header + 1, header + 2);
            if items.iter().any(|item| item.nonzero_fill().is_some()) {
                d.issues.push("nonzero_s7_alignment_byte");
            }
            let values = Json::array(items.iter().enumerate().map(|(i, item)| item.json(i, base)));
            add(&mut d, "s7_items", values, header + 2, base + b.len());
        }
    }
    d.support = "implemented-partial";
    Ok(d)
}

pub(in crate::iso) fn depth(r: &mut Report, b: &[u8], h: S7Header, limit: usize) -> Result<()> {
    let header = h.length;
    if let Some(f) = function(b, h) {
        r.u("function", u64::from(f), header..header + 1)?;
    }
    match parse(b, h, limit)? {
        Service::Opaque(reason, at) => r.note(Status::Unsupported, reason.code(), at, b.len())?,
        Service::Setup {
            caller,
            callee,
            pdu_length,
        } => {
            r.u("max_amq_calling", u64::from(caller), header + 2..header + 4)?;
            r.u("max_amq_called", u64::from(callee), header + 4..header + 6)?;
            r.u(
                pdu_length_name(h),
                u64::from(pdu_length),
                header + 6..header + 8,
            )?;
        }
        Service::Variables(items) => {
            r.u("item_count", items.len() as u64, header + 1..header + 2)?;
            for (i, item) in items.iter().enumerate() {
                item.report(r, i)?;
            }
        }
    }
    Ok(())
}
