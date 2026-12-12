//! Projection of validated DNS wire fields into the stream plugin's data object.
use super::{Message, Name, Question, Rdata, Record, HEADER};
use crate::{json::Json, sha256};
use std::ops::Range;

fn span(r: Range<usize>) -> Json {
    Json::object([("start", Json::int(r.start)), ("end", Json::int(r.end))])
}

fn ranges(name: &Name) -> Json {
    Json::array(name.ranges().iter().cloned().map(span))
}

fn digest(data: &[u8]) -> Json {
    sha256::hex(&sha256::digest(data)).into()
}

impl Message<'_> {
    pub fn json(&self) -> Json {
        Json::object([
            ("id", self.id.into()),
            ("response", self.response().into()),
            ("truncated", self.truncated().into()),
            ("opcode", self.opcode().into()),
            ("rcode", (self.flags & 15).into()),
            (
                "questions",
                Json::array(self.questions.iter().map(Question::json)),
            ),
            (
                "records",
                Json::array(self.records.iter().map(Record::json)),
            ),
            ("dnssec_validation", "not_performed".into()),
            ("header_range", span(0..HEADER)),
            ("flags", self.flags.into()),
            ("authoritative_answer", (self.flags & 0x0400 != 0).into()),
            ("recursion_desired", (self.flags & 0x0100 != 0).into()),
            ("recursion_available", (self.flags & 0x0080 != 0).into()),
            ("authentic_data", (self.flags & 0x0020 != 0).into()),
            ("checking_disabled", (self.flags & 0x0010 != 0).into()),
            ("full_rcode", self.rcode().into()),
            ("qdcount", self.counts[0].into()),
            ("ancount", self.counts[1].into()),
            ("nscount", self.counts[2].into()),
            ("arcount", self.counts[3].into()),
            (
                "invalid_question_count",
                self.invalid_question_count().into(),
            ),
        ])
    }
}

impl Question {
    fn json(&self) -> Json {
        let wire = self.name.wire();
        Json::object([
            ("name", self.name.text().into()),
            ("type", self.kind.into()),
            ("class", self.class.into()),
            ("wire_range", span(wire.start..wire.end + 4)),
            ("name_ranges", ranges(&self.name)),
        ])
    }
}

impl Record<'_> {
    fn json(&self) -> Json {
        Json::object([
            ("section", self.section.as_str().into()),
            ("name", self.owner.text().into()),
            ("type", self.kind.into()),
            ("class", self.class.into()),
            ("ttl", self.ttl.into()),
            ("value", self.value_json()),
            ("rdlength", (self.raw.len() as u16).into()),
            ("wire_range", span(self.owner.wire().start..self.rdata.end)),
            ("name_ranges", ranges(&self.owner)),
            ("rdata_range", span(self.rdata.clone())),
        ])
    }

    fn value_json(&self) -> Json {
        let mut fields = match &self.value {
            Rdata::A(address) => return Json::object([("address", address.to_string().into())]),
            Rdata::Aaaa(address) => return Json::object([("address", address.to_string().into())]),
            Rdata::Ns(name) | Rdata::Cname(name) | Rdata::Ptr(name) => {
                return Json::object([("name", name.text().into()), ("name_ranges", ranges(name))]);
            }
            Rdata::Mx {
                preference,
                exchange,
            } => {
                return Json::object([
                    ("preference", (*preference).into()),
                    ("exchange", exchange.text().into()),
                    ("exchange_ranges", ranges(exchange)),
                ]);
            }
            Rdata::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => vec![
                ("mname", mname.text().into()),
                ("mname_ranges", ranges(mname)),
                ("rname", rname.text().into()),
                ("rname_ranges", ranges(rname)),
                ("serial", (*serial).into()),
                ("refresh", (*refresh).into()),
                ("retry", (*retry).into()),
                ("expire", (*expire).into()),
                ("minimum", (*minimum).into()),
            ],
            Rdata::Txt(strings) => {
                let mut p = self.rdata.start;
                let strings = Json::array(strings.iter().map(|value| {
                    let start = p;
                    p += 1 + value.len();
                    let field = match std::str::from_utf8(value) {
                        Ok(s) if !s.chars().any(char::is_control) => ("text", s.into()),
                        _ => ("hex", sha256::hex(value).into()),
                    };
                    Json::object([field, ("wire_range", span(start..p))])
                }));
                vec![("strings", strings)]
            }
            Rdata::Srv {
                priority,
                weight,
                port,
                target,
            } => vec![
                ("priority", (*priority).into()),
                ("weight", (*weight).into()),
                ("port", (*port).into()),
                ("target", target.text().into()),
                ("target_ranges", ranges(target)),
            ],
            Rdata::Opt {
                udp_payload_size,
                extended_rcode,
                version,
                flags,
                options,
            } => {
                let mut p = self.rdata.start;
                let options = options.as_ref().map_or(Json::Null, |options| {
                    Json::array(options.iter().map(|option| {
                        let start = p;
                        p += 4 + option.data.len();
                        Json::object([
                            ("code", option.code.into()),
                            ("length", (option.data.len() as u16).into()),
                            ("opaque_sha256", digest(option.data)),
                            ("wire_range", span(start..p)),
                        ])
                    }))
                });
                vec![
                    ("udp_payload_size", (*udp_payload_size).into()),
                    ("extended_rcode", (*extended_rcode).into()),
                    ("version", (*version).into()),
                    ("flags", (*flags).into()),
                    ("dnssec_ok", (flags & 0x8000 != 0).into()),
                    ("options", options),
                ]
            }
            Rdata::Opaque(_) => Vec::new(),
        };
        // Preserve the old summary for every type formerly emitted as opaque.
        fields.push(("opaque_sha256", digest(self.raw)));
        fields.push(("length", (self.raw.len() as u16).into()));
        Json::Object(fields)
    }
}
