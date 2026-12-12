//! Ordered fieldbus items. All ranges use the same origin as the outer frame.
use crate::framing::Field;
use pcap_evidence_core::{claims::Claims, json::Json};
use std::ops::Range;

#[derive(Default)]
pub(super) struct Item(Vec<Field>);

impl Item {
    pub(super) fn add(&mut self, name: &'static str, value: impl Into<Json>, bytes: Range<usize>) {
        self.0.push(Field {
            name,
            value: value.into(),
            start: bytes.start,
            end: bytes.end,
        });
    }

    pub(super) fn finish(self, range: Range<usize>, claims: Claims) -> Json {
        let ranges = Json::array(self.0.iter().map(|f| {
            debug_assert!(range.start <= f.start && f.start < f.end && f.end <= range.end);
            Json::object([
                ("name", f.name.into()),
                ("start", Json::int(f.start)),
                ("end", Json::int(f.end)),
            ])
        }));
        Json::object(
            [
                ("start", Json::int(range.start)),
                ("end", Json::int(range.end)),
            ]
            .into_iter()
            .chain(self.0.into_iter().map(|f| (f.name, f.value)))
            .chain([("field_ranges", ranges)])
            .chain(crate::claims::members(claims)),
        )
    }
}
