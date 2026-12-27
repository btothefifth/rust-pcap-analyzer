//! A short outline of the rows: `row_outline.build` in another language. The two share
//! nothing, and the tests compare them.
use super::{canonical, project::Projection, tree::Tree};
use pcap_evidence_core::{json::Json as J, Result};
use std::{cmp::Ordering, collections::HashMap};

const BOTH: [&str; 14] = [
    "flow",
    "scope",
    "server",
    "unit_id",
    "operation",
    "space",
    "source_function",
    "outcome",
    "reply",
    "exception_code",
    "association",
    "framing",
    "pairing_status",
    "pairing_reason",
];
const TIMES: [&str; 3] = ["request_time_ns", "response_time_ns", "transaction_id"];
const POINT: [&str; 20] = [
    "flow",
    "scope",
    "source",
    "destination",
    "protocol",
    "role",
    "item",
    "station",
    "partner",
    "function",
    "type",
    "kind",
    "operation",
    "value_type",
    "outcome",
    "reply",
    "association",
    "framing",
    "pairing_status",
    "pairing_reason",
];
const STATE: [&str; 3] = ["quality", "command_status", "iin"];
const POINT_TIMES: [&str; 4] = ["sequence", "time_ns", "request_time_ns", "response_time_ns"];
const MAX_GROUPS: usize = 256;

/// The lowest and the highest number, and whether a row has none.
#[derive(Clone)]
enum Span<'a> {
    Whole(Option<(i64, i64)>, bool),
    Decimal(Option<(&'a str, &'a str)>, bool),
}

/// Compare two numbers that are written without an exponent and without needless zeros. A zero can
/// have a sign, which says nothing about its size.
fn compare(a: &str, b: &str) -> Ordering {
    let [a, b] = [a, b].map(|text| if text == "-0" { "0" } else { text });
    let split = |text: &'_ str| {
        let (whole, rest) = text.split_once('.').unwrap_or((text, ""));
        (whole.len(), whole.to_owned() + rest)
    };
    match (a.strip_prefix('-'), b.strip_prefix('-')) {
        (Some(a), Some(b)) => split(b).cmp(&split(a)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => split(a).cmp(&split(b)),
    }
}

impl<'a> Span<'a> {
    fn add(&mut self, value: &'a J) -> Result<()> {
        match (self, value.known()) {
            (Self::Whole(_, absent) | Self::Decimal(_, absent), None) => *absent = true,
            (Self::Whole(span, _), Some(value)) => {
                let n = value.int()?;
                let (low, high) = span.unwrap_or((n, n));
                *span = Some((low.min(n), high.max(n)));
            }
            (Self::Decimal(span, _), Some(value)) => {
                let n = value.text()?;
                let (low, high) = span.unwrap_or((n, n));
                *span = Some((
                    if compare(n, low).is_lt() { n } else { low },
                    if compare(n, high).is_gt() { n } else { high },
                ));
            }
        }
        Ok(())
    }
    fn json(self) -> Result<J> {
        let (low, high, absent) = match self {
            Self::Whole(Some((low, high)), absent) => {
                (super::number(low)?, super::number(high)?, absent)
            }
            Self::Decimal(Some((low, high)), absent) => (low.into(), high.into(), absent),
            Self::Whole(None, absent) | Self::Decimal(None, absent) => (J::Null, J::Null, absent),
        };
        Ok(J::Array(vec![low, high, absent.into()]))
    }
}

/// The rows that agree in some members, in the order of their first one.
struct Group<'a> {
    same: Vec<&'a J>,
    cells: Vec<(Option<&'a J>, Vec<Span<'a>>)>,
    /// The cells by the number that divides them.
    places: HashMap<Option<i64>, usize>,
}

fn groups(
    rows: &[J],
    exact: &[&'static str],
    divided: Option<&'static str>,
    spans: &[&'static str],
    decimal: Option<&'static str>,
) -> Result<J> {
    let empty = spans.iter().map(|name| match Some(*name) == decimal {
        true => Span::Decimal(None, false),
        false => Span::Whole(None, false),
    });
    let empty: Vec<_> = empty.collect();
    let mut found: Vec<Group<'_>> = vec![];
    let mut known = HashMap::<String, usize>::new();
    let mut last: Option<usize> = None;
    let mut count = 0;
    for row in rows {
        let same = exact
            .iter()
            .map(|k| row.at(k))
            .collect::<Result<Vec<_>>>()?;
        // The rows of one message follow each other and agree in all of these.
        let at = match last {
            Some(at) if found[at].same == same => at,
            _ => {
                let key = same
                    .iter()
                    .map(|v| canonical(v))
                    .collect::<Vec<_>>()
                    .join(",");
                *known.entry(key).or_insert_with(|| {
                    found.push(Group {
                        same,
                        cells: vec![],
                        places: HashMap::new(),
                    });
                    found.len() - 1
                })
            }
        };
        last = Some(at);
        let group = &mut found[at];
        let key = divided.map(|k| row.at(k)).transpose()?;
        let place = match key.and_then(Tree::known) {
            Some(n) => Some(n.int()?),
            None => None,
        };
        let cell = match group.places.get(&place) {
            Some(&cell) => cell,
            None => {
                count += 1;
                if count > MAX_GROUPS {
                    return Ok(J::Null);
                }
                group.places.insert(place, group.cells.len());
                group.cells.push((key, empty.clone()));
                group.cells.len() - 1
            }
        };
        for (name, span) in spans.iter().zip(&mut group.cells[cell].1) {
            span.add(row.at(name)?)?;
        }
    }
    let mut out = vec![];
    for group in found {
        for (key, cell) in group.cells {
            let mut same: Vec<_> = exact
                .iter()
                .zip(&group.same)
                .map(|(k, v)| (*k, (*v).clone()))
                .collect();
            if let (Some(name), Some(key)) = (divided, key) {
                same.push((name, key.clone()));
            }
            let cell = cell
                .into_iter()
                .map(Span::json)
                .collect::<Result<Vec<_>>>()?;
            out.push(J::object([
                ("exact", J::Object(same)),
                ("spans", J::object(spans.iter().copied().zip(cell))),
            ]));
        }
    }
    Ok(J::Array(out))
}

pub(super) fn build(of: &Projection) -> Result<J> {
    let with = |more: &[&'static str]| [&BOTH[..], more].concat();
    let values = [&["value", "starting_address"][..], &TIMES].concat();
    let basis = with(&["address_basis"]);
    let mut rows = groups(&of.rows, &basis, Some("address"), &values, None)?;
    if rows == J::Null {
        // Too many different addresses.
        let values = [&["address"][..], &values].concat();
        rows = groups(&of.rows, &basis, None, &values, None)?;
    }
    let mut exchanges = J::Null;
    for more in [
        &["role", "client", "read", "write"][..],
        &["role", "client"],
    ] {
        if exchanges == J::Null {
            exchanges = groups(&of.exchanges, &with(more), None, &TIMES, None)?;
        }
    }
    let values = [&["last_point", "value"][..], &POINT_TIMES].concat();
    let within = [&["point"][..], &values].concat();
    let state = [&POINT[..], &STATE].concat();
    let mut points = J::Null;
    for (exact, divided, spans) in [
        (&state[..], Some("point"), &values),
        (&state, None, &within),
        (&POINT, None, &within),
    ] {
        if points == J::Null {
            points = groups(&of.points, exact, divided, spans, Some("value"))?;
        }
    }
    Ok(J::object([
        ("undecoded", J::array(of.undecoded.iter().cloned())),
        ("rows", rows),
        ("exchanges", exchanges),
        ("points", points),
        ("unread", J::array(of.unread.iter().cloned())),
    ]))
}
