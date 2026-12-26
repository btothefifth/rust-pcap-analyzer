//! A short outline of the rows: `row_outline.build` in another language. The two share
//! nothing, and the tests compare them.
use super::{canonical, project::Projection, tree::Tree};
use pcap_evidence_core::{json::Json as J, Result};
use std::collections::HashMap;

const BOTH: [&str; 13] = [
    "flow",
    "scope",
    "server",
    "unit_id",
    "operation",
    "space",
    "source_function",
    "outcome",
    "exception_code",
    "association",
    "framing",
    "pairing_status",
    "pairing_reason",
];
const TIMES: [&str; 3] = ["request_time_ns", "response_time_ns", "transaction_id"];
const MAX_GROUPS: usize = 256;

/// The lowest and the highest number, and whether a row has none.
#[derive(Clone, Default)]
struct Span(Option<(i64, i64)>, bool);

impl Span {
    fn add(&mut self, value: &J) -> Result<()> {
        let Some(value) = value.known() else {
            self.1 = true;
            return Ok(());
        };
        let n = value.int()?;
        let (low, high) = self.0.unwrap_or((n, n));
        self.0 = Some((low.min(n), high.max(n)));
        Ok(())
    }
    fn json(self) -> Result<J> {
        let (low, high) = match self.0 {
            Some((low, high)) => (super::number(low)?, super::number(high)?),
            None => (J::Null, J::Null),
        };
        Ok(J::Array(vec![low, high, self.1.into()]))
    }
}

/// The rows that agree in some members, in the order of their first one.
struct Group<'a> {
    same: Vec<&'a J>,
    cells: Vec<(Option<&'a J>, Vec<Span>)>,
    /// The cells by the number that divides them.
    places: HashMap<Option<i64>, usize>,
}

fn groups(
    rows: &[J],
    exact: &[&'static str],
    divided: Option<&'static str>,
    spans: &[&'static str],
) -> Result<J> {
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
                group.cells.push((key, vec![Span::default(); spans.len()]));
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
    let mut rows = groups(&of.rows, &basis, Some("address"), &values)?;
    if rows == J::Null {
        // Too many different addresses.
        let values = [&["address"][..], &values].concat();
        rows = groups(&of.rows, &basis, None, &values)?;
    }
    let mut exchanges = J::Null;
    for more in [
        &["role", "client", "read", "write"][..],
        &["role", "client"],
    ] {
        if exchanges == J::Null {
            exchanges = groups(&of.exchanges, &with(more), None, &TIMES)?;
        }
    }
    Ok(J::object([
        ("undecoded", J::array(of.undecoded.iter().cloned())),
        ("rows", rows),
        ("exchanges", exchanges),
    ]))
}
