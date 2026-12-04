//! The differences between the two engines that are accepted today.
//!
//! A row names the captures it applies to (or `*`), the facets, optionally which
//! subjects, and what each engine reports. `Documented` rows quote
//! `docs/streaming/CONTRACT.md`, and the quote must be there. P8 removed the last undocumented rows, which differed
//! only in names: both engines now render one diagnostic and one verdict vocabulary, so
//! those facts compare directly. Delete a row when the test reports that it matches
//! nothing any more.
//!
//! Matching. A difference is accepted when exactly one row matches both of its values.
//! Set-valued facts (frame observations, issue kinds, selected protocols) reach the
//! table reduced to the members only one engine reported, and for them a second rule
//! applies: the difference is also accepted when the rows that fit inside it explain it
//! completely. A row fits inside when each of its two sets is a subset of the
//! corresponding side; the union of the fitting rows must equal the difference on both
//! sides. So `{a} vs {x}` and `{b} vs nothing` together accept `{a, b} vs {x}`, but
//! neither accepts `{a} vs nothing`: a row's pairing has to be present in full.
use super::diff::Difference;
use super::view::*;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Class {
    /// Stated by `docs/streaming/CONTRACT.md`, which contains this phrase
    /// (compared with runs of whitespace collapsed).
    Documented(&'static str),
}

pub(super) enum Expect {
    /// The engine reports nothing for the subject.
    Absent,
    Is(Value),
    /// A named predicate, for values that carry capture-specific bytes or addresses.
    Where(&'static str, fn(&Value) -> bool),
}
impl Expect {
    fn matches(&self, value: Option<&Value>) -> bool {
        match (self, value) {
            (Self::Absent, None) => true,
            (Self::Is(expected), Some(value)) => expected == value,
            (Self::Where(_, predicate), Some(value)) => predicate(value),
            _ => false,
        }
    }
}
impl std::fmt::Debug for Expect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::Is(value) => write!(f, "Is({value:?})"),
            Self::Where(name, _) => write!(f, "Where({name})"),
        }
    }
}

/// A description of some subjects and the test that recognises them.
pub(super) type SubjectTest = (&'static str, fn(&Subject) -> bool);

pub(super) struct Row {
    /// Paths relative to the repository root, or `["*"]` for every capture. A row with
    /// named captures must match in each of them.
    pub captures: &'static [&'static str],
    pub facets: &'static [Facet],
    /// Restricts the row to some subjects of the facets.
    pub subjects: Option<SubjectTest>,
    pub snapshot: Expect,
    pub stream: Expect,
    pub class: Class,
    pub note: &'static str,
}
impl Row {
    fn applies(&self, capture: &str, difference: &Difference) -> bool {
        (self.captures == ["*"] || self.captures.contains(&capture))
            && self.facets.contains(&difference.facet)
            && self
                .subjects
                .is_none_or(|(_, test)| test(&difference.subject))
    }
}
impl std::fmt::Debug for Row {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Row")
            .field("captures", &self.captures)
            .field("facets", &self.facets)
            .field("subjects", &self.subjects.map(|(name, _)| name))
            .field("snapshot", &self.snapshot)
            .field("stream", &self.stream)
            .field("class", &self.class)
            .finish()
    }
}

/// The second matching rule of the module comment, for one kind of set.
fn cover<T: Ord + Clone>(
    rows: &[Row],
    capture: &str,
    difference: &Difference,
    members: fn(&Value) -> Option<&BTreeSet<T>>,
) -> Option<Vec<usize>> {
    let side = |value: &Option<Value>| match value {
        None => Some(BTreeSet::new()),
        Some(value) => members(value).cloned(),
    };
    let (snapshot, stream) = (side(&difference.snapshot)?, side(&difference.stream)?);
    let part = |expect: &Expect, whole: &BTreeSet<T>| match expect {
        Expect::Absent => Some(BTreeSet::new()),
        Expect::Is(value) => members(value).filter(|set| set.is_subset(whole)).cloned(),
        Expect::Where(..) => None,
    };
    let mut covered = (BTreeSet::new(), BTreeSet::new());
    let mut used = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        if !row.applies(capture, difference) {
            continue;
        }
        if let (Some(left), Some(right)) =
            (part(&row.snapshot, &snapshot), part(&row.stream, &stream))
        {
            covered.0.extend(left);
            covered.1.extend(right);
            used.push(index);
        }
    }
    (covered == (snapshot, stream)).then_some(used)
}

/// The rows that accept `difference`, or a description of why it is not accepted.
pub(super) fn explain(
    rows: &[Row],
    capture: &str,
    difference: &Difference,
) -> Result<Vec<usize>, String> {
    let whole: Vec<usize> = (0..rows.len())
        .filter(|index| {
            let row = &rows[*index];
            row.applies(capture, difference)
                && row.snapshot.matches(difference.snapshot.as_ref())
                && row.stream.matches(difference.stream.as_ref())
        })
        .collect();
    match whole.len() {
        1 => return Ok(whole),
        0 => {}
        _ => return Err(format!("allowlist rows {whole:?} overlap")),
    }
    let names = cover(rows, capture, difference, |value| match value {
        Value::Names(set) => Some(set),
        _ => None,
    });
    let observations = cover(rows, capture, difference, |value| match value {
        Value::Observations(set) => Some(set),
        _ => None,
    });
    names
        .or(observations)
        .ok_or_else(|| "not in the allowlist".to_owned())
}

fn row(
    facets: &'static [Facet],
    snapshot: Expect,
    stream: Expect,
    class: Class,
    note: &'static str,
) -> Row {
    Row {
        captures: &["*"],
        facets,
        subjects: None,
        snapshot,
        stream,
        class,
        note,
    }
}

/// The port `engine::Config::default()` treats as DNP3.
const DNP3_PORT: u16 = 20000;

pub(super) fn rows() -> Vec<Row> {
    use Class::Documented;
    use Expect::{Absent, Is, Where};
    let rows = vec![
        // ---- Documented ----
        row(
            &[Facet::PacketNamespace],
            Is(Value::PacketNamespace(PacketNamespace::SourceSha256)),
            Is(Value::PacketNamespace(PacketNamespace::RunLocal)),
            Documented("The final `capture.complete` binds that run to `source_sha256`"),
            "packet identifiers: snapshot binds them to the capture SHA-256, stream to a \
             provisional run namespace until capture.complete",
        ),
        row(
            &[Facet::UdpDatagram],
            Absent,
            Where("a datagram on no configured DNP3 port", |value| {
                matches!(value, Value::Datagram(datagram)
                    if datagram.source.port != DNP3_PORT && datagram.destination.port != DNP3_PORT)
            }),
            Documented(
                "UDP payload evidence: the stream engine reports every reconstructed UDP datagram",
            ),
            "UDP payload evidence: snapshot keeps a datagram's bytes only when a port is a \
             configured DNP3 port, stream reports every datagram",
        ),
    ];
    let contract = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/streaming/CONTRACT.md"),
    )
    .expect("docs/streaming/CONTRACT.md");
    let collapse = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let contract = collapse(&contract);
    for (index, row) in rows.iter().enumerate() {
        let Documented(phrase) = row.class;
        assert!(
            contract.contains(&collapse(phrase)),
            "allowlist row {index} quotes text docs/streaming/CONTRACT.md lacks: {phrase}"
        );
        let absent = |expect: &Expect| matches!(expect, Expect::Absent);
        let unpinned = absent(&row.snapshot) && absent(&row.stream);
        assert!(!unpinned, "allowlist row {index} pins nothing: {row:?}");
    }
    rows
}
