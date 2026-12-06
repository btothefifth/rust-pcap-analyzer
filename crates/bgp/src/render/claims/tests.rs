//! Every table matches what its renderer emits.
//!
//! One walk reads the golden outputs and a set of sample outputs rendered
//! here for objects the goldens do not reach. Every object of a BGP document
//! that carries a claim key must sit at a location listed in [`LOCATIONS`]
//! and carry exactly the claims of one of that location's tables, with the
//! tables' values and, in a document that is not canonicalized, their order.
//! Each table then has its own test: it passes when some rendered object
//! matched it and no other table could have.
use super::*;
use pcap_evidence_testkit::json::{self as tjson, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The claim sets one object kind may carry: one or more tables whose claims
/// it carries together.
type Alternative = &'static [&'static Claims];

/// Where each object kind is rendered: the schema of the nearest enclosing
/// document with a `schema` member, the path from that document (`.key`,
/// `[]` for an array item) and the claim sets an object there may carry.
#[rustfmt::skip]
const LOCATIONS: &[(&str, &str, &[Alternative])] = &[
    ("pcap-evidence.bgp.route-evidence.v2", "", &[&[&ROUTE_EVIDENCE], &[&ROUTE_EVIDENCE, &CAPTURED_ROUTE_EVIDENCE]]),
    ("pcap-evidence.bgp.route-evidence.v2", ".message_detail", &[&[&OPEN_DETAIL]]),
    ("pcap-evidence.bgp.route-evidence.v2", ".message_detail.attribute_ranges[].decoded", &[&[&AS_PATH_INTERPRETATIONS]]),
    ("pcap-evidence.bgp.route-evidence.v3", "", &[&[&ROUTE_EVIDENCE]]),
    ("pcap-evidence.bgp.route-evidence.v3", ".message_detail.attribute_ranges[].decoded", &[&[&AS_PATH_INTERPRETATIONS]]),
    ("pcap-evidence.bgp.producer-context.v2", "", &[&[&PRODUCER_CONTEXT]]),
    ("pcap-evidence.bgp.producer-context.v2", ".open_sides[].observations[]", &[&[&OPEN_WITNESS]]),
    ("pcap-evidence.bgp.producer-context.v2", ".open_sides[].observations[].open", &[&[&OPEN_DETAIL]]),
    ("pcap-evidence.bgp.candidate-state.v2", "", &[&[&CANDIDATE_STATE]]),
    ("pcap-evidence.bgp.import-context.v1", "", &[&[&IMPORT_CONTEXT]]),
    ("pcap-evidence.bgp.import-context.v1", ".clock", &[&[&IMPORT_CLOCK]]),
    ("pcap-evidence.bgp.session-summary.v2", "", &[&[&SESSION_SUMMARY]]),
    ("pcap-evidence.bgp.pipeline-receipt.v2", "", &[&[&PIPELINE_RECEIPT]]),
    ("pcap-evidence.bgp.pipeline-boundary.v2", "", &[&[&PIPELINE_RECEIPT]]),
    ("pcap-evidence.bgp.session-snapshot.v2", "", &[&[&SESSION_SNAPSHOT]]),
    ("pcap-evidence.bgp.session-snapshot.v2", ".state", &[&[&SESSION_STATE]]),
    ("pcap-evidence.bgp.source-journal.v1", "", &[&[&SOURCE_JOURNAL]]),
    ("pcap-evidence.bgp.captured-source-event.v5", "", &[&[&CAPTURED_SOURCE_EVENT]]),
    ("pcap-evidence.bgp.captured-source-event.v6", "", &[&[&CAPTURED_SOURCE_EVENT]]),
    ("pcap-evidence.bgp.journal-replay.v2", "", &[&[&JOURNAL_REPLAY]]),
    ("pcap-evidence.bgp.session-query.v2", "", &[&[&SESSION_QUERY]]),
    ("pcap-evidence.bgp.adj-rib-in-candidate.v1", "", &[&[&ADJ_RIB_IN]]),
    ("pcap-evidence.bgp.mrt-source-store.v1", "", &[&[&MRT_SOURCE_STORE]]),
    ("pcap-evidence.bgp.mrt-replay.v6", "", &[&[&MRT_REPLAY]]),
    ("pcap-evidence.bgp.collector-candidate.v2", "", &[&[&COLLECTOR_CANDIDATE]]),
    ("pcap-evidence.bgp.bgp4mp-candidate.v2", "", &[&[&BGP4MP_CANDIDATE]]),
    ("pcap-evidence.bgp.imported-session-query.v5", "", &[&[&IMPORTED_SESSION_QUERY]]),
    ("pcap-evidence.bgp.mrt-session-event.v2", "", &[&[&MRT_SESSION_EVENT]]),
    ("pcap-evidence.bgp.mrt-session-event.v2", ".detail", &[&[&MRT_OPEN_DETAIL], &[&MRT_ROUTE_REFRESH_DETAIL]]),
    ("pcap-evidence.bgp.mrt-session-event.v2", ".detail.open_witness", &[&[&OPEN_WITNESS]]),
    ("pcap-evidence.bgp.mrt-session-event.v2", ".detail.open_witness.open", &[&[&OPEN_DETAIL]]),
    ("pcap-evidence.bgp.mrt-session-event.v2", ".detail.open_witness.evidence", &[&[&MRT_MESSAGE_EVIDENCE]]),
    ("pcap-evidence.bgp.mrt-stream-receipt.v3", "", &[&[&MRT_STREAM_RECEIPT]]),
    ("pcap-evidence.bgp.mrt-stream-event.v2", "", &[&[&MRT_STREAM_EVENT]]),
    ("pcap-evidence.bgp.mrt-import-receipt.v2", "", &[&[&MRT_IMPORT_RECEIPT]]),
    ("pcap-evidence.bgp.bmp-source-store.v2", "", &[&[&BMP_SOURCE_STORE]]),
    ("pcap-evidence.bgp.bmp-replay.v2", "", &[&[&BMP_REPLAY]]),
    ("pcap-evidence.bgp.bmp-candidate-query.v2", "", &[&[&BMP_CANDIDATE_QUERY]]),
    ("pcap-evidence.bgp.bmp-event.v2", "", &[&[&BMP_EVENT]]),
    ("pcap-evidence.bgp.bmp-event.v2", ".detail", &[&[&BMP_PEER_UP_DETAIL], &[&BMP_PEER_DOWN_DETAIL], &[&BMP_UPDATE_DETAIL]]),
    ("pcap-evidence.bgp.bmp-event.v2", ".detail.sent_open", &[&[&OPEN_WITNESS]]),
    ("pcap-evidence.bgp.bmp-event.v2", ".detail.sent_open.open", &[&[&OPEN_DETAIL]]),
    ("pcap-evidence.bgp.bmp-event.v2", ".detail.received_open", &[&[&OPEN_WITNESS]]),
    ("pcap-evidence.bgp.bmp-event.v2", ".detail.received_open.open", &[&[&OPEN_DETAIL]]),
    ("pcap-evidence.bgp.bmp-import-receipt.v2", "", &[&[&BMP_IMPORT_RECEIPT]]),
    ("pcap-evidence.bgp.persisted-query.v3", "", &[&[&PERSISTED_QUERY]]),
    ("pcap-evidence.bgp.persisted-query.v3", ".store", &[&[&STORE_REFERENCE]]),
    ("pcap-evidence.bgp.persisted-query.v3", ".routes[]", &[&[&ROUTE_ROW]]),
    ("pcap-evidence.bgp.persisted-query.v4", "", &[&[&PERSISTED_QUERY]]),
    ("pcap-evidence.bgp.persisted-query.v4", ".store", &[&[&STORE_REFERENCE]]),
    ("pcap-evidence.bgp.persisted-query.v4", ".routes[]", &[&[&ROUTE_ROW]]),
    ("pcap-evidence.bgp.persisted-query.v4", ".observation_matches[]", &[&[&OBSERVATION_MATCH]]),
    ("pcap-evidence.bgp.policy-result.v2", "", &[&[&POLICY_RESULT_ENDPOINT, &POLICY_RESULT_PROPAGATION]]),
    ("pcap-evidence.bgp.persisted-policy-result.v5", "", &[&[&PERSISTED_POLICY_RESULT]]),
    ("pcap-evidence.bgp.persisted-policy-result.v5", ".store", &[&[&STORE_REFERENCE]]),
    ("pcap-evidence.bgp.persisted-policy-result.v5", ".alternatives[]", &[&[&ROUTE_ROW]]),
    ("pcap-evidence.bgp.persisted-policy-result.v6", "", &[&[&PERSISTED_POLICY_RESULT]]),
    ("pcap-evidence.bgp.persisted-policy-result.v6", ".store", &[&[&STORE_REFERENCE]]),
    ("pcap-evidence.bgp.persisted-policy-result.v6", ".alternatives[]", &[&[&ROUTE_ROW]]),
    ("pcap-evidence.bgp.persisted-association.v3", "", &[&[&PERSISTED_ASSOCIATION]]),
    ("pcap-evidence.bgp.persisted-association.v3", ".stores[]", &[&[&STORE_REFERENCE]]),
    ("pcap-evidence.bgp.persisted-association.v4", "", &[&[&PERSISTED_ASSOCIATION]]),
    ("pcap-evidence.bgp.persisted-association.v4", ".stores[]", &[&[&STORE_REFERENCE]]),
    ("pcap-evidence.bgp.evidence-manifest.v1", "", &[&[&EVIDENCE_MANIFEST]]),
    ("pcap-evidence.bgp.evidence-manifest.v2", "", &[&[&EVIDENCE_MANIFEST]]),
    ("pcap-evidence.bgp.evidence-row.v3", "", &[&[&EVIDENCE_ROW]]),
    ("pcap-evidence.bgp.evidence-row.v4", "", &[&[&EVIDENCE_ROW]]),
    ("pcap-evidence.bgp.evidence-row.v5", "", &[&[&EVIDENCE_ROW]]),
    ("pcap-evidence.bgp.expectations.v3", "", &[&[&EXPECTATIONS]]),
    ("pcap-evidence.bgp.expectations.v3", ".store", &[&[&STORE_REFERENCE]]),
    ("pcap-evidence.bgp.changes.v3", "", &[&[&CHANGES]]),
    ("pcap-evidence.bgp.changes.v3", ".store", &[&[&STORE_REFERENCE]]),
    ("pcap-evidence.bgp.replay-receipt.v2", "", &[&[&REPLAY_RECEIPT]]),
    ("pcap-evidence.bgp.replay-association.v2", "", &[&[&REPLAY_ASSOCIATION]]),
    ("pcap-evidence.bgp.association.v6", "", &[&[&ASSOCIATION_REPORT]]),
    ("pcap-evidence.bgp.association.v7", "", &[&[&ASSOCIATION_REPORT]]),
    ("pcap-evidence.bgp.association.v7", ".selection_notes[].witness.source_store", &[&[&STORE_REFERENCE]]),
    ("pcap-evidence.association-input.v4", ".record.time.clock", &[&[&ASSOCIATION_CLOCK]]),
    ("pcap-evidence.association-input.v3", ".time.clock", &[&[&ASSOCIATION_CLOCK]]),
    ("pcap-evidence.association-input.v3", ".provenance.details.source_store", &[&[&STORE_REFERENCE]]),
];

fn in_scope(schema: &str) -> bool {
    schema.starts_with("pcap-evidence.bgp.")
        || schema.starts_with("pcap-evidence.association-input.")
}

fn claim_keys() -> BTreeSet<&'static str> {
    ALL.iter()
        .flat_map(|table| table.fields.iter().map(|(key, _)| *key))
        .collect()
}

fn index(table: &Claims) -> usize {
    ALL.iter()
        .position(|t| std::ptr::eq(*t, table))
        .expect("every table is listed in ALL")
}

#[derive(Default)]
struct Report {
    objects: usize,
    failures: Vec<String>,
    locations: BTreeSet<(String, String)>,
    /// Indices into [`ALL`] of the tables some object matched unambiguously.
    matched: BTreeSet<usize>,
}

impl Report {
    fn document(&mut self, value: &Value, origin: &str) {
        self.walk(value, None, String::new(), origin);
    }

    fn walk(&mut self, value: &Value, schema: Option<&str>, path: String, origin: &str) {
        match value {
            Value::Object(members) => {
                let (schema, path) = match value.member("schema").and_then(Value::as_str) {
                    Some(own) => (Some(own), String::new()),
                    None => (schema, path),
                };
                if let Some(schema) = schema.filter(|schema| in_scope(schema)) {
                    self.object(members, schema, &path, origin);
                }
                for (key, member) in members {
                    self.walk(member, schema, format!("{path}.{key}"), origin);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.walk(item, schema, format!("{path}[]"), origin);
                }
            }
            _ => {}
        }
    }

    fn object(&mut self, members: &[(String, Value)], schema: &str, path: &str, origin: &str) {
        let keys = claim_keys();
        let carried: Vec<(&str, &Value)> = members
            .iter()
            .filter(|(key, _)| keys.contains(key.as_str()))
            .map(|(key, value)| (key.as_str(), value))
            .collect();
        if carried.is_empty() {
            return;
        }
        self.objects += 1;
        let Some((_, _, alternatives)) = LOCATIONS
            .iter()
            .find(|(s, p, _)| *s == schema && *p == path)
        else {
            self.failures.push(format!(
                "{origin}: {schema} {path:?} carries {carried:?} at no listed location"
            ));
            return;
        };
        self.locations.insert((schema.to_owned(), path.to_owned()));
        let canonical = members.windows(2).all(|pair| pair[0].0 <= pair[1].0);
        let matches: Vec<&Alternative> = alternatives
            .iter()
            .filter(|alternative| holds(&carried, alternative, canonical))
            .collect();
        let [alternative] = matches[..] else {
            if matches.is_empty() {
                self.failures.push(format!(
                    "{origin}: {schema} {path:?} carries {carried:?}, no table's claims"
                ));
            }
            return;
        };
        let same_set = alternatives
            .iter()
            .filter(|other| holds(&carried, other, true))
            .count();
        if same_set == 1 {
            self.matched
                .extend(alternative.iter().map(|table| index(table)));
        }
    }
}

impl Report {
    /// An object rendered on its own, which must carry exactly `table`'s
    /// claims in order: for object kinds that share a location and a claim
    /// set with another.
    fn object_of(&mut self, value: &Value, table: &'static Claims, origin: &str) {
        let keys = claim_keys();
        let members = value.as_object().unwrap_or_default();
        let carried: Vec<(&str, &Value)> = members
            .iter()
            .filter(|(key, _)| keys.contains(key.as_str()))
            .map(|(key, value)| (key.as_str(), value))
            .collect();
        self.objects += 1;
        if holds(&carried, &[table], false) {
            self.matched.insert(index(table));
        } else {
            self.failures.push(format!(
                "{origin}: {carried:?} are not the claims of {}",
                table.object
            ));
        }
    }
}

/// Whether `carried` is exactly the alternative's claims with their values,
/// in the tables' order unless the document is canonical.
fn holds(carried: &[(&str, &Value)], alternative: &[&Claims], canonical: bool) -> bool {
    let mut expected: Vec<(&str, bool)> = alternative
        .iter()
        .flat_map(|table| table.fields.iter().copied())
        .collect();
    let mut carried: Vec<(&str, Option<bool>)> = carried
        .iter()
        .map(|(key, value)| (*key, value.as_bool()))
        .collect();
    if canonical {
        expected.sort_unstable();
        carried.sort_unstable();
    }
    carried.len() == expected.len()
        && carried
            .iter()
            .zip(&expected)
            .all(|((key, value), (want, fixed))| key == want && *value == Some(*fixed))
}

/// Every string in a golden case that is a JSON document or NDJSON.
fn golden_documents(path: &Path, out: &mut Vec<(String, Value)>) {
    fn strings<'a>(value: &'a Value, out: &mut Vec<&'a str>) {
        match value {
            Value::String(text) => out.push(text),
            Value::Array(items) => items.iter().for_each(|item| strings(item, out)),
            Value::Object(members) => members.iter().for_each(|(_, item)| strings(item, out)),
            _ => {}
        }
    }
    let case = tjson::document(std::fs::read(path).unwrap());
    let mut texts = Vec::new();
    strings(&case, &mut texts);
    for text in texts {
        let origin = path.display().to_string();
        if let Ok(value) = tjson::parse(text) {
            out.push((origin, value));
        } else if let Ok(values) = tjson::parse_lines(text) {
            out.extend(values.into_iter().map(|value| (origin.clone(), value)));
        }
    }
}

fn golden_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            golden_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "json") {
            out.push(path);
        }
    }
}

fn report() -> &'static Report {
    static REPORT: OnceLock<Report> = OnceLock::new();
    REPORT.get_or_init(|| {
        let mut report = Report::default();
        let mut files = Vec::new();
        golden_files(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../golden"),
            &mut files,
        );
        files.sort();
        let mut documents = Vec::new();
        for file in &files {
            golden_documents(file, &mut documents);
        }
        for (origin, document) in &documents {
            report.document(document, origin);
        }
        let samples = samples::render();
        for (origin, text) in &samples.documents {
            for line in text.lines() {
                report.document(&tjson::document(line), origin);
            }
        }
        for (origin, table, object) in &samples.objects {
            report.object_of(&tjson::document(object.encode()), table, origin);
        }
        report
    })
}

#[test]
fn every_claimed_object_sits_at_a_listed_location_with_its_tables_claims() {
    let report = report();
    assert!(report.objects > 0);
    assert!(report.failures.is_empty(), "{:#?}", report.failures);
    for (schema, path, _) in LOCATIONS {
        assert!(
            report
                .locations
                .contains(&((*schema).to_owned(), (*path).to_owned())),
            "no rendered object at {schema} {path:?}"
        );
    }
}

#[test]
fn every_claim_is_a_false_statement_made_once_per_object() {
    for table in ALL {
        assert!(!table.schemas.is_empty() && !table.object.is_empty());
        assert!(!table.fields.is_empty(), "{table:?}");
        let keys: BTreeSet<_> = table.fields.iter().map(|(key, _)| key).collect();
        assert_eq!(keys.len(), table.fields.len(), "{table:?}");
        assert!(table.fields.iter().all(|(_, value)| !value), "{table:?}");
    }
    for (_, _, alternatives) in LOCATIONS {
        for table in alternatives.iter().flat_map(|a| a.iter()) {
            index(table);
        }
    }
}

/// The readers of stored or caller-supplied documents refuse exactly the
/// claims they take from the tables, and only when a value differs.
#[test]
fn readers_refuse_contradicted_claims_from_their_tables() {
    use crate::analysis::association::{Coverage, SelectionNote, SourceEventKind};
    use crate::analysis::replay::FeedRecord;
    use crate::model::source::ImportContext;
    use crate::rib::candidate_state::Observation;
    use pcap_evidence_core::depth::Limits;

    fn set(value: &Json, key: &'static str, replacement: Json) -> Json {
        let Json::Object(mut fields) = value.clone() else {
            panic!("an object")
        };
        match fields.iter_mut().find(|(name, _)| *name == key) {
            Some((_, old)) => *old = replacement,
            None => fields.push((key, replacement)),
        }
        Json::Object(fields)
    }
    fn expected(tables: &[&Claims]) -> BTreeSet<&'static str> {
        tables
            .iter()
            .flat_map(|table| table.fields.iter().map(|(key, _)| *key))
            .collect()
    }
    let limits = Limits::default();
    let keys = claim_keys();
    let refused = |field: &str, check: &dyn Fn(&'static str) -> Option<&'static str>| {
        keys.iter()
            .copied()
            .filter(|key| check(key) == Some(field))
            .collect::<BTreeSet<_>>()
    };

    // The stored-journal reader: top-level route-evidence claims. The
    // captured claims are optional; an imported document has none.
    let route = samples::imported_route_evidence();
    Observation::from_normalized(&route, None, &limits).unwrap();
    for (name, value) in CAPTURED_ROUTE_EVIDENCE.members() {
        Observation::from_normalized(&set(&route, name, value), None, &limits).unwrap();
    }
    let journal = refused("bgp_state_authority", &|key| {
        Observation::from_normalized(&set(&route, key, true.into()), None, &limits)
            .err()
            .map(|error| error.field)
    });
    assert_eq!(
        journal,
        expected(&[&ROUTE_EVIDENCE, &CAPTURED_ROUTE_EVIDENCE])
    );

    // The import-context reader, at the top level and in the clock.
    let context = samples::declaration().json();
    ImportContext::from_json(&context, &limits).unwrap();
    for (name, _) in IMPORT_CONTEXT.members() {
        let forged = set(&context, name, true.into());
        let error = ImportContext::from_json(&forged, &limits).unwrap_err();
        assert_eq!(error.field, "bgp_import_schema", "{name}");
    }
    let clock = crate::util::value_at(&context, "clock").unwrap();
    for (name, _) in IMPORT_CLOCK.members() {
        let forged = set(&context, "clock", set(clock, name, true.into()));
        let error = ImportContext::from_json(&forged, &limits).unwrap_err();
        assert_eq!(error.field, "bgp_import_clock", "{name}");
    }

    // The replay guard, anywhere in a caller's feed record.
    let replay = refused("bgp_replay_authority", &|key| {
        let forged = set(
            &route,
            "opaque_extension",
            Json::object([(key, true.into())]),
        );
        FeedRecord::from_normalized(0, &forged, Coverage::DeclaredComplete, &limits)
            .err()
            .map(|error| error.field)
    });
    assert_eq!(
        replay,
        expected(&[
            &REPLAY_RECEIPT,
            &REPLAY_ASSOCIATION,
            &IMPORT_CONTEXT,
            &IMPORT_CLOCK
        ])
    );
    assert_eq!(replay.len(), 13, "the keys the guard has always refused");

    // The association walker, anywhere in a caller's witness.
    let association = refused("bgp_association_authority", &|key| {
        let witness = Json::object([("nested", Json::object([(key, true.into())]))]);
        SelectionNote::from_source_event(SourceEventKind::Open, &witness, &limits)
            .err()
            .map(|error| error.field)
    });
    assert_eq!(association, expected(&[&ASSOCIATION_REPORT]));
    let agreeing = Json::object([(
        "nested",
        Json::Object(ASSOCIATION_REPORT.members().collect()),
    )]);
    SelectionNote::from_source_event(SourceEventKind::Open, &agreeing, &limits).unwrap();
}

/// One test per table, named after it.
macro_rules! table_tests {
    ($($table:ident),+ $(,)?) => {
        mod each_table {
            use super::{index, report, ALL};
            use std::collections::BTreeSet;
            $(
                #[test]
                #[allow(non_snake_case)]
                fn $table() {
                    assert!(
                        report().matched.contains(&index(&crate::render::claims::$table)),
                        "no golden or sample object carries exactly the claims of {}",
                        stringify!($table),
                    );
                }
            )+
            #[test]
            fn every_table_has_its_own_test() {
                let tested = [$(index(&crate::render::claims::$table)),+];
                assert_eq!(tested.into_iter().collect::<BTreeSet<_>>().len(), ALL.len());
            }
        }
    };
}

table_tests!(
    ROUTE_EVIDENCE,
    CAPTURED_ROUTE_EVIDENCE,
    OPEN_DETAIL,
    OPEN_WITNESS,
    AS_PATH_INTERPRETATIONS,
    PRODUCER_CONTEXT,
    CANDIDATE_STATE,
    IMPORT_CONTEXT,
    IMPORT_CLOCK,
    SESSION_SUMMARY,
    PIPELINE_RECEIPT,
    SESSION_SNAPSHOT,
    SESSION_STATE,
    SOURCE_JOURNAL,
    CAPTURED_SOURCE_EVENT,
    JOURNAL_REPLAY,
    SESSION_QUERY,
    ADJ_RIB_IN,
    MRT_SOURCE_STORE,
    MRT_REPLAY,
    COLLECTOR_CANDIDATE,
    BGP4MP_CANDIDATE,
    IMPORTED_SESSION_QUERY,
    MRT_SESSION_EVENT,
    MRT_OPEN_DETAIL,
    MRT_ROUTE_REFRESH_DETAIL,
    MRT_MESSAGE_EVIDENCE,
    MRT_STREAM_RECEIPT,
    MRT_STREAM_EVENT,
    MRT_IMPORT_RECEIPT,
    BMP_SOURCE_STORE,
    BMP_REPLAY,
    BMP_CANDIDATE_QUERY,
    BMP_EVENT,
    BMP_PEER_UP_DETAIL,
    BMP_PEER_DOWN_DETAIL,
    BMP_UPDATE_DETAIL,
    BMP_IMPORT_RECEIPT,
    STORE_REFERENCE,
    ROUTE_ROW,
    PERSISTED_QUERY,
    OBSERVATION_MATCH,
    POLICY_RESULT_ENDPOINT,
    POLICY_RESULT_PROPAGATION,
    PERSISTED_POLICY_RESULT,
    PERSISTED_ASSOCIATION,
    EVIDENCE_MANIFEST,
    EVIDENCE_ROW,
    EVIDENCE_WINDOW,
    EXPECTATIONS,
    CHANGES,
    REPLAY_RECEIPT,
    REPLAY_ASSOCIATION,
    ASSOCIATION_REPORT,
    ASSOCIATION_CLOCK,
);

/// Outputs the goldens do not reach, rendered from small synthetic sources.
mod samples;
