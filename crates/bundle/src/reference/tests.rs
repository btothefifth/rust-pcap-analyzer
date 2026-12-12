use super::*;
use Basis::{ReproducedDerivation as Rerun, SourceRecords as Source, StoredBundle as Stored};

fn span(frame: u64) -> Span {
    Span {
        object: None,
        source_sha256: [0x11; 32],
        member: 3,
        frame,
        record_offset: 512,
        record_length: 128,
        record_sha256: [0x22; 32],
        data_offset: 16,
        packet_offset: 34,
        length: 2,
        bytes_sha256: [0x33; 32],
    }
}

fn derived(inputs: Vec<Digest>) -> Derived {
    Derived {
        kind: Kind::Field,
        component: "decoder".into(),
        version: "v1".into(),
        profile_sha256: [0x44; 32],
        inputs,
        model: None,
        parameters: [("z".into(), "2".into()), ("a".into(), "1".into())].into(),
        output_sha256: [0x55; 32],
    }
}

fn insert(refs: &mut References, r: Reference) -> Digest {
    let id = r.digest().unwrap();
    refs.insert(id, r);
    id
}

#[derive(Default)]
struct Local {
    reads: usize,
    runs: usize,
    source_size: u64,
    run_size: u64,
    source_outcome: Option<Outcome>,
}

impl Checks for Local {
    fn source(&mut self, _: &Span, budget: &mut Budget) -> Result<Outcome> {
        budget.source_bytes(self.source_size)?;
        self.reads += 1;
        Ok(self.source_outcome.unwrap_or(Outcome::Verified))
    }

    fn reproduce(&mut self, d: &Derived, budget: &mut Budget) -> Result<Reproduction> {
        if d.version != "v1" {
            return Ok(Reproduction::Unavailable("producer_version"));
        }
        if d.model.is_some() {
            return Ok(Reproduction::Unavailable("register_map"));
        }
        budget.producer_bytes(self.run_size)?;
        self.runs += 1;
        Ok(Reproduction::Output([0x55; 32]))
    }
}

fn limit<T: std::fmt::Debug>(result: Result<T>, field: &str) {
    let e = result.unwrap_err();
    assert_eq!((e.code, e.field), (ErrorCode::LimitExceeded, field));
}

#[test]
fn binary_v1_is_independent_of_json_and_parameter_insertion_order() {
    let s = Reference::Span(span(4));
    let mut d = derived(vec![[0x11; 32], [0x22; 32]]);
    let r = Reference::Derived(d.clone());
    // Independently framed with little-endian integers and u32-prefixed strings.
    assert_eq!(
        name(&s.digest().unwrap()),
        "ff49f39b53735cb969bbd2cbd3f707d952833e63d579137a18ba7cb3456f3067"
    );
    assert_eq!(
        name(&r.digest().unwrap()),
        "66ff8b247082ca4bd527b3bcf91290973c0971564f2da4c1fc7c689affc351ea"
    );
    assert!(s.json().unwrap().encode().contains(r#""frame":"4""#));
    assert!(r.json().unwrap().encode().contains(r#""kind":"field""#));
    for reference in [&s, &r] {
        let bytes = reference.encode().unwrap();
        assert_eq!(&Reference::decode(&bytes).unwrap(), reference);
        for end in 0..bytes.len() {
            assert_eq!(
                Reference::decode(&bytes[..end]).unwrap_err().field,
                "malformed_reference"
            );
        }
    }
    d.parameters = [("a".into(), "1".into()), ("z".into(), "2".into())].into();
    assert_eq!(Reference::Derived(d.clone()).digest(), r.digest());
    d.inputs.swap(0, 1);
    assert_ne!(Reference::Derived(d).digest(), r.digest());
}

fn model() -> Model {
    Model {
        id: "map".into(),
        version: "1".into(),
        sha256: [8; 32],
        scope: "site".into(),
        time_rule: "at_request".into(),
    }
}

#[test]
fn changing_an_object_version_producer_model_or_selection_changes_identity() {
    let mut s = span(4);
    s.object = Some(ObjectIdentity {
        store: "test".into(),
        key: "capture".into(),
        version: "one".into(),
    });
    let r = Reference::Span(s.clone());
    assert_eq!(Reference::decode(&r.encode().unwrap()).unwrap(), r);
    s.object.as_mut().unwrap().version = "two".into();
    assert_ne!(Reference::Span(s).digest(), r.digest());

    let mut d = derived(vec![r.digest().unwrap()]);
    d.kind = Kind::Interpretation;
    d.model = Some(model());
    let original = Reference::Derived(d.clone());
    assert_eq!(
        Reference::decode(&original.encode().unwrap()).unwrap(),
        original
    );
    let edits: &[fn(&mut Derived)] = &[
        |d| d.kind = Kind::Address,
        |d| d.version.push('2'),
        |d| d.component.push('2'),
        |d| d.profile_sha256[0] ^= 1,
        |d| d.parameters.get_mut("a").unwrap().push('2'),
        |d| d.model.as_mut().unwrap().id.push('2'),
        |d| d.model.as_mut().unwrap().version.push('2'),
        |d| d.model.as_mut().unwrap().sha256[0] ^= 1,
        |d| d.model.as_mut().unwrap().scope.push('2'),
        |d| d.model.as_mut().unwrap().time_rule.push('2'),
        |d| d.output_sha256[0] ^= 1,
    ];
    for edit in edits {
        let mut changed = d.clone();
        edit(&mut changed);
        assert_ne!(Reference::Derived(changed).digest(), original.digest());
    }
}

#[test]
fn reject_unknown_tags_noncanonical_maps_invalid_spans_and_trailing_bytes() {
    let s = Reference::Span(span(4));
    for (offset, reason) in [(0, "version"), (1, "type"), (2, "noncanonical boolean")] {
        let mut bytes = s.encode().unwrap();
        bytes[offset] = 9;
        let err = Reference::decode(&bytes).unwrap_err();
        assert_eq!(
            (err.field, err.detail.as_str()),
            ("malformed_reference", reason)
        );
    }
    let mut bytes = Reference::Derived(derived(vec![])).encode().unwrap();
    let n = bytes.len();
    // Two one-byte parameter names followed by their one-byte values.
    bytes.swap(n - 48, n - 38);
    assert_eq!(
        Reference::decode(&bytes).unwrap_err().detail,
        "parameter_order"
    );
    let mut bytes = s.encode().unwrap();
    bytes.push(0);
    assert_eq!(
        Reference::decode(&bytes).unwrap_err().field,
        "malformed_reference"
    );
    for invalid in [
        span(0),
        Span {
            record_offset: u64::MAX,
            ..span(4)
        },
        Span {
            length: u32::MAX,
            ..span(4)
        },
    ] {
        assert_eq!(
            Reference::Span(invalid).digest().unwrap_err().field,
            "malformed_reference"
        );
    }
}

#[test]
fn bad_binding_or_dangling_input_aborts_before_any_check() {
    let mut refs = References::new();
    let root = insert(&mut refs, Reference::Span(span(3)));
    let other = insert(&mut refs, Reference::Span(span(4)));
    let mut local = Local::default();
    refs.insert(other, Reference::Span(span(5)));
    let err = resolve(&refs, &[root, other], &[Source], &mut local).unwrap_err();
    assert_eq!(
        (err.field, err.detail.as_str()),
        ("malformed_reference", "digest_mismatch")
    );
    refs.remove(&other);
    let derived = insert(&mut refs, Reference::Derived(derived(vec![other])));
    let err = resolve(&refs, &[root, derived], &[Source], &mut local).unwrap_err();
    assert_eq!(err.detail, "missing_reference");
    assert_eq!(local.reads, 0);
}

#[test]
fn bases_are_independent_and_missing_dependencies_keep_their_reason() {
    let mut refs = References::new();
    let id = insert(&mut refs, Reference::Span(span(4)));
    let d = derived(vec![id]);
    let mut local = Local {
        source_outcome: Some(Outcome::Contradicted("record_sha256")),
        ..Default::default()
    };
    for (input, expected) in [
        (d.clone(), Outcome::Verified),
        (
            Derived {
                version: "v2".into(),
                ..d.clone()
            },
            Outcome::Unavailable("producer_version"),
        ),
        (
            Derived {
                model: Some(model()),
                ..d.clone()
            },
            Outcome::Unavailable("register_map"),
        ),
        (
            Derived {
                output_sha256: [0; 32],
                ..d
            },
            Outcome::Contradicted("output_sha256"),
        ),
    ] {
        let root = insert(&mut refs, Reference::Derived(input));
        let results = resolve(&refs, &[root], &[Source, Rerun, Stored], &mut local).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[&root][&Stored], Outcome::Verified);
        assert_eq!(
            results[&root][&Source],
            Outcome::Contradicted("record_sha256")
        );
        assert_eq!(results[&root][&Rerun], expected);
    }
    assert_eq!((local.reads, local.runs), (4, 2));
    let empty = insert(&mut refs, Reference::Derived(derived(vec![])));
    let results = resolve(&refs, &[id, empty], &[Source, Rerun], &mut local).unwrap();
    assert_eq!(results[&id][&Rerun], Outcome::Unavailable("no_derivation"));
    assert_eq!(
        results[&empty][&Source],
        Outcome::Unavailable("no_source_records")
    );
    assert_eq!(results[&empty][&Rerun], Outcome::Verified);
}

#[test]
fn exact_distinct_reference_limit_and_default_basis() {
    let mut refs = References::new();
    let ids: Vec<_> = (1..=4097)
        .map(|n| insert(&mut refs, Reference::Span(span(n))))
        .collect();
    let mut local = Local::default();
    let results = resolve(&refs, &ids[..4096], &[], &mut local).unwrap();
    assert_eq!(results.len(), 4096);
    assert_eq!(results[&ids[0]], [(Stored, Outcome::Verified)].into());
    limit(
        resolve(&refs, &ids, &[], &mut local),
        "references_per_request",
    );
    assert_eq!((local.reads, local.runs), (0, 0));
}

#[test]
fn exact_rerun_limit_and_shared_dependencies_across_roots() {
    let mut refs = References::new();
    let id = insert(&mut refs, Reference::Span(span(4)));
    let shared = insert(&mut refs, Reference::Derived(derived(vec![id])));
    let mut roots = vec![shared, shared];
    for n in 0..256 {
        let mut d = derived(vec![shared, shared]);
        d.parameters.insert("index".into(), n.to_string());
        roots.push(insert(&mut refs, Reference::Derived(d)));
    }
    let mut local = Local::default();
    let results = resolve(&refs, &roots[..257], &[Source, Rerun, Rerun], &mut local).unwrap();
    assert_eq!(results.len(), 256);
    assert_eq!((local.reads, local.runs), (1, 256));
    limit(
        resolve(&refs, &roots, &[Rerun], &mut local),
        "derivation_reruns",
    );
    assert_eq!(local.runs, 512);
}

#[test]
fn exact_fanout_and_depth_even_after_cache_hit() {
    let mut refs = References::new();
    let span = insert(&mut refs, Reference::Span(span(4)));
    let a = insert(&mut refs, Reference::Derived(derived(vec![span; 8192])));
    let b = insert(&mut refs, Reference::Derived(derived(vec![a; 8192])));
    let c = insert(&mut refs, Reference::Derived(derived(vec![span])));
    let mut local = Local::default();
    resolve(&refs, &[a, b, a], &[Rerun], &mut local).unwrap();
    assert_eq!(local.runs, 2);
    limit(
        resolve(&refs, &[a, b, c], &[Rerun], &mut local),
        "input_references_per_request",
    );
    let mut chain = vec![span];
    for i in 0..33 {
        chain.push(insert(
            &mut refs,
            Reference::Derived(derived(vec![chain[i]])),
        ));
    }
    resolve(&refs, &[chain[30], chain[32]], &[], &mut local).unwrap();
    limit(
        resolve(&refs, &[chain[30], chain[33]], &[], &mut local),
        "reference_depth",
    );
    limit(
        resolve(&refs, &[chain[33]], &[], &mut local),
        "reference_depth",
    );
}

#[test]
fn exact_byte_limits_without_allocating_large_buffers() {
    let mut refs = References::new();
    let mut roots = Vec::new();
    for frame in [1, 2, 3] {
        let id = insert(&mut refs, Reference::Span(span(frame)));
        roots.push(insert(&mut refs, Reference::Derived(derived(vec![id]))));
    }
    let mut local = Local {
        source_size: 32 << 20,
        run_size: 32 << 20,
        ..Default::default()
    };
    resolve(&refs, &roots[..2], &[Source, Rerun], &mut local).unwrap();
    limit(
        resolve(&refs, &roots, &[Source], &mut local),
        "source_bytes_read",
    );
    limit(
        resolve(&refs, &roots, &[Rerun], &mut local),
        "producer_input_bytes",
    );
    let mut budget = Budget::default();
    budget.source_bytes(64 << 20).unwrap();
    budget.producer_bytes(64 << 20).unwrap();
    limit(budget.source_bytes(1), "source_bytes_read");
    limit(budget.producer_bytes(1), "producer_input_bytes");
    limit(budget.source_bytes(u64::MAX), "source_bytes_read");
    witnesses(16).unwrap();
    limit(witnesses(17), "witnesses_per_range");
    rendered(16 << 20).unwrap();
    limit(rendered((16 << 20) + 1), "rendered_output_bytes");
}

#[test]
fn unavailable_input_is_never_promoted_by_another_layer() {
    let mut refs = References::new();
    let id = insert(&mut refs, Reference::Span(span(4)));
    let missing = Derived {
        version: "unknown".into(),
        ..derived(vec![id])
    };
    let a = insert(&mut refs, Reference::Derived(missing));
    let b = insert(&mut refs, Reference::Derived(derived(vec![id])));
    let root = insert(&mut refs, Reference::Derived(derived(vec![b, a])));
    let mut local = Local {
        source_outcome: Some(Outcome::Unavailable("source_read")),
        ..Default::default()
    };
    let results = resolve(&refs, &[root], &[Rerun, Source], &mut local).unwrap();
    assert_eq!(
        results[&root][&Rerun],
        Outcome::Unavailable("producer_version")
    );
    assert_eq!(results[&root][&Source], Outcome::Unavailable("source_read"));
    assert_eq!((local.reads, local.runs), (1, 1));
}
