use super::*;
use pcap_evidence_core::tunnel::{TunnelEndpoints, TunnelHop, TunnelPath};
use pcap_evidence_protocols::modbus::registers::Scalar;

const SAMPLE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/schema_samples/register-model.v2.json"
));
const OPEN: &str = r#"{"capture_point":"*","interface":"*","vlans":"*","tunnel_path":"*"}"#;
const FOREVER: &str = r#""all_time""#;
const FIELD: &str = r#"{"name":"n","address":7,"type":"u16","swap_bytes_in_word":false,"scale_numerator":"1","scale_denominator":"1","offset_numerator":"0","offset_denominator":"1","unit":"rpm"}"#;

fn server() -> Endpoint {
    Endpoint {
        address: [192, 0, 2, 2].into(),
        port: 502,
    }
}

fn tap() -> Scope {
    Scope {
        section: 0,
        interface: 7,
        link_interface: None,
        vlans: vec![42],
        tunnel: TunnelPath::default(),
    }
}

fn version(label: &str, scope: &str, validity: &str) -> String {
    format!(
        r#"{{"identifier":"pump","version":"{label}","server":{{"address":"192.0.2.2","port":502}},"unit_id":1,"scope":{scope},"validity":{validity},"holding":[{FIELD}],"input":[]}}"#
    )
}

fn interval(start: i128, end: i128) -> String {
    format!(r#"{{"start_unix_ns":"{start}","end_unix_ns":"{end}"}}"#)
}

fn document(versions: &[String]) -> String {
    format!(
        r#"{{"schema":"pcap-evidence.register-model.v2","maps":[{}]}}"#,
        versions.join(",")
    )
}

fn load(versions: &[String]) -> Maps {
    Maps::parse(&document(versions)).unwrap()
}

fn selected(m: &Maps) -> &Version {
    let selection = m.select(server(), 1, "tap", &tap(), Some(0), None);
    assert_eq!(selection.reason, None);
    selection.request.unwrap()
}

#[test]
fn sample_keeps_the_two_spaces_independent_and_preserves_v1_fields() {
    let maps = Maps::parse(SAMPLE).unwrap();
    assert_eq!(
        maps.sha256(),
        pcap_evidence_core::sha256::digest(SAMPLE.as_bytes())
    );
    let v = selected(&maps);
    assert_eq!(v.scope(), OPEN);
    assert_eq!(v.validity().encode(), FOREVER);
    assert_eq!(v.identifier, "fc23-example");
    assert_eq!(v.version, "1");
    assert_eq!(v.holding.fields[0].address, 0xabcd);
    assert_eq!(v.holding.fields[0].word_order, [0, 1]);
    assert_eq!(v.holding.fields[1].address, 7);
    assert_eq!(v.holding.fields[1].scalar, Scalar::U16);
    assert_eq!(v.input.fields[0].address, 7);
    assert_eq!(v.input.fields[0].scalar, Scalar::I16);
    assert_eq!(v.input.fields[0].scale_denominator, 100);
    assert!(v
        .holding
        .json()
        .encode()
        .contains("pcap-evidence.register-model.v1"));
    assert!(v
        .holding
        .json()
        .encode()
        .contains(r#""word_order":["0","1"]"#));
}

#[test]
fn all_scalars_and_exact_numeric_extremes_load_without_coercion() {
    for scalar in [
        Scalar::U16,
        Scalar::I16,
        Scalar::U32,
        Scalar::I32,
        Scalar::U64,
        Scalar::I64,
        Scalar::F32,
        Scalar::F64,
    ] {
        let order = Json::array((0..scalar.words()).rev().map(Json::int)).encode();
        let row = version("1", OPEN, FOREVER)
            .replace(
                r#""type":"u16""#,
                &format!(r#""type":"{}","word_order":{order}"#, scalar.name()),
            )
            .replace(
                r#""scale_numerator":"1""#,
                r#""scale_numerator":"-9223372036854775808""#,
            )
            .replace(
                r#""scale_denominator":"1""#,
                r#""scale_denominator":"18446744073709551615""#,
            );
        let maps = load(&[row]);
        let field = &selected(&maps).holding.fields[0];
        assert_eq!(field.scalar, scalar);
        assert_eq!(
            (field.scale_numerator, field.scale_denominator),
            (i64::MIN, u64::MAX)
        );
    }
}

#[test]
fn invalid_declarations_do_not_yield_partial_maps() {
    let incomplete = pattern(15).replace(r#","link_interface":null"#, "");
    assert_eq!(
        Maps::parse(&document(&[version("v", &incomplete, FOREVER)]))
            .unwrap_err()
            .field,
        "map_scope_undeclared"
    );
    for (before, after, field) in [
        (r#", "tunnel_path": "*""#, "", "map_scope_undeclared"),
        (r#""type": "u32""#, r#""type": "u24""#, "map_scalar"),
        (r#""word_order": ["0", "1"],"#, "", "map_word_order"),
        (r#"["0", "1"]"#, r#"["1","1"]"#, "map_field"),
        (r#""address": 43981"#, r#""address": 65535"#, "map_field"),
        (
            r#""address": 43981"#,
            r#""address": 6"#,
            "map_field_overlap",
        ),
        (r#""name": "setpoint""#, r#""name": "counter""#, "map_field"),
        (
            r#""scale_denominator": "1""#,
            r#""scale_denominator": "0""#,
            "map_denominator",
        ),
        (
            r#""offset_denominator": "1""#,
            r#""offset_denominator": "0""#,
            "map_denominator",
        ),
        (
            r#""offset_numerator": "0""#,
            r#""offset_numerator": "9223372036854775808""#,
            "map_number",
        ),
        (r#""unit_id": 1"#, r#""unit_id": 1,"unit_id":2"#, "map_json"),
        (
            r#""unit_id": 1"#,
            r#""unit_id": 1,"ignored":true"#,
            "map_keys",
        ),
        (r#""unit_id": 1"#, r#""unit_id": 256"#, "map_number"),
        (r#""vlans": "*""#, r#""vlans": [4096]"#, "map_vlans"),
    ] {
        let bad = SAMPLE.replacen(before, after, 1);
        assert_eq!(Maps::parse(&bad).unwrap_err().field, field, "{before}");
    }
    for validity in [interval(1, 0), interval(1, 1)] {
        let text = document(&[version("1", OPEN, &validity)]);
        assert_eq!(Maps::parse(&text).unwrap_err().field, "map_interval");
    }
}

#[test]
fn reject_overlapping_intervals_for_the_same_device_and_declaration() {
    let a = version("a", OPEN, &interval(-10, 10));
    for when in [
        FOREVER.to_owned(),
        interval(9, 11),
        interval(-9, -8),
        interval(-10, 10),
    ] {
        let b = version("b", OPEN, &when).replace("pump", "other-id");
        assert_eq!(
            Maps::parse(&document(&[b, a.clone()])).unwrap_err().field,
            "map_interval_overlap"
        );
    }
    let m = load(&[
        a.clone(),
        a.replace("192.0.2.2", "192.0.2.3"),
        a.replace("502", "503"),
        a.replace(r#""unit_id":1"#, r#""unit_id":2"#),
    ]);
    assert_eq!(m.devices.len(), 4);
    for (endpoint, unit) in [
        (server(), 3),
        (
            Endpoint {
                port: 504,
                ..server()
            },
            1,
        ),
    ] {
        let absent = m.select(endpoint, unit, "tap", &tap(), None, None);
        assert_eq!(absent.reason, Some("no_map_version"));
        assert!(absent.scope.is_none());
    }
}

#[test]
fn version_change_and_missing_timestamp_do_not_affect_writes() {
    let a = version("a", OPEN, &interval(-5, 10));
    let versions = load(&[version("b", OPEN, &interval(10, 20)), a.clone()]);
    let select = |req, resp| versions.select(server(), 1, "tap", &tap(), req, resp);
    assert_eq!(select(Some(-5), None).request.unwrap().version, "a");
    assert_eq!(select(Some(10), None).request.unwrap().version, "b");
    assert_eq!(select(Some(20), None).reason, Some("no_map_version"));
    assert_eq!(select(None, None).reason, Some("map_time_unknown"));
    assert_eq!(select(Some(0), Some(None)).reason, Some("map_time_unknown"));
    assert_eq!(select(Some(0), None).reason, None);
    let changed = select(Some(9), Some(Some(10)));
    assert_eq!(
        changed.reason,
        Some("map_version_changed_within_transaction")
    );
    assert_eq!(changed.request.unwrap().version, "a");
    assert_eq!(changed.response.unwrap().version, "b");
    let single = load(&[a]);
    let read = |t| single.select(server(), 1, "tap", &tap(), Some(1), Some(Some(t)));
    assert_eq!(read(9).reason, None);
    let mismatch = read(10);
    assert_eq!(mismatch.reason, Some("map_time_mismatch"));
    assert_eq!(mismatch.request.unwrap().version, "a");
    assert!(mismatch.response.is_none());
    let always = load(&[version("forever", OPEN, FOREVER)]);
    assert_eq!(
        always
            .select(server(), 1, "tap", &tap(), None, Some(None))
            .reason,
        None
    );
}

fn pattern(mask: u8) -> String {
    let mut fixed: Vec<_> = vec![];
    if let Json::Object(fields) = scope_json("tap", &tap()) {
        for (i, (key, value)) in fields.into_iter().enumerate() {
            fixed.push((
                key,
                if mask & (1 << i) == 0 {
                    "*".into()
                } else {
                    value
                },
            ));
        }
    }
    Json::object(fixed).encode()
}

#[test]
fn scope_precedence_is_partial_order_not_fixed_component_count() {
    for a in 0..16 {
        for b in a + 1..16 {
            let m = load(&[
                version("b", &pattern(b), FOREVER),
                version("a", &pattern(a), FOREVER),
            ]);
            let got = m.select(server(), 1, "tap", &tap(), Some(0), None);
            if a & b == a {
                assert_eq!(got.reason, None);
                assert_eq!(got.request.unwrap().version, "b");
            } else {
                assert_eq!(got.reason, Some("map_scope_ambiguous"), "{a} {b}");
                assert!(got.request.is_none());
            }
        }
    }
    let m = load(&[
        version("a", &pattern(3), FOREVER),
        version("b", &pattern(4), FOREVER),
        version("full", &pattern(15), FOREVER),
    ]);
    assert_eq!(selected(&m).version, "full");
}

#[test]
fn expired_specific_version_prevents_fallback_even_for_unknown_time() {
    let m = load(&[
        version("general", OPEN, FOREVER),
        version("specific", &pattern(15), &interval(-1, 1)),
    ]);
    let got = m.select(server(), 1, "tap", &tap(), Some(1), None);
    assert_eq!(got.reason, Some("no_map_version"));
    assert_eq!(got.scope.unwrap(), pattern(15));
    assert_eq!(
        m.select(server(), 1, "tap", &tap(), None, None).reason,
        Some("map_time_unknown")
    );
    assert_eq!(
        m.select(server(), 1, "tap", &tap(), Some(0), Some(Some(1)))
            .reason,
        Some("map_time_mismatch")
    );
    for scope in [
        Scope {
            section: 1,
            ..tap()
        },
        Scope {
            interface: 8,
            ..tap()
        },
        Scope {
            link_interface: Some(0),
            ..tap()
        },
        Scope {
            vlans: vec![43],
            ..tap()
        },
    ] {
        let got = m.select(server(), 1, "tap", &scope, Some(0), None);
        assert_eq!(got.request.unwrap().version, "general");
    }
}

#[test]
fn typed_tunnels_keep_hop_order_and_canonical_outer_addresses() {
    let outer = TunnelEndpoints::canonical([192, 0, 2, 2].into(), [192, 0, 2, 1].into());
    let mut hops = vec![
        TunnelHop::Wlan {
            bssid: [1, 2, 3, 4, 5, 6],
        },
        TunnelHop::Mpls {
            labels: vec![16, 17],
        },
        TunnelHop::Gre { key: None, outer },
        TunnelHop::Gre {
            key: Some(3),
            outer,
        },
        TunnelHop::Vxlan { vni: 42, outer },
        TunnelHop::Geneve { vni: 7, outer },
    ];
    let s = Scope {
        tunnel: TunnelPath::from_hops(hops.clone()),
        ..tap()
    };
    let exact = scope_json("tap", &s).encode();
    let reversed = exact.replace(r#""192.0.2.1","192.0.2.2""#, r#""192.0.2.2","192.0.2.1""#);
    assert_ne!(exact, reversed);
    let a = load(&[version("tunnel", &exact, FOREVER)]);
    let b = load(&[version("tunnel", &reversed, FOREVER)]);
    let selected = |maps: &Maps| {
        maps.select(server(), 1, "tap", &s, None, None)
            .request
            .unwrap()
            .sha256
    };
    assert_eq!(selected(&a), selected(&b));
    hops.swap(0, 1);
    let changed = Scope {
        tunnel: TunnelPath::from_hops(hops),
        ..tap()
    };
    assert_eq!(
        a.select(server(), 1, "tap", &changed, None, None).reason,
        Some("no_map_version")
    );
    for bad in [
        exact.replace(r#""vni":42"#, r#""vni":16777216"#),
        exact.replace("192.0.2.1", "::1"),
        exact.replace("[16,17]", "[]"),
        exact.replace("vxlan", "unknown"),
    ] {
        assert!(Maps::parse(&document(&[version("bad", &bad, FOREVER)])).is_err());
    }
}

#[test]
fn per_version_identity_is_typed_and_bound_to_both_spaces() {
    let original = version("1", OPEN, FOREVER);
    let baseline = load(std::slice::from_ref(&original));
    let digest = selected(&baseline).sha256;
    let explicit = original.replace(r#""name":"n""#, r#""name":"n", "word_order":["0"]"#);
    let normalized = load(&[explicit]);
    assert_ne!(baseline.sha256(), normalized.sha256());
    assert_eq!(digest, selected(&normalized).sha256);
    for change in [
        version("2", OPEN, FOREVER),
        version("1", &pattern(1), FOREVER),
        version("1", OPEN, &interval(-1, 1)),
        original.replace("rpm", "psi"),
        original.replace("false", "true"),
        original.replace(r#""input":[]"#, &format!(r#""input":[{FIELD}]"#)),
    ] {
        assert_ne!(digest, selected(&load(&[change])).sha256);
    }
}

#[test]
fn declaration_file_and_collection_limits_are_inclusive() {
    let mut padded = format!("{SAMPLE:width$}", width = MAX_MODEL_BYTES);
    assert_eq!(padded.len(), MAX_MODEL_BYTES);
    Maps::parse(&padded).unwrap();
    padded.push(' ');
    assert_eq!(Maps::parse(&padded).unwrap_err().field, "map_bytes");
    let mut versions = (0..256)
        .map(|i| version(&i.to_string(), OPEN, &interval(i, i + 1)))
        .collect::<Vec<_>>();
    assert_eq!(selected(&load(&versions)).version, "0");
    versions.push(version("last", OPEN, &interval(256, 257)));
    assert_eq!(
        Maps::parse(&document(&versions)).unwrap_err().field,
        "map_versions"
    );
    let mut fields = (0..1024)
        .map(|i| {
            FIELD
                .replace(r#""n""#, &format!(r#""n{i}""#))
                .replace(":7,", &format!(":{i},"))
        })
        .collect::<Vec<_>>();
    let row = version("v", OPEN, FOREVER);
    let whole = |fields: &[String]| document(&[row.replace(FIELD, &fields.join(","))]);
    assert_eq!(
        selected(&Maps::parse(&whole(&fields)).unwrap())
            .holding
            .fields
            .len(),
        1024
    );
    fields.push(FIELD.into());
    assert_eq!(
        Maps::parse(&whole(&fields)).unwrap_err().field,
        "map_fields"
    );
}
