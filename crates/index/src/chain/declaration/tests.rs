use super::*;
use pcap_evidence_core::capture::{CaptureIter, ParseMode};
use pcap_evidence_core::Limits;
use pcap_evidence_testkit::capture::{Pcap, PcapNg};
use pcap_evidence_testkit::scratch::Scratch;

const SAMPLE: &str = include_str!("../../../tests/fixtures/schema_samples/capture-chain.json");
const LINES: &str = include_str!("../../../tests/fixtures/schema_samples/capture-chain.v2.json");
const INPUT: &str = r#"
{
  "schema": "pcap-evidence.capture-chain.v1",
  "header": {
    "capture_point": "tap",
    "epoch": "0909090909090909090909090909090909090909090909090909090909090909",
    "interfaces": [
      {"id":7, "link_type":1, "name":"eth0"},
      {"id":8, "link_type":101, "name":null}
    ]
  },
  "members": [
    {
      "sequence": 1, "object":{"store":"local", "key":"first", "version":"v1"},
      "expected_sha256":null,
      "mappings":[{"section":0,"interface":0,"logical":7}]
    },
    {
      "sequence": 2, "object":{"store":"local", "key":"second", "version":"v1"},
      "expected_sha256":"abababababababababababababababababababababababababababababababab",
      "mappings":[{"section":0,"interface":0,"logical":8}]
    }
  ]
}
"#;

fn declaration() -> Declaration {
    Declaration::from_json(INPUT).unwrap()
}

#[test]
fn sealed_json_and_file_round_trip_without_clobber() {
    let d = declaration();
    assert_eq!(d.json().unwrap().encode(), SAMPLE.trim_end());
    assert_eq!(Declaration::from_json(SAMPLE).unwrap(), d);
    let dir = Scratch::new("chain-declaration");
    assert_eq!(Declaration::read(&dir.write("input", INPUT)).unwrap(), d);
    let path = dir.join("sealed");
    d.write_new(&path).unwrap();
    assert_eq!(
        d.write_new(&path).unwrap_err().code,
        ErrorCode::OutputExists
    );
    assert_eq!(Declaration::read(&path).unwrap(), d);
    let mut bytes = d.encode().unwrap();
    for cut in [0, 1, MAGIC.len(), bytes.len() - 1] {
        assert!(Declaration::decode(&bytes[..cut]).is_err());
    }
    bytes[MAGIC.len()] ^= 1;
    assert!(Declaration::decode(&bytes).is_err());
    let mut noncanonical = [MAGIC.as_slice(), INPUT.as_bytes()].concat();
    let seal = sealed::digest(&[FILE_DOMAIN, &noncanonical]);
    noncanonical.extend_from_slice(&seal);
    assert!(Declaration::decode(&noncanonical).is_err());
}

#[test]
fn parts_bind_mappings_sources_and_header_independently_of_append() {
    let mut d = declaration();
    let first = d.members[0].digest().unwrap();
    let header = d.header.digest().unwrap();
    d.members.pop();
    assert_eq!(d.members[0].digest().unwrap(), first);
    assert_eq!(d.header.digest().unwrap(), header);
    d.members[0].mappings[0].logical = 8;
    assert_ne!(d.members[0].digest().unwrap(), first);
    assert_eq!(d.header.digest().unwrap(), header);
    for changed in [
        SAMPLE.replace("first", "other"),
        SAMPLE.replace("eth0", "eth1"),
        SAMPLE.replace("abab", "abba"),
        SAMPLE.replace("\"logical\":7", "\"logical\":8"),
    ] {
        assert!(Declaration::from_json(&changed).is_err());
    }
}

#[test]
fn authored_json_checks_shape_escapes_ordinals_and_bounds() {
    let quoted = INPUT.replace("first", r#"a\t\\\"\uD83D\uDC1F"#);
    let parsed = Declaration::from_json(&quoted).unwrap();
    assert_eq!(parsed.members[0].object.key, "a\t\\\"🐟");
    assert_eq!(
        Declaration::decode(&parsed.encode().unwrap()).unwrap(),
        parsed
    );
    for malformed in [
        INPUT.replace("first", r#"\uD83D"#),
        INPUT.replace("first", r#"\uDC1F"#),
        INPUT.replace("first", &"x".repeat(MAX_TEXT + 1)),
        INPUT.replace("first", "second"),
        INPUT.replace("\"id\":7", "\"id\":7,\"id\":7"),
        INPUT.replace("\"id\":7", "\"id\":7,\"extra\":0"),
        INPUT.replace("\"id\":7", "\"id\":8"),
        INPUT.replace("\"logical\":7", "\"logical\":9"),
        INPUT.replace("\"logical\":7", "\"logical\":7.0"),
        INPUT.replace("\"sequence\": 2", "\"sequence\": 3"),
        INPUT.replace("\"sequence\": 2", "\"sequence\": 1 2"),
        INPUT.replace("\"name\":null", "\"name\":true"),
        INPUT.replace("\"expected_sha256\":null,", ""),
        INPUT.replace("abab", "ABAB"),
    ] {
        assert!(Declaration::from_json(&malformed).is_err(), "{malformed}");
    }
    let oversized = " ".repeat(MAX_DECLARATION_BYTES + 1);
    assert_eq!(
        Declaration::from_json(&oversized).unwrap_err().code,
        ErrorCode::LimitExceeded
    );
}

fn check(d: &Declaration, bytes: &[u8]) -> Result<InterfaceMap> {
    let mut map = InterfaceMap::new(&d.header, &d.members[0])?;
    for record in CaptureIter::new(bytes, Limits::default(), ParseMode::Strict)? {
        map.record(&record?)?;
    }
    map.finish()?;
    Ok(map)
}

fn scope(section: u32, interface: u32) -> Scope {
    Scope {
        section,
        interface,
        link_interface: Some(3),
        vlans: vec![1, 2],
        tunnel: Default::default(),
    }
}

#[test]
fn pcap_checks_link_type_and_only_changes_container_identity() {
    let d = declaration();
    assert!(check(&d, &Pcap::new(101).bytes()).is_err());
    let mut s = scope(0, 0);
    let unverified = InterfaceMap::new(&d.header, &d.members[0]).unwrap();
    assert!(unverified.apply(&mut s).is_err());
    let map = check(&d, &Pcap::new(0x2400_0001).big_endian().bytes()).unwrap();
    map.apply(&mut s).unwrap();
    assert_eq!(s, scope(0, 7));
    assert!(map.apply(&mut scope(1, 0)).is_err());
}

#[test]
fn pcapng_checks_unused_interfaces_and_restarted_section_ordinals() {
    let mut d = declaration();
    let bytes = PcapNg::new()
        .interface(1, 0)
        .section()
        .interface(101, 0)
        .bytes();
    assert!(check(&d, &bytes).is_err());
    d.members[0].mappings.push(Mapping {
        section: 1,
        interface: 0,
        logical: 8,
    });
    let map = check(&d, &bytes).unwrap();
    let mut s = scope(1, 0);
    map.apply(&mut s).unwrap();
    assert_eq!(s, scope(0, 8));
    assert!(check(&d, &PcapNg::new().interface(1, 0).bytes()).is_err());
    assert!(check(
        &d,
        &PcapNg::new()
            .interface(101, 0)
            .section()
            .interface(1, 0)
            .bytes()
    )
    .is_err());
    d.members[0].mappings[1].section = 0;
    assert!(d.validate().is_err());
    d.members[0].mappings[1].interface = 1;
    d.members[0].mappings[1].logical = 7;
    assert!(d.validate().is_err());
}

#[test]
fn pcapng_requires_an_exact_unambiguous_declared_name_when_present() {
    let mut d = declaration();
    let capture = |options: &[u8]| PcapNg::new().interface_with_options(1, 0, options).bytes();
    let named = capture(b"\x02\0\x04\0eth0\0\0\0\0");
    check(&d, &named).unwrap();
    for invalid in [
        capture(b"\x02\0\x04\0eth1\0\0\0\0"),
        capture(b"\x02\0\x04\0eth\xff\0\0\0\0"),
        capture(b"\x02\0\x04\0eth0\x02\0\x04\0eth0\0\0\0\0"),
    ] {
        assert!(check(&d, &invalid).is_err());
    }
    d.header.interfaces[0].name = None;
    assert!(check(&d, &named).is_err());
    check(&d, &capture(&[])).unwrap();
}

/// Interfaces 7 and 8 are the two directions of a line. VLAN 20 of the second one is the
/// untagged network of the first.
const LINE: &str =
    r#"{"id":9, "sides":[8,7], "vlans":[[[],[20]],[[5,6],[]]], "tolerance_ns":"1000"}"#;

fn lined(line: &str) -> String {
    let two = r#"{"id":8, "link_type":1, "name":null}
    ], "lines": ["#;
    INPUT
        .replace("chain.v1", "chain.v2")
        .replace("{\"id\":8, \"link_type\":101, \"name\":null}\n    ]", two)
        .replace("\"lines\": [", &format!("\"lines\": [{line}]"))
}

#[test]
fn a_line_makes_another_input_and_round_trips() {
    let d = Declaration::from_json(&lined(LINE)).unwrap();
    let text = d.json().unwrap().encode();
    assert_eq!(text, LINES.trim_end());
    assert_eq!(Declaration::from_json(&text).unwrap(), d);
    assert_eq!(Declaration::decode(&d.encode().unwrap()).unwrap(), d);
    // Every word of it is in the name of the input.
    let mut names = BTreeSet::from([d.header.digest().unwrap()]);
    for changed in [
        LINE.replace("\"id\":9", "\"id\":10"),
        LINE.replace("[8,7]", "[7,8]"),
        LINE.replace("[20]", "[21]"),
        LINE.replace("1000", "1001"),
    ] {
        let other = Declaration::from_json(&lined(&changed)).unwrap();
        assert!(names.insert(other.header.digest().unwrap()), "{changed}");
    }
    let mut without = d.clone();
    without.header.lines.clear();
    assert!(names.insert(without.header.digest().unwrap()));
    // One schema has lines, and the other one has none.
    assert!(Declaration::from_json(&text.replace("chain.v2", "chain.v1")).is_err());
    assert!(Declaration::from_json(&INPUT.replace("chain.v1", "chain.v2")).is_err());
}

#[test]
fn an_unclear_line_is_refused() {
    for (changed, reason) in [
        (
            LINE.replace("\"id\":9", "\"id\":7"),
            "number of an interface",
        ),
        (LINE.replace("[8,7]", "[8,8]"), "two different interfaces"),
        (LINE.replace("[8,7]", "[8,3]"), "interface"),
        (LINE.replace("1000", "0"), "tolerance"),
        (LINE.replace("1000", "3600000000001"), "tolerance"),
        (LINE.replace("[20]", "[]"), "equal VLAN stacks"),
        (LINE.replace("[[5,6],[]]", "[[],[7]]"), "two pairs"),
        (LINE.replace("[20]", "[4096]"), "invalid VLAN stack"),
        (LINE.replace("[20]", "[1,1,1,1,1,1,1,1,1]"), ""),
        (LINE.replace("\"id\"", "\"more\":0, \"id\""), ""),
        (format!("{LINE}, {LINE}"), "ID order"),
        (
            format!("{LINE}, {}", LINE.replace("\"id\":9", "\"id\":10")),
            "in two lines",
        ),
    ] {
        let error = Declaration::from_json(&lined(&changed)).unwrap_err();
        assert!(error.to_string().contains(reason), "{changed}: {error}");
    }
    for (from, to, reason) in [
        (
            "\"id\":8, \"link_type\":1",
            "\"id\":8, \"link_type\":101",
            "different link types",
        ),
        ("\"link_type\":1,", "\"link_type\":276,", "several devices"),
    ] {
        let text = lined(LINE).replace(from, to);
        let error = Declaration::from_json(&text).unwrap_err();
        assert!(error.to_string().contains(reason), "{error}");
    }
}

#[test]
fn a_packet_of_a_side_gets_the_line_and_the_network_of_the_first_side() {
    let d = Declaration::from_json(&lined(LINE)).unwrap();
    // The first side is interface 8. No stack is guessed.
    for (interface, vlans, joined) in [
        (8, &[][..], Some(&[][..])),
        (7, &[20], Some(&[])),
        (7, &[], Some(&[5, 6])),
        (8, &[5, 6], Some(&[5, 6])),
        (8, &[3], Some(&[3])),
        (7, &[3], Some(&[3])),
        // The second side calls another network so.
        (8, &[20], None),
        (7, &[5, 6], None),
        (6, &[], None),
    ] {
        let mut found = scope(0, interface);
        found.vlans = vlans.to_vec();
        let before = found.clone();
        d.header.join(&mut found);
        match joined {
            Some(stack) => assert_eq!((found.interface, &found.vlans[..]), (9, stack)),
            None => assert_eq!(found, before),
        }
    }
}
