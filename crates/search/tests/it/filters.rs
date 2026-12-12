//! Query the visible alias. Expected identities come from the fixture writer,
//! independently of the ledger, projection and filter implementation.
use pcap_evidence_testkit::{
    cli,
    json::{self, Value},
    scratch::Scratch,
};
use std::{fs, path::PathBuf};

const PLAIN: &str =
    r#"{"section":0,"interface":7,"link_interface":null,"vlans":[],"tunnel_path":[]}"#;
const VLAN: &str =
    r#"{ "vlans": [42], "section": 0, "link_interface": null, "interface": 7, "tunnel_path": [] }"#;
const START: &str = "1700000000000000000";
const END: &str = "1700000001000000000";
const LATER: &str = "1700000002000000000";

struct Case {
    root: Scratch,
    sources: PathBuf,
    expected: Value,
}
impl Case {
    fn new(fixture: &str) -> Self {
        let sources = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/rotated")
            .join(fixture);
        let expected = json::document(fs::read(sources.join("expected.json")).unwrap());
        Self {
            root: Scratch::new("search-filters"),
            sources,
            expected,
        }
    }
    fn run(&self, cmd: &str, extra: &[&str]) -> cli::Run {
        let declaration = self.sources.join("chain.json");
        let ledger = self.root.join("chain");
        let catalog = self.root.join("catalog");
        let mut args = vec![
            cmd,
            declaration.to_str().unwrap(),
            ledger.to_str().unwrap(),
            catalog.to_str().unwrap(),
        ];
        if cmd == "ingest" {
            args.push(self.sources.to_str().unwrap());
        }
        args.extend([
            "--source-bytes",
            "4096",
            "--sort-memory",
            "131072",
            "--work-bytes",
            "2097152",
            "--metadata-records",
            "32",
            "--max-sessions",
            "16",
            "--projection-bytes",
            "2097152",
            "--documents",
            "32",
            "--members",
            "2",
        ]);
        args.extend_from_slice(extra);
        cli::run(env!("CARGO_BIN_EXE_pcap-search"), args)
    }

    fn id(&self, name: &str) -> &str {
        self.expected.at("sessions").at(name).str_at("identity")
    }

    fn hits(&self, args: &[&str], expected: &[&str]) {
        let run = self.run("query", args);
        run.expect_success();
        let view = json::document(run.stdout);
        let actual: Vec<_> = view
            .array_at("sessions")
            .iter()
            .map(|s| s.str_at("identity"))
            .collect();
        let mut ids: Vec<_> = expected.iter().map(|name| self.id(name)).collect();
        ids.sort_unstable();
        assert_eq!(actual, ids, "{:?} {args:?}", self.sources);
    }
}

#[test]
fn each_filter_excludes_exactly_one_decoy_on_both_rotations() {
    for (fixture, server) in [("modbus", "192.0.2.2:502"), ("dnp3", "192.0.2.2:20000")] {
        let case = Case::new(fixture);
        let ingest = case.run("ingest", &[]);
        ingest.expect_success();
        let query = case.run("query", &[]);
        query.expect_success();
        assert_eq!(query.stdout, ingest.stdout);
        case.hits(&[], &["target", "vlan", "reused", "unrelated", "udp"]);
        let scope = &["--scope", PLAIN][..];
        let time = &["--time-ns", START, END][..];
        let tuple = &["--tuple", "192.0.2.1:41000", server][..];
        let transport = &["--transport", "tcp"][..];

        case.hits(&[scope, time, tuple, transport].concat(), &["target"]);
        case.hits(&[time, tuple, transport].concat(), &["target", "vlan"]);
        case.hits(
            &[scope, &["--time-ns", START, LATER], tuple, transport].concat(),
            &["target", "reused"],
        );
        case.hits(&[scope, time, transport].concat(), &["target", "unrelated"]);
        case.hits(&[scope, time, tuple].concat(), &["target", "udp"]);
        case.hits(&["--scope", VLAN], &["vlan"]);

        let pin = json::document(ingest.stdout);
        case.hits(
            &[
                "--pin",
                pin.str_at("visibility_sequence"),
                pin.str_at("projection_manifest_sha256"),
                "--member",
                "2",
                "--open",
                "--tuple",
                server,
                "192.0.2.1:41000",
                "--transport",
                "udp",
                "--session",
                case.id("udp"),
            ],
            &["udp"],
        );
        case.hits(&["--member", "1", "--transport", "udp"], &[]);
    }
}

#[test]
fn time_window_is_half_open_and_compares_exact_ns_across_members() {
    let case = Case::new("modbus");
    case.run("ingest", &[]).expect_success();
    let last = case.expected.str_at("sessions.target.last_timestamp_ns");
    let next = (last.parse::<i128>().unwrap() + 1).to_string();
    case.hits(&["--time-ns", "-1", START], &[]);
    case.hits(&["--time-ns", last, &next], &["target"]);
    case.hits(&["--time-ns", &next, END], &[]);
    let udp = case.expected.str_at("sessions.udp.first_timestamp_ns");
    let after = (udp.parse::<i128>().unwrap() + 1).to_string();
    case.hits(&["--time-ns", START, udp, "--transport", "udp"], &[]);
    case.hits(&["--time-ns", udp, &after, "--transport", "udp"], &["udp"]);
}

#[test]
fn invalid_selectors_are_usage_errors_even_before_ingest() {
    let case = Case::new("modbus");
    for args in [
        &["--scope", "{}"][..],
        &[
            "--scope",
            r#"{"section":0,"interface":7,"link_interface":null,"vlans":[65536],"tunnel_path":[]}"#,
        ],
        &[
            "--scope",
            r#"{"section":0,"interface":7,"link_interface":null,"vlans":[],"tunnel_path":[0]}"#,
        ],
        &["--scope", PLAIN, "--scope", VLAN],
        &["--time-ns", "1", "1"],
        &["--time-ns", "3", "2"],
        &["--time-ns", "1.5", "2"],
        &["--tuple", "192.0.2.1:41000", "192.0.2.2:65536"],
        &["--tuple", "192.0.2.1:41000"],
        &["--transport", "modbus"],
    ] {
        case.run("query", args).expect_error(2, "usage");
    }
}

#[test]
fn a_nonmatching_document_still_has_to_pass_both_integrity_checks() {
    use pcap_evidence_core::{hex, sealed};

    let case = Case::new("modbus");
    let ingested = case.run("ingest", &[]);
    ingested.expect_success();
    let view = json::document(ingested.stdout);
    let pin = [
        "--pin",
        view.str_at("visibility_sequence"),
        view.str_at("projection_manifest_sha256"),
    ];
    let selected = ["--session", case.id("target")];
    case.hits(&selected, &["target"]);

    let hidden = case.id("udp").as_bytes();
    let (dir, path, mut bytes, at) = fs::read_dir(case.root.join("catalog/indices"))
        .unwrap()
        .map(Result::unwrap)
        .find_map(|dir| {
            let path = dir.path().join("g00000000000000000001");
            let bytes = fs::read(&path).unwrap();
            let at = bytes.windows(hidden.len()).position(|w| w == hidden)?;
            Some((dir, path, bytes, at))
        })
        .unwrap();

    let id = hex::decode_array::<32>(dir.file_name().to_str().unwrap()).unwrap();
    let domain = sealed::digest(&[b"pcap-evidence.native.v1\0", b"index", &id]);
    bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
    for field in ["generation_seal", "projection_content"] {
        fs::write(&path, &bytes).unwrap();
        for args in [&selected[..], &[selected.as_slice(), &pin].concat()] {
            let run = case.run("query", args);
            run.expect_error(4, "invalid_index");
            assert!(run.stdout.is_empty());
            assert_eq!(json::document(run.stderr).str_at("error.field"), field);
        }
        let n = bytes.len() - 32;
        let seal = sealed::digest(&[&domain, &1u64.to_le_bytes(), &bytes[..n]]);
        bytes[n..].copy_from_slice(&seal);
    }
}
