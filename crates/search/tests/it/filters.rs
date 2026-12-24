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
        self.with_bound(cmd, extra, "2097152")
    }

    fn with_bound(&self, cmd: &str, extra: &[&str], bound: &str) -> cli::Run {
        let declaration = self.sources.join("chain.json");
        let ledger = self.root.join("chain");
        let catalog = self.root.join("catalog");
        let spool = self.root.join("spool");
        let mut args = vec![
            cmd,
            declaration.to_str().unwrap(),
            ledger.to_str().unwrap(),
            catalog.to_str().unwrap(),
        ];
        if matches!(cmd, "ingest" | "follow" | "sync") {
            args.push(if spool.is_dir() {
                spool.to_str().unwrap()
            } else {
                self.sources.to_str().unwrap()
            });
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
            bound,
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
        for args in [
            &selected[..],
            &[selected.as_slice(), &pin].concat(),
            &[selected.as_slice(), &["--next-query", "--transport", "tcp"]].concat(),
        ] {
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

#[test]
fn batch_reuses_one_pin_and_matches_independent_queries_including_misses() {
    let case = Case::new("modbus");
    let filters: &[&[&str]] = &[
        &[],
        &["--member", "2", "--transport", "tcp"],
        &[
            "--tuple",
            "192.0.2.2:502",
            "192.0.2.1:41000",
            "--scope",
            VLAN,
        ],
        &["--transport", "tcp", "--session", case.id("udp")],
        &["--open", "--member", "2", "--session", case.id("udp")],
        &["--time-ns", START, END],
        &["--member", "999"],
        &["--transport", "sctp"],
    ];
    let mut flags = vec![];
    for (i, f) in filters.iter().enumerate() {
        if i != 0 {
            flags.push("--next-query");
        }
        flags.extend_from_slice(f);
    }
    assert_eq!(
        case.run("query", &flags).stdout,
        b"null\n".repeat(filters.len())
    );
    let ingest = case.run("ingest", &[]);
    ingest.expect_success();
    let pin = json::document(ingest.stdout);
    flags.extend([
        "--pin",
        pin.str_at("visibility_sequence"),
        pin.str_at("projection_manifest_sha256"),
    ]);
    let expected: Vec<u8> = filters
        .iter()
        .flat_map(|f| {
            let r = case.run("query", f);
            r.expect_success();
            r.stdout
        })
        .collect();
    let output = case.run("query", &flags);
    output.expect_success();
    assert_eq!(expected, output.stdout);
    for bad in [
        vec!["--next-query"; 64],
        vec!["--open", "--next-query", "--open", "--open"],
    ] {
        let refused = case.run("query", &bad);
        refused.expect_error(2, "usage");
        assert!(refused.stdout.is_empty());
    }
}

#[test]
fn batch_checks_all_lines_and_newlines_before_writing() {
    let case = Case::new("modbus");
    case.run("ingest", &[]).expect_success();
    let page = case.run("query", &[]);
    page.expect_success();
    let expected = page.stdout.repeat(64);
    let flags = ["--next-query"; 63];
    let ok = case.with_bound("query", &flags, &expected.len().to_string());
    ok.expect_success();
    assert_eq!(ok.stdout, expected);
    let refused = case.with_bound("query", &flags, &(expected.len() - 1).to_string());
    refused.expect_error(4, "limit_exceeded");
    assert!(refused.stdout.is_empty());
}

#[test]
fn spool_waits_at_holes_resumes_from_cursor_and_keeps_prior_pins() {
    for fixture in ["modbus", "dnp3"] {
        let case = Case::new(fixture);
        let spool = case.root.join("spool");
        fs::create_dir(&spool).unwrap();
        let batch = ["--batch-members", "1"];
        case.run("ingest", &["--batch-members", "0"])
            .expect_error(2, "usage");
        fs::copy(case.sources.join("1.pcap"), spool.join("1.partial")).unwrap();
        fs::write(spool.join("2.pcap"), b"placeholder").unwrap();
        assert_eq!(case.run("ingest", &batch).stdout, b"null\n");
        fs::rename(spool.join("1.partial"), spool.join("1.pcap")).unwrap();
        let first = case.run("ingest", &batch);
        first.expect_success();
        let view = json::document(&first.stdout);
        assert_eq!(view.str_at("cursor_sequence"), "1");
        let pin = [
            "--pin",
            view.str_at("visibility_sequence"),
            view.str_at("projection_manifest_sha256"),
        ];
        fs::copy(case.sources.join("2.pcap"), spool.join("2.pcap")).unwrap();
        fs::rename(spool.join("1.pcap"), spool.join("withheld")).unwrap();
        let full = case.run("ingest", &batch);
        full.expect_success();
        fs::rename(spool.join("withheld"), spool.join("1.pcap")).unwrap();
        assert_eq!(case.run("ingest", &batch).stdout, full.stdout);
        assert_eq!(case.run("query", &pin).stdout, first.stdout);
        let separate = Case::new(fixture).run("ingest", &[]);
        separate.expect_success();
        assert_eq!(
            json::document(full.stdout).at("sessions"),
            json::document(separate.stdout).at("sessions")
        );
    }
}

#[test]
fn a_reader_can_name_the_committed_history_instead_of_the_visible_view() {
    let case = Case::new("modbus");
    let spool = case.root.join("spool");
    fs::create_dir(&spool).unwrap();
    fs::copy(case.sources.join("1.pcap"), spool.join("1.pcap")).unwrap();
    let first = case.run("ingest", &["--committed"]);
    first.expect_success();
    let first = json::document(first.stdout);
    assert_eq!(
        first.str_at("schema"),
        "pcap-evidence.committed-projection.v1"
    );
    // The visible view belongs to `follow`. Nothing has published one.
    assert_eq!(case.run("query", &[]).stdout, b"null\n");
    let at = ["--cursor-sequence", "1"];
    let before = case.run("query", &at);
    before.expect_success();
    let view = json::document(&before.stdout);
    assert!(view.at("visibility_sequence").is_null());
    assert_eq!(
        view.at("projection_manifest_sha256"),
        first.at("projection_manifest_sha256")
    );
    let manifest = case.run("manifest", &at);
    manifest.expect_success();
    assert_eq!(&json::document(&manifest.stdout), first.at("manifest"));

    fs::copy(case.sources.join("2.pcap"), spool.join("2.pcap")).unwrap();
    case.run("ingest", &["--committed"]).expect_success();
    assert_eq!(case.run("query", &at).stdout, before.stdout);
    assert_eq!(case.run("manifest", &at).stdout, manifest.stdout);
    let batch = case.run("query", &["--cursor-sequence", "1", "--next-query"]);
    batch.expect_success();
    assert_eq!(batch.stdout, before.stdout.repeat(2));
    // A lost catalog comes back under the same names.
    fs::remove_dir_all(case.root.join("catalog")).unwrap();
    case.run("query", &at).expect_error(4, "invalid_index");
    let rebuilt = case.run("sync", &at);
    rebuilt.expect_success();
    assert_eq!(json::document(rebuilt.stdout), first);
    assert_eq!(case.run("query", &at).stdout, before.stdout);

    let digest = first.str_at("projection_manifest_sha256");
    for refused in [
        (
            "query",
            &["--cursor-sequence", "1", "--pin", "1", digest][..],
        ),
        ("ingest", &["--committed", "--batch-members", "1"]),
        ("ingest", &at),
        ("sync", &["--committed"]),
    ] {
        case.run(refused.0, refused.1).expect_error(2, "usage");
    }
    for outside in ["0", "3"] {
        case.run("query", &["--cursor-sequence", outside])
            .expect_error(4, "invalid_index");
    }
}

#[test]
fn recorder_waits_for_the_head_and_resumes_without_duplicate_publications() {
    let case = Case::new("modbus");
    let spool = case.root.join("spool");
    fs::create_dir(&spool).unwrap();
    fs::copy(case.sources.join("2.pcap"), spool.join("2.pcap")).unwrap();
    fs::write(spool.join("1.partial"), b"in progress").unwrap();
    let once = [
        "--through",
        "2",
        "--polls",
        "1",
        "--batch-members",
        "1",
        "--queue-members",
        "2",
    ];
    let waiting = case.run("follow", &once);
    waiting.expect_error(4, "limit_exceeded");
    let line = json::document(waiting.stdout);
    assert_eq!(line.str_at("state"), "waiting_for_file");
    assert_eq!(line.u64_at("admit_through"), 2);
    assert_eq!(line.u64_at("window_sealed"), 1);
    assert_eq!(line.u64_at("window_ready"), 0);
    assert!(line.at("projection_manifest_sha256").is_null());
    fs::copy(case.sources.join("1.pcap"), spool.join("1.pcap")).unwrap();
    let partial = case.run("follow", &once);
    partial.expect_error(4, "limit_exceeded");
    let partial = json::document(partial.stdout);
    assert_eq!(partial.str_at("state"), "draining");
    assert_eq!(partial.u64_at("committed"), 1);
    assert_eq!(partial.u64_at("published"), 1);
    let final_run = case.run("follow", &once);
    final_run.expect_success();
    let last = json::document(final_run.stdout);
    assert_eq!(last.str_at("state"), "complete");
    assert_eq!(last.u64_at("published"), 2);
    assert_eq!(last.u64_at("window_sealed"), 0);
    let repeated = case.run("follow", &once);
    repeated.expect_success();
    let repeated = json::document(repeated.stdout);
    assert_eq!(repeated.u64_at("ingested"), 0);
    assert_eq!(
        last.at("visibility_sequence"),
        repeated.at("visibility_sequence")
    );
    let old = case.run(
        "query",
        &[
            "--pin",
            partial.str_at("visibility_sequence"),
            partial.str_at("projection_manifest_sha256"),
        ],
    );
    old.expect_success();
    assert_eq!(json::document(old.stdout).str_at("cursor_sequence"), "1");
}

#[test]
fn recorder_clamps_work_to_producer_credit_and_stops_at_the_requested_member() {
    let case = Case::new("dnp3");
    for bad in [
        &[][..],
        &["--through", "0"],
        &["--through", "3"],
        &["--through", "1", "--polls", "0"],
        &["--through", "1", "--queue-members", "0"],
    ] {
        case.run("follow", bad).expect_error(2, "usage");
    }
    let first = case.run("follow", &["--through", "1"]);
    first.expect_success();
    assert_eq!(json::document(first.stdout).u64_at("published"), 1);
    let case = Case::new("dnp3");
    let result = case.run(
        "follow",
        &["--through", "2", "--queue-members", "1", "--polls", "2"],
    );
    result.expect_success();
    let progress = json::lines(result.stdout);
    assert_eq!(progress.len(), 2);
    for (i, line) in progress.iter().enumerate() {
        assert_eq!(line.u64_at("published"), i as u64 + 1);
        assert_eq!(line.u64_at("ingested"), 1);
    }
}

#[test]
fn recorder_validates_unbound_files_before_registration_even_after_a_ledger_commit() {
    use pcap_evidence_index::{
        chain::{declaration::Declaration, Chain},
        IndexConfig,
    };
    for committed in [false, true] {
        let case = Case::new("modbus");
        let file = case.sources.join("1.pcap");
        if committed {
            let d = Declaration::read(&case.sources.join("chain.json")).unwrap();
            let mut cfg = IndexConfig::new(d.members[0].object.clone());
            cfg.max_source_bytes = 4096;
            cfg.max_work_bytes = 2097152;
            cfg.sort_memory_bytes = 131072;
            cfg.max_metadata_records = 32;
            cfg.max_sessions = 16;
            let chain = Chain::open(&case.root.join("chain"), d, cfg).unwrap();
            assert!(chain.prepare(1, &file).unwrap().commit().unwrap());
        }
        let spool = case.root.join("spool");
        fs::create_dir(&spool).unwrap();
        let mut wrong = fs::read(&file).unwrap();
        *wrong.last_mut().unwrap() ^= 1;
        fs::write(spool.join("1.pcap"), wrong).unwrap();
        let args = ["--through", "1", "--polls", "1"];
        case.run("follow", &args).expect_error(4, "source_mismatch");
        fs::copy(file, spool.join("1.pcap")).unwrap();
        let result = case.run("follow", &args);
        result.expect_success();
        let status = json::document(result.stdout);
        assert_eq!(status.u64_at("published"), 1);
        assert_eq!(status.u64_at("ingested"), u64::from(!committed));
    }
}
