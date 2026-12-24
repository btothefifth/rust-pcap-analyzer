//! A Modbus read address straddles two records. Keep those records
//! contiguous in sequence space even in the negative controls.
use pcap_evidence_core::{
    capture::{CaptureIter, PacketMeta, ParseMode},
    hex, sha256,
};
use pcap_evidence_export::{
    export_session, replay_session,
    selection::{Options, Selection},
    source::Local,
    writer::Format,
    Limits,
};
use pcap_evidence_index::{
    build::SESSIONS,
    chain::{
        declaration::{Declaration, Header, LogicalInterface, Mapping, Member},
        Chain, CHECKPOINT,
    },
    IndexConfig, LedgerFull, ObjectIdentity,
};
use pcap_evidence_testkit::{
    capture::PcapNg,
    json::{self, Value},
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    scratch,
};
use std::{
    fs,
    path::{Path, PathBuf},
};

const FC23: &[u8] = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");
const SNAPSHOT: [u8; 32] = [42; 32];

fn limits() -> Limits {
    Limits {
        max_packets: 16,
        max_ranges: 32,
        max_bytes: 64 << 10,
        max_metadata_records: 16,
        max_document_bytes: 2 << 20,
        ..Limits::default()
    }
}

struct Packet {
    meta: PacketMeta,
    offset: u64,
    record: String,
    data: Vec<u8>,
}

fn packets(input: &[u8]) -> Vec<Packet> {
    let bounds = pcap_evidence_core::Limits {
        max_input_bytes: 64 << 10,
        max_records: 32,
        ..Default::default()
    };
    CaptureIter::new(input, bounds, ParseMode::Strict)
        .unwrap()
        .filter_map(|record| {
            let record = record.unwrap();
            let (meta, data) = record.packet()?;
            Some(Packet {
                meta: meta.clone(),
                offset: record.offset(),
                record: hex::encode(&sha256::digest(record.raw())),
                data: data.to_vec(),
            })
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Continuous,
    DifferentTap,
    Gap,
    Cut,
}

struct Run {
    root: PathBuf,
    config: IndexConfig,
    chain: Chain,
    store: Local,
    first: String,
    last: String,
}

impl Run {
    fn new(root: &Path, case: Case) -> Self {
        Self::split(root, case, 4)
    }

    fn split(root: &Path, case: Case, cut: usize) -> Self {
        let input = packets(FC23);
        let mut first = PcapNg::new().interface(1, 0);
        for (i, p) in input[..cut].iter().enumerate() {
            first = first.packet(0, 1 + i as u64, &p.data);
        }
        // The original tap moves from interface 0 to interface 1 in a new
        // section. The clock now resolves nanoseconds instead of microseconds.
        let mut last = PcapNg::new()
            .section()
            .interface(1, 0)
            .interface_with_resolution(1, 0, 9);
        if case == Case::Cut {
            // This unselected datagram forces out the carried TCP session.
            let (a, b) = ([10, 0, 0, 1], [10, 0, 0, 2]);
            let d = Udp::new(100, 200).datagram_ipv4(a, b, b"x");
            let ip = Ipv4::new(a, b, 17).packet(&d);
            last = last.packet(0, 5, &Ethernet::new(ETHERTYPE_IPV4).frame(&ip));
        }
        for (i, p) in input[cut..].iter().enumerate() {
            last = last.packet(1, 5_001 + i as u64, &p.data);
        }

        let end = if case == Case::Gap { 3 } else { 2 };
        let (unused, active) = if case == Case::DifferentTap {
            (7, 9)
        } else {
            (9, 7)
        };
        let header = Header {
            capture_point: "north".into(),
            epoch: [8; 32],
            interfaces: [7, 9]
                .map(|id| LogicalInterface {
                    id,
                    link_type: 1,
                    name: None,
                })
                .to_vec(),
        };
        let members: Vec<_> = (1..=end)
            .map(|sequence| Member {
                sequence,
                object: ObjectIdentity {
                    store: "archive".into(),
                    key: "rotation".into(),
                    version: format!("v{sequence}"),
                },
                expected_sha256: None,
                mappings: if sequence == end {
                    vec![
                        Mapping {
                            section: 1,
                            interface: 0,
                            logical: unused,
                        },
                        Mapping {
                            section: 1,
                            interface: 1,
                            logical: active,
                        },
                    ]
                } else {
                    vec![Mapping {
                        section: 0,
                        interface: 0,
                        logical: 7,
                    }]
                },
            })
            .collect();
        let mut cfg = IndexConfig::new(members[0].object.clone());
        cfg.max_source_bytes = 64 << 10;
        cfg.max_work_bytes = 2 << 20;
        cfg.sort_memory_bytes = 128 << 10;
        cfg.max_metadata_records = 16;
        cfg.max_sessions = 8;
        if case == Case::Cut {
            cfg.max_sessions = 1;
            cfg.ledger_full = LedgerFull::Cut;
        }
        let chain = Chain::open(root, Declaration { header, members }, cfg.clone()).unwrap();
        let mut store = Local::new(root);
        for (n, bytes) in [(1, first.bytes()), (end, last.bytes())] {
            if n == 3 {
                assert!(chain.prepare_gap(2, 1, 1).unwrap().commit().unwrap());
            }
            let obj = &chain.declaration().members[n as usize - 1].object;
            let path = root.join(&obj.version);
            fs::write(&path, bytes).unwrap();
            store.original(obj, &path).unwrap();
            assert!(chain.prepare(n, &path).unwrap().commit().unwrap());
        }
        let identity = |n| {
            let dir = chain.resolve(1, n).unwrap().directory;
            let rows = json::lines(fs::read(dir.join(SESSIONS)).unwrap());
            rows.iter()
                .find(|s| s.str_at("transport") == "tcp" && s.dec_at("frames.count") > 0)
                .unwrap()
                .str_at("identity")
                .to_owned()
        };
        Self {
            first: identity(1),
            last: identity(end),
            root: root.into(),
            config: cfg,
            chain,
            store,
        }
    }

    /// The same ledger as a reader finds it at an earlier cursor, with the
    /// declaration of that time.
    fn reopen(&self, count: usize, cursor: u64) -> Chain {
        let mut declaration = self.chain.declaration().clone();
        declaration.members.truncate(count);
        Chain::open_at(&self.root, declaration, self.config.clone(), Some(cursor)).unwrap()
    }

    fn select(&self, ids: &[&str], linked: bool, cursor: Option<u64>) -> Selection {
        let options = Options {
            sessions: ids.iter().map(|s| (*s).to_owned()).collect(),
            with_predecessors: linked,
            ..Options::default()
        };
        Selection::chain(&self.chain, 1, cursor, &options, &limits()).unwrap()
    }

    fn export(&self, dest: &Path, selection: &Selection) -> (Value, Value) {
        fs::create_dir(dest).unwrap();
        let export = export_session(
            selection,
            &self.store,
            dest,
            Format::PcapNg,
            Some(SNAPSHOT),
            &limits(),
        )
        .unwrap();
        let replay = replay_session(dest, Some(SNAPSHOT), &limits()).unwrap();
        (
            json::document(export.encode()),
            json::document(replay.encode()),
        )
    }
}

fn field(result: &Value) -> &Value {
    result.at("analysis.applications[0].data.messages[0].semantic_subset.interpretations[0].records[1].fields[0]")
}

#[test]
fn the_split_field_points_back_to_both_original_records_and_their_exact_bytes() {
    let root = scratch!("export-fc23");
    let run = Run::new(&root, Case::Continuous);
    assert_eq!(run.first, run.last);
    let selection = run.select(&[&run.first], false, None);
    let dest = root.join("full");
    let (manifest, replay) = run.export(&dest, &selection);
    let exported = packets(&fs::read(dest.join(Format::PcapNg.filename())).unwrap());
    let rows = manifest.array_at("packets");
    assert_eq!(rows.len(), 7);
    assert_eq!(exported.len(), 7);
    let mut at = 0;
    for n in 1..=2 {
        let member = &run.chain.declaration().members[n - 1];
        let bytes = fs::read(root.join(&member.object.version)).unwrap();
        let source = hex::encode(&sha256::digest(&bytes));
        for original in packets(&bytes) {
            let out = &exported[at];
            let row = &rows[at];
            assert_eq!(out.data, original.data);
            assert_eq!(out.meta.timestamp, original.meta.timestamp);
            assert_eq!(out.meta.interface, n as u32 - 1);
            assert_eq!(row.u64_at("export_interface"), out.meta.interface as u64);
            assert_eq!(row.u64_at("logical_interface"), 7);
            assert_eq!(row.u64_at("logical_section"), 0);
            let origin = row.at("origin");
            assert_eq!(origin.u64_at("member"), n as u64);
            assert_eq!(origin.str_at("object.version"), member.object.version);
            assert_eq!(origin.str_at("source_sha256"), source);
            assert_eq!(origin.str_at("record_sha256"), original.record);
            assert_eq!(origin.dec_at("frame"), original.meta.frame);
            assert_eq!(origin.dec_at("record_offset"), original.offset);
            assert_eq!(
                origin.u64_at("data_offset"),
                original.meta.data_offset as u64
            );
            assert_eq!(origin.u64_at("section"), original.meta.section as u64);
            assert_eq!(origin.u64_at("interface"), original.meta.interface as u64);
            at += 1;
        }
    }
    assert_eq!(at, 7);
    assert_eq!(replay.array_at("analysis.flows").len(), 1);
    assert_eq!(replay.u64_at("analysis.flows[0].scope.interface"), 7);
    assert_eq!(
        replay.str_at("applied_boundaries[0].reason"),
        "member_boundary"
    );
    assert_eq!(replay.str_at("applied_boundaries[0].kind"), "informational");
    assert_eq!(replay.array_at("analysis.transaction_candidates").len(), 1);
    assert_eq!(
        replay
            .u64_at("analysis.transaction_candidates[0].read_mapping.starting_address_zero_based"),
        0xabcd
    );
    let address = field(&replay);
    assert_eq!(address.str_at("name"), "read_start_zero_based");
    assert_eq!(address.dec_at("value"), 0xabcd);
    let spans = address.array_at("evidence.spans");
    assert_eq!(spans.len(), 2);
    for (i, span) in spans.iter().enumerate() {
        let origin = rows[3 + i].at("origin");
        for key in [
            "member",
            "frame",
            "record_offset",
            "record_sha256",
            "source_sha256",
            "data_offset",
            "section",
            "interface",
            "object",
        ] {
            assert_eq!(span.at(key), origin.at(key), "{key}");
        }
        assert_eq!(
            (span.dec_at("start"), span.dec_at("end")),
            (i as u64, i as u64 + 1)
        );
        let source = fs::read(root.join(span.str_at("object.version"))).unwrap();
        let pos =
            span.dec_at("record_offset") + span.u64_at("data_offset") + span.dec_at("packet_start");
        assert_eq!(source[pos as usize], [0xab, 0xcd][i]);
    }
}

fn assert_split(replay: &Value) {
    let flows = replay.array_at("analysis.flows");
    assert_eq!(flows.len(), 2);
    assert_eq!(flows[0].array_at("packets").len(), 4);
    assert_eq!(flows[1].array_at("packets").len(), 3);
    assert!(replay
        .array_at("analysis.transaction_candidates")
        .iter()
        .all(|pair| pair.str_at("status") != "candidate"));
    // Neither stream contains the complete 19-byte request. No field or
    // raw message can obtain bytes from the other half.
    for flow in flows {
        let member = flow.u64_at("packets[0].member");
        for packet in flow.array_at("packets") {
            assert_eq!(packet.u64_at("member"), member);
        }
        for chunk in flow.array_at("streams[0].chunks") {
            assert!(chunk.dec_at("evidence.byte_length") < 19);
            for span in chunk.array_at("evidence.spans") {
                assert_eq!(span.u64_at("member"), member);
            }
        }
    }
}

#[test]
fn selecting_both_sessions_does_not_stitch_the_same_tuple_across_distinct_taps() {
    let root = scratch!("export-separate");
    let run = Run::new(&root, Case::DifferentTap);
    assert_ne!(run.first, run.last);
    // Ask in reverse so capture order cannot accidentally come from the request.
    let selection = run.select(&[&run.last, &run.first], false, None);
    let (manifest, replay) = run.export(&root.join("both"), &selection);
    let rows = manifest.array_at("packets");
    assert_eq!(rows.len(), 7);
    assert_eq!(rows[3].u64_at("logical_interface"), 7);
    assert_eq!(rows[4].u64_at("logical_interface"), 9);
    assert_ne!(
        rows[3].str_at("scope_sha256"),
        rows[4].str_at("scope_sha256")
    );
    assert_eq!(replay.u64_at("analysis.flows[0].scope.interface"), 7);
    assert_eq!(replay.u64_at("analysis.flows[1].scope.interface"), 9);
    assert_split(&replay);
}

#[test]
fn linked_packets_survive_a_gap_or_cut_but_reconstruction_stops_at_the_link() {
    for (case, reason, end) in [(Case::Gap, "chain_gap", 3), (Case::Cut, "cut_by_budget", 2)] {
        let root = scratch!("export-linked");
        let run = Run::new(&root, case);
        assert_ne!(run.first, run.last);
        let alone = run.select(&[&run.last], false, None);
        assert_eq!(alone.members().len(), 1);
        assert_eq!(alone.members()[0].frames.len(), 3);
        let selection = run.select(&[&run.last], true, None);
        let (manifest, replay) = run.export(&root.join("linked"), &selection);
        assert_eq!(manifest.str_at("sessions[0]"), run.first);
        assert_eq!(manifest.str_at("sessions[1]"), run.last);
        assert_eq!(manifest.str_at("coverage"), "partial");
        assert_eq!(manifest.array_at("packets").len(), 7);
        assert_eq!(manifest.u64_at("packets[4].origin.member"), end);
        assert_eq!(
            manifest.dec_at("packets[4].origin.frame"),
            if case == Case::Cut { 2 } else { 1 }
        );
        if case == Case::Gap {
            assert!(manifest.at("pins.receipts[1].source_sha256").is_null());
            assert_eq!(manifest.array_at("pins.receipts").len(), 3);
        }
        for name in [reason, "session_link"] {
            let boundary = replay
                .array_at("applied_boundaries")
                .iter()
                .find(|b| b.str_at("reason") == name)
                .unwrap();
            assert_eq!(boundary.str_at("kind"), "reconstruction-limiting");
            assert_eq!(boundary.str_at("missing_bytes"), "unknown");
        }
        assert_split(&replay);

        // Move the same break to just after the complete request. It must
        // survive as a decoded request with the cause of its missing pair.
        let root = scratch!("export-unpaired");
        let run = Run::split(&root, case, 5);
        let selection = run.select(&[&run.last], true, None);
        let (_, replay) = run.export(&root.join("linked"), &selection);
        assert_eq!(field(&replay).dec_at("value"), 0xabcd);
        let transactions = replay.array_at("analysis.transaction_candidates");
        let request = transactions
            .iter()
            .find(|t| !t.array_at("requests").is_empty())
            .unwrap();
        assert!(request.array_at("responses").is_empty());
        assert!(
            request
                .array_at("unpaired_at")
                .iter()
                .any(|v| v.as_str() == Some(reason)),
            "{request}"
        );
    }
}

#[test]
fn cursor_pins_reproduce_an_earlier_prefix_and_replay_checks_the_snapshot() {
    let root = scratch!("export-pins");
    let run = Run::new(&root, Case::Continuous);
    assert_eq!(run.chain.snapshot().unwrap().sequence(), 2);
    for cursor in [1, 2] {
        let selection = run.select(&[&run.first], false, Some(cursor));
        let dest = root.join(format!("cursor-{cursor}"));
        let (manifest, _) = run.export(&dest, &selection);
        assert_eq!(manifest.str_at("pins.capture_point"), "north");
        assert_eq!(manifest.str_at("pins.epoch"), hex::encode(&[8; 32]));
        assert_eq!(manifest.dec_at("pins.revision"), 1);
        assert_eq!(manifest.dec_at("pins.cursor_sequence"), cursor);
        assert_eq!(
            manifest.array_at("packets").len(),
            if cursor == 1 { 4 } else { 7 }
        );
        let receipts = manifest.array_at("pins.receipts");
        assert_eq!(receipts.len(), cursor as usize);
        for (i, pin) in receipts.iter().enumerate() {
            let entry = run.chain.resolve(1, i as u32 + 1).unwrap().entry;
            assert_eq!(pin.u64_at("member"), entry.member as u64);
            assert_eq!(pin.str_at("receipt_sha256"), hex::encode(&entry.receipt));
            let checkpoint = pin
                .array_at("artifacts")
                .iter()
                .find(|a| a.str_at("name") == CHECKPOINT)
                .unwrap();
            assert_eq!(checkpoint.str_at("sha256"), hex::encode(&entry.checkpoint));
        }
        assert_eq!(manifest.str_at("snapshot_sha256"), hex::encode(&SNAPSHOT));
        // A handle opened at that cursor cannot see the rest of the ledger.
        let past = run.reopen(cursor as usize, cursor);
        assert_eq!(past.snapshot().unwrap().sequence(), cursor);
        let options = Options {
            sessions: vec![run.first.clone()],
            ..Default::default()
        };
        let again = Selection::chain(&past, 1, Some(cursor), &options, &limits()).unwrap();
        assert_eq!(again.pins().encode(), selection.pins().encode());
        for wrong in [None, Some([43; 32])] {
            let error = replay_session(&dest, wrong, &limits()).unwrap_err();
            assert_eq!(error.field, "snapshot_mismatch");
        }
    }
}
