//! A long session divides into parts. Each packet belongs to one of them, and
//! an export of a part holds the same records as an export of the whole.
use pcap_evidence::engine::analyze_observing;
use pcap_evidence_core::Error;
use pcap_evidence_export::{
    export_session,
    parts::{session_parts, Size},
    replay_input,
    selection::{Options, Part, Selection, Sessions},
    source::Local,
    writer::Format,
    Limits,
};
use pcap_evidence_index::{
    build,
    build::SESSIONS,
    chain::{declaration::Declaration, Chain},
    IndexConfig, ObjectIdentity,
};
use pcap_evidence_testkit::{
    capture::PcapNg,
    json::{self, Value},
    packet::{Ethernet, Ipv4, Tcp, ETHERTYPE_IPV4},
    scratch::Scratch,
    tiny_capture::{tcp, tunneled},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(crate) struct Run {
    pub root: Scratch,
    pub run: PathBuf,
    pub store: Local,
    pub sessions: Vec<String>,
}

pub(crate) fn object() -> ObjectIdentity {
    ObjectIdentity {
        store: "local".into(),
        key: "capture".into(),
        version: "v1".into(),
    }
}

impl Run {
    pub(crate) fn new(name: &str, source: &[u8]) -> Self {
        let root = Scratch::new(name);
        let source = root.write("source", source);
        let run = build(&source, &root, &IndexConfig::new(object()))
            .unwrap()
            .directory;
        let mut store = Local::new(&root);
        store.original(&object(), &source).unwrap();
        let sessions = json::lines(fs::read(run.join(SESSIONS)).unwrap())
            .iter()
            .map(|row| row.str_at("identity").to_owned())
            .collect();
        Self {
            root,
            run,
            store,
            sessions,
        }
    }

    fn parts(&self, session: usize, size: Size, limits: &Limits) -> Value {
        let ids = &self.sessions[session..=session];
        json::document(&self.lines(ids, size, limits).unwrap()[0])
    }

    fn lines(&self, ids: &[String], size: Size, limits: &Limits) -> Result<Vec<String>, Error> {
        let sessions = Sessions::single(&self.run, ids, limits)?;
        let docs = session_parts(sessions, &self.store, size, limits)?;
        Ok(docs.iter().map(|doc| doc.encode()).collect())
    }

    fn export(&self, options: &Options) -> Result<Value, Error> {
        let limits = Limits::default();
        let selection = Selection::single(&self.run, options, &limits)?;
        export(&self.root, &selection, &self.store)
    }

    fn whole(&self, session: usize) -> Options {
        Options {
            sessions: vec![self.sessions[session].clone()],
            ..Default::default()
        }
    }
}

fn export(root: &Path, selection: &Selection, store: &Local) -> Result<Value, Error> {
    let dest = root.join("export");
    fs::create_dir(&dest).unwrap();
    let doc = export_session(
        selection,
        store,
        &dest,
        Format::PcapNg,
        None,
        &Limits::default(),
    );
    fs::remove_dir_all(dest).unwrap();
    Ok(json::document(doc?.encode()))
}

fn size(packets: u64, payload_bytes: u64) -> Size {
    Size {
        packets,
        payload_bytes,
    }
}

fn columns(doc: &Value, names: [&str; 3]) -> Vec<[u64; 3]> {
    doc.array_at("parts")
        .iter()
        .map(|part| names.map(|name| part.dec_at(name)))
        .collect()
}

/// One session of 100 data packets, 10 bytes each except packet 50, and one tunneled.
fn capture() -> Vec<u8> {
    let mut source = PcapNg::new().interface_with_resolution(1, 65535, 9);
    let mut sequence = 100;
    for i in 1..=100u64 {
        let mut payload = vec![0; if i == 50 { 1000 } else { 10 }];
        // Each packet begins like a Modbus message, so that none seems to go on with another.
        payload[5] = 4;
        let frame = tcp(false, sequence, 0, 0x18, &payload);
        source = source.packet(0, i * 100, &frame);
        source = source.packet(0, i * 100 + 1, &tunneled("vxlan", 7, false, &frame));
        sequence += payload.len() as u32;
    }
    source.bytes()
}

#[test]
fn each_packet_belongs_to_one_part_of_a_bounded_size() {
    let run = Run::new("parts-size", &capture());
    let doc = run.parts(0, size(30, 1 << 20), &Limits::default());
    assert_eq!(doc.dec_at("packets"), 100);
    assert_eq!(doc.dec_at("margin_packets"), 32);
    assert_eq!(
        columns(&doc, ["first", "last", "payload_bytes"]),
        [[1, 30, 300], [31, 60, 1290], [61, 90, 300], [91, 100, 100]]
    );
    // An export shows the margins too, so a search by time must know about them.
    assert_eq!(
        columns(
            &doc,
            [
                "first_timestamp_ns",
                "last_timestamp_ns",
                "packets_without_timestamp"
            ]
        ),
        [
            [100, 6200, 0],
            [100, 9200, 0],
            [2900, 10000, 0],
            [5900, 10000, 0]
        ]
    );
    assert_eq!(
        columns(
            &doc,
            ["own_first_timestamp_ns", "own_last_timestamp_ns", "last"]
        ),
        [
            [100, 3000, 30],
            [3100, 6000, 60],
            [6100, 9000, 90],
            [9100, 10000, 100]
        ]
    );
    // The bytes decide as well. A packet above the limit is a part of its own.
    let doc = run.parts(0, size(1 << 20, 250), &Limits::default());
    assert_eq!(
        columns(&doc, ["first", "last", "payload_bytes"]),
        [
            [1, 25, 250],
            [26, 49, 240],
            [50, 50, 1000],
            [51, 75, 250],
            [76, 100, 250]
        ]
    );
    // What a tunnel carries counts with its headers.
    let tunneled = run.parts(1, size(1 << 20, 1 << 20), &Limits::default());
    assert_eq!(tunneled.dec_at("packets"), 100);
    assert!(tunneled.array_at("parts")[0].dec_at("payload_bytes") > 2000);
}

#[test]
fn a_session_longer_than_one_export_is_read_in_batches() {
    let run = Run::new("parts-batches", &capture());
    let expected = run.parts(0, size(30, 1 << 20), &Limits::default());
    for limits in [
        Limits {
            max_packets: 7,
            ..Default::default()
        },
        // Room for the long packet, but not for many others beside it.
        Limits {
            max_bytes: 3000,
            ..Default::default()
        },
    ] {
        assert_eq!(run.parts(0, size(30, 1 << 20), &limits), expected);
    }
    let limits = Limits {
        max_bytes: 500,
        ..Default::default()
    };
    let error = run.lines(&run.sessions[..1], size(30, 1), &limits);
    assert_eq!(error.unwrap_err().field, "export_bytes");
}

#[test]
fn several_sessions_divide_as_each_one_alone() {
    let run = Run::new("parts-several", &capture());
    let limits = Limits::default();
    let alone = [1, 0].map(|i| {
        let ids = &run.sessions[i..=i];
        run.lines(ids, size(1, 1), &limits).unwrap().remove(0)
    });
    let mut ids = run.sessions.clone();
    ids.reverse();
    assert_eq!(run.lines(&ids, size(1, 1), &limits).unwrap(), alone);

    // Both documents share one limit.
    let mut limits = Limits {
        max_document_bytes: alone.iter().map(|line| line.len() + 1).sum(),
        ..Default::default()
    };
    assert_eq!(run.lines(&ids, size(1, 1), &limits).unwrap(), alone);
    limits.max_document_bytes -= 1;
    let error = run.lines(&ids, size(1, 1), &limits);
    assert_eq!(error.unwrap_err().field, "report_bytes");

    let limits = Limits::default();
    for (ids, field) in [
        (vec![], "export_session_missing"),
        (
            vec![ids[0].clone(), "0".repeat(64)],
            "export_session_missing",
        ),
        (vec![ids[0].clone(), ids[0].clone()], "export_sessions"),
        (vec![ids[0].clone(), "x".into()], "export_sessions"),
    ] {
        let error = run.lines(&ids, size(1, 1), &limits).unwrap_err();
        assert_eq!(error.field, field);
    }
}

#[test]
fn a_part_exports_its_packets_and_a_margin() {
    let run = Run::new("parts-export", &capture());
    let whole = run.export(&run.whole(0)).unwrap();
    assert!(whole.get("part").is_none());
    let packets = whole.array_at("packets");
    for (first, last, shown) in [(1, 30, 0..62), (41, 60, 8..92), (91, 100, 58..100)] {
        let mut options = run.whole(0);
        options.part = Some(Part {
            first,
            last,
            start: None,
            later: None,
        });
        let doc = run.export(&options).unwrap();
        assert_eq!(doc.array_at("packets"), &packets[shown.clone()]);
        assert_eq!(doc.str_at("coverage"), "partial");
        let part = ["first", "last"].map(|k| doc.dec_at(&format!("part.{k}")));
        assert_eq!(part, [first, last]);
        assert_eq!(doc.bool_at("part.continues"), shown.end < 100);
        let frames = ["first_frame", "last_frame"].map(|k| doc.dec_at(&format!("part.{k}")));
        assert_eq!(frames.map(|n| n + shown.start as u64), [first, last]);
    }
    for (first, last) in [(0, 5), (6, 5), (91, 101), (101, 110), (1, u64::MAX)] {
        let mut options = run.whole(0);
        options.part = Some(Part {
            first,
            last,
            start: None,
            later: None,
        });
        assert_eq!(run.export(&options).unwrap_err().field, "export_part");
    }
    for change in [
        |o: &mut Options, other: &str| o.sessions.push(other.into()),
        |o: &mut Options, _: &str| o.with_predecessors = true,
        |o: &mut Options, _: &str| o.include_ambiguous = true,
    ] {
        let mut options = run.whole(0);
        options.part = Some(Part {
            first: 1,
            last: 2,
            start: None,
            later: None,
        });
        change(&mut options, &run.sessions[1]);
        assert_eq!(run.export(&options).unwrap_err().field, "export_part");
    }
}

/// Polls of three packets with one request sent again long after its answer.
fn polls(rounds: u64) -> Vec<u8> {
    let data = [0, 1, 0, 0, 0, 4, 1, 3, 0, 0];
    let mut source = PcapNg::new().interface_with_resolution(1, 65535, 9);
    let mut at = 0;
    let mut packet = |frame: Vec<u8>| {
        at += 100;
        source = std::mem::take(&mut source).packet(0, at, &frame);
    };
    for round in 0..rounds {
        let next = 100 + 10 * round as u32;
        packet(tcp(false, next, 0, 0x18, &data));
        packet(tcp(true, next, 0, 0x18, &data));
        packet(tcp(false, next + 10, 0, 0x10, &[]));
        if round == 60 {
            packet(tcp(false, next - 150, 0, 0x18, &data));
        }
    }
    source.bytes()
}

#[test]
fn the_plan_and_the_export_choose_the_same_edges() {
    let run = Run::new("parts-edges", &polls(150));
    for packets in 60..75 {
        let doc = run.parts(0, size(packets, 1 << 20), &Limits::default());
        let mut next = 1;
        for row in columns(&doc, ["first", "last", "payload_bytes"]) {
            assert_eq!(row[0], next);
            next = row[1] + 1;
            assert!(row[1] - row[0] < packets);
        }
        assert_eq!(next, 452);
        let mut previous = 0;
        let mut next = None;
        for row in doc.array_at("parts") {
            let (first, last) = (row.dec_at("first"), row.dec_at("last"));
            let mut options = run.whole(0);
            options.part = Some(Part {
                first,
                last,
                start: None,
                later: None,
            });
            let part = run.export(&options).unwrap();
            // The session is the whole capture, so a frame is a place in it.
            let shown = part.array_at("packets");
            let frame = |i: usize| shown[i].dec_at("origin.frame");
            let ends = [frame(0), frame(shown.len() - 1)];
            let times = ["first_timestamp_ns", "last_timestamp_ns"].map(|k| row.dec_at(k));
            assert_eq!(times, ends.map(|n| n * 100));
            assert!(ends[0] == 1 || first - ends[0] >= 32);
            assert!(ends[1] == 451 || ends[1] - last >= 32);
            // The copy of a request is packet 184. No export ends shortly before it.
            assert!([ends[0] - 1, ends[1]]
                .iter()
                .all(|n| !(152..184).contains(n)));
            let through = |at: u64| at.saturating_sub(ends[0] - 1);
            assert_eq!(part.dec_at("part.previous_last_frame"), through(previous));
            assert!(next.is_none_or(|next| next == ends[0]));
            previous = ends[1];
            let follows = part.dec_at("part.next_first_frame");
            assert_eq!(follows == 0, last == 451);
            next = Some(ends[0] - 1 + follows);
        }
    }
}

#[test]
fn a_part_whose_numbers_disagree_is_refused() {
    let run = Run::new("parts-manifest", &polls(80));
    let mut options = run.whole(0);
    options.part = Some(Part {
        first: 91,
        last: 180,
        start: None,
        later: None,
    });
    let limits = Limits::default();
    let selection = Selection::single(&run.run, &options, &limits).unwrap();
    let dest = run.root.join("export");
    fs::create_dir(&dest).unwrap();
    export_session(&selection, &run.store, &dest, Format::PcapNg, None, &limits).unwrap();
    let path = dest.join("manifest.json");
    let manifest = fs::read_to_string(&path).unwrap();
    let part = replay_input::read(&dest, None, &limits)
        .unwrap()
        .part
        .unwrap();
    assert_eq!(part.owned.end() - part.owned.start(), 89);
    let text = |name: &str| {
        let value = json::document(&manifest).dec_at(&format!("part.{name}"));
        (value, format!("\"{name}\":\"{value}\""))
    };
    for (name, value) in [
        ("first", 90),
        ("first", 0),
        ("last", 181),
        ("last", u64::MAX),
        ("first_frame", 1),
        ("first_frame", 0),
        ("last_frame", 1000),
        ("previous_last_frame", 0),
        ("previous_last_frame", 1000),
        ("next_first_frame", 0),
        ("next_first_frame", 1000),
    ] {
        let (_, old) = text(name);
        let at = manifest.rfind("\"part\":").unwrap();
        let (head, tail) = manifest.split_at(at);
        let changed = tail.replacen(&old, &format!("\"{name}\":\"{value}\""), 1);
        assert_ne!(changed, tail);
        fs::write(&path, format!("{head}{changed}")).unwrap();
        let error = replay_input::read(&dest, None, &limits).err().unwrap();
        assert_eq!(error.field, "manifest_part", "{name} {value}");
    }
    let changed = manifest.replace("\"coverage\":\"partial\"", "\"coverage\":\"selected\"");
    fs::write(&path, changed).unwrap();
    let error = replay_input::read(&dest, None, &limits).err().unwrap();
    assert_eq!(error.field, "manifest_part");
}

#[test]
fn a_part_can_cross_a_rotation() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/rotated/boundary");
    let expected = json::document(fs::read(source.join("expected.json")).unwrap());
    let id = expected.str_at("sessions.target.identity");
    let declaration = Declaration::read(&source.join("chain.json")).unwrap();
    let mut config = IndexConfig::new(declaration.members[0].object.clone());
    config.max_sessions = 16;
    let root = Scratch::new("parts-chain");
    let chain = Chain::open(&root, declaration, config).unwrap();
    let mut store = Local::new(&root);
    for member in &chain.declaration().members {
        let path = source.join(format!("{}.pcap", member.sequence));
        store.original(&member.object, &path).unwrap();
        let prepared = chain.prepare(member.sequence, &path).unwrap();
        assert!(prepared.commit().unwrap());
    }
    let limits = Limits::default();
    let sessions = Sessions::chain(&chain, 1, None, None, &[id.into()], &limits).unwrap();
    let docs = session_parts(sessions, &store, size(2, 1 << 20), &limits).unwrap();
    let doc = json::document(docs[0].encode());
    let rows = columns(&doc, ["first", "last", "packets_without_timestamp"]);
    assert!(rows.len() > 2);
    let mut options = Options {
        sessions: vec![id.into()],
        ..Default::default()
    };
    let select = |options: &Options| Selection::chain(&chain, 1, None, options, &limits).unwrap();
    let whole = export(&root, &select(&options), &store).unwrap();
    let packets = whole.array_at("packets");
    assert_eq!(doc.dec_at("packets"), packets.len() as u64);
    let member = |n: u64| packets[n as usize - 1].u64_at("origin.member");
    assert!(rows.iter().any(|r| member(r[0]) != member(r[1])));
    for [first, last, _] in rows {
        options.part = Some(Part {
            first,
            last,
            start: None,
            later: None,
        });
        let part = export(&root, &select(&options), &store).unwrap();
        // The whole session is shorter than the margin.
        assert_eq!(part.array_at("packets"), packets);
        assert_eq!(part.dec_at("part.first_frame"), first);
        assert_eq!(part.dec_at("part.last_frame"), last);
    }
}

/// A packet between a Modbus client and a server.
fn frame(answer: bool, sequence: u32, acknowledgment: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    frame_at(502, answer, [sequence, acknowledgment], flags, payload)
}

/// The same with a server on this port.
fn frame_at(server: u16, answer: bool, numbers: [u32; 2], flags: u8, payload: &[u8]) -> Vec<u8> {
    let [sequence, acknowledgment] = numbers;
    let mut ends = [([10, 0, 0, 1], 41000), ([10, 0, 0, 2], server)];
    if answer {
        ends.reverse();
    }
    let [(from, port), (to, to_port)] = ends;
    let segment = Tcp {
        sequence,
        acknowledgment,
        flags,
        ..Tcp::new(port, to_port)
    }
    .segment_ipv4(from, to, payload);
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(from, to, 6).packet(&segment))
}

/// Polls with an identifier each. The response to number 10 comes after number 60, and the one
/// to number 12 never. If `lost`, the capture lacks the response to number 90.
#[test]
fn a_part_says_which_of_its_requests_got_a_response_after_it() {
    let capture = |lost: bool| {
        let mut source = PcapNg::new().interface_with_resolution(1, 65535, 9);
        let mut at = 0;
        let mut packet = |frame: Vec<u8>| {
            at += 100;
            source = std::mem::take(&mut source).packet(0, at, &frame);
        };
        let (mut asked, mut answered) = (101, 501);
        packet(frame(false, 100, 0, 2, &[]));
        packet(frame(true, 500, 101, 0x12, &[]));
        for round in 0..150u8 {
            let request = [0, round, 0, 0, 0, 6, 1, 3, 0, round, 0, 1];
            packet(frame(false, asked, answered, 0x18, &request));
            asked += 12;
            let due: &[u8] = match round {
                10 | 12 => &[],
                60 => &[60, 10],
                _ => &[round],
            };
            for id in due {
                let response = [0, *id, 0, 0, 0, 5, 1, 3, 2, 0, *id];
                if !(lost && round == 90) {
                    packet(frame(true, answered, asked, 0x18, &response));
                }
                answered += 11;
            }
        }
        source.bytes()
    };
    let limits = Limits::default();
    let sequence = |round: u32| 101 + 12 * round;
    let planned = |lost: bool| {
        let run = Run::new("parts-later", &capture(lost));
        let doc = run.parts(0, size(40, 1 << 20), &limits);
        let rows = doc.array_at("parts").iter().map(|row| {
            assert_eq!(row.at("later_unverified"), &Value::Null);
            let numbers = ["first", "last"].map(|k| row.dec_at(k));
            (numbers, row.str_at("later").to_owned())
        });
        let rows: Vec<_> = rows.collect();
        (run, rows)
    };
    let (run, rows) = planned(false);
    assert!(rows.len() > 5);
    let mut expected = vec!["none".to_owned(); rows.len()];
    expected[0] = sequence(10).to_string();
    let texts: Vec<_> = rows.iter().map(|(_, later)| later.clone()).collect();
    assert_eq!(texts, expected);

    // An export passes it on, and a reader refuses a damaged one.
    let ([first, last], later) = rows[0].clone();
    let mut options = run.whole(0);
    options.part = Some(Part {
        first,
        last,
        start: None,
        later: Some(later.clone()),
    });
    let selection = Selection::single(&run.run, &options, &limits).unwrap();
    let dest = run.root.join("export");
    fs::create_dir(&dest).unwrap();
    let doc = export_session(&selection, &run.store, &dest, Format::PcapNg, None, &limits);
    let manifest = doc.unwrap().encode();
    assert_eq!(json::document(&manifest).str_at("part.later"), later);
    assert!(replay_input::read(&dest, None, &limits).is_ok());
    let changed = manifest.replace(&format!("\"{later}\""), &format!("\"0{later}\""));
    assert_ne!(changed, manifest);
    fs::write(dest.join("manifest.json"), changed).unwrap();
    let error = replay_input::read(&dest, None, &limits).err().unwrap();
    assert_eq!(error.field, "manifest_part");

    // The missing bytes can hold a response to each request that waited then.
    let (_, rows) = planned(true);
    assert_eq!(rows[0].1, format!("{},?{}", sequence(10), sequence(12)));
    let place = 3 + 2 * 90;
    let mut parts = rows.iter();
    let part = parts.find(|([first, last], _)| (*first..=*last).contains(&place));
    let doubted: Vec<_> = part.unwrap().1.split(',').collect();
    assert!(doubted.contains(&format!("?{}", sequence(90)).as_str()));
    assert!(doubted.iter().all(|item| item.starts_with('?')));
    assert_eq!(rows.last().unwrap().1, "none");
}

/// Modbus polls with one identifier, one of them without a response, and what a later part
/// needs to know about them.
#[test]
fn a_part_says_where_its_first_message_begins() {
    let capture = |broken: bool| {
        let mut source = PcapNg::new().interface_with_resolution(1, 65535, 9);
        let mut at = 0;
        let mut packet = |frame: Vec<u8>| {
            at += 100;
            source = std::mem::take(&mut source).packet(0, at, &frame);
        };
        let (mut asked, mut answered) = (101, 501);
        packet(frame(false, 100, 0, 2, &[]));
        packet(frame(true, 500, 101, 0x12, &[]));
        for round in 0..150u8 {
            let id = if round == 40 { 7 } else { round % 7 };
            let request = [0, id, 0, 0, 0, 6, 1, 3, 0, round, 0, 1];
            let response = [0, id, 0, 0, 0, 5, 1, 3, 2, 0, round];
            if broken && round == 20 {
                packet(frame(false, asked, answered, 0x18, &[9; 12]));
            }
            packet(frame(false, asked, answered, 0x18, &request));
            asked += 12;
            // Request 9 stays without a response, and its identifiers come again.
            if round != 9 {
                packet(frame(true, answered, asked, 0x18, &response));
                answered += 11;
            }
        }
        source.bytes()
    };
    let limits = Limits::default();
    let run = Run::new("parts-start", &capture(false));
    let doc = run.parts(0, size(60, 1 << 20), &limits);
    let starts: Vec<_> = doc
        .array_at("parts")
        .iter()
        .map(|row| row.at("start"))
        .collect();
    assert_eq!(starts[0], &Value::Null);
    for (row, start) in doc.array_at("parts").iter().zip(&starts).skip(1) {
        assert_eq!(row.at("start_unverified"), &Value::Null);
        let mut options = run.whole(0);
        options.part = Some(Part {
            first: row.dec_at("first"),
            last: row.dec_at("last"),
            start: Some(start.as_str().unwrap().parse().unwrap()),
            later: None,
        });
        let part = run.export(&options).unwrap();
        assert_eq!(part.at("part.start"), *start);
        // It is about the packets from the first shown one on.
        let place = part.array_at("packets")[0].dec_at("origin.frame");
        let polls = (place - 3).div_ceil(2) as u32;
        let expected = [101 + 12 * polls, 501 + 11 * (polls - u32::from(polls > 9))];
        let text = start.as_str().unwrap();
        assert_eq!(text, format!("{},{},2:1:3", expected[0], expected[1]));
        options.part.as_mut().unwrap().start = None;
        assert_eq!(run.export(&options).unwrap().at("part.start"), &Value::Null);
    }
    // Nothing comes before the first packet.
    let mut options = run.whole(0);
    options.part = Some(Part {
        first: 1,
        last: 60,
        start: Some("1,2".parse().unwrap()),
        later: None,
    });
    assert_eq!(run.export(&options).unwrap_err().field, "export_part");

    // One wrong copy of a request, and no later part knows its start.
    let run = Run::new("parts-start-broken", &capture(true));
    let doc = run.parts(0, size(60, 1 << 20), &limits);
    let reasons = doc.array_at("parts").iter().map(|row| {
        assert_eq!(row.at("start"), &Value::Null);
        row.at("start_unverified").as_str().map(str::to_owned)
    });
    let reasons: Vec<_> = reasons.collect();
    assert_eq!(reasons[0], None);
    assert!(reasons.len() > 3);
    for reason in &reasons[1..] {
        assert_eq!(reason.as_deref(), Some("not_modbus"));
    }
}

/// What a replay of the second part of the only session says of its messages.
fn second_part(run: &Run) -> Vec<&'static str> {
    let limits = Limits::default();
    let doc = run.parts(0, size(100, 1 << 20), &limits);
    let row = &doc.array_at("parts")[1];
    let mut options = run.whole(0);
    options.part = Some(Part {
        first: row.dec_at("first"),
        last: row.dec_at("last"),
        start: Some(row.str_at("start").parse().unwrap()),
        later: None,
    });
    let selection = Selection::single(&run.run, &options, &limits).unwrap();
    let dest = run.root.join("export");
    fs::create_dir(&dest).unwrap();
    export_session(&selection, &run.store, &dest, Format::PcapNg, None, &limits).unwrap();
    let input = replay_input::read(&dest, None, &limits).unwrap();
    let scopes = input.scopes();
    let config = input.ports.config().unwrap();
    let replay = Some(input.replay(&scopes));
    let analysis = analyze_observing(&input.bytes, config, replay, |_, _, _, _| Ok(())).unwrap();
    let rows = analysis.transactions.iter();
    rows.map(|row| row.verdict.reason()).collect()
}

/// The client asks again before it has the last answer of the part before, and from then on
/// always has two requests under way. That answer is no lost one of this part.
#[test]
fn an_answer_from_before_a_part_is_not_lost_in_it() {
    let ask = |address: u8| [0, 1, 0, 0, 0, 6, 1, 3, 0, address, 0, 1];
    let tell = |value: u8| [0, 1, 0, 0, 0, 5, 1, 3, 2, 0, value];
    let mut source = PcapNg::new().interface_with_resolution(1, 65535, 9);
    let mut at = 0;
    let mut next = [101, 501];
    let mut send = |side: usize, flags: u8, payload: &[u8], not_got: u32, captured: bool| {
        at += 100;
        let packet = frame(
            side == 1,
            next[side],
            next[1 - side] - not_got,
            flags,
            payload,
        );
        if captured {
            source = std::mem::take(&mut source).packet(0, at, &packet);
        }
        next[side] += payload.len() as u32 + u32::from(flags & 2 != 0);
    };
    send(0, 2, &[], 0, true);
    send(1, 0x12, &[], 0, true);
    for n in 0..32 {
        send(0, 0x18, &ask(n), 0, true);
        send(1, 0x18, &tell(n), 0, true);
    }
    send(0, 0x18, &ask(100), 11, true);
    for n in 100..142 {
        send(0, 0x18, &ask(n + 1), 0, n != 122);
        send(1, 0x18, &tell(n), 0, n != 121);
    }
    let rows = second_part(&Run::new("parts-under-way", &source.bytes()));
    assert!(rows.contains(&"matched_by_order_unverified_boundary"));
    assert!(!rows.contains(&"matched_by_order"), "{rows:?}");
}

/// A refusal does not say of what it is. The part before had a message that it can be to, and then
/// the confirmation after it can be to either command.
#[test]
fn a_part_knows_that_a_refusal_can_be_to_an_earlier_message() {
    let message = |cause: u8, number: u8| {
        let head = [0x68, 14, number << 1, 0, 0, 0];
        [&head[..], &[45, 1, cause, 0, 1, 0, 9, 0, 0, 1]].concat()
    };
    for (earlier, sure) in [(5, false), (8, false), (3, false), (0, true)] {
        let mut source = PcapNg::new().interface_with_resolution(1, 65535, 9);
        let mut at = 0;
        let mut next = [101, 501];
        let mut send = |side: usize, flags: u8, payload: &[u8]| {
            at += 100;
            let numbers = [next[side], next[1 - side]];
            let packet = frame_at(2404, side == 1, numbers, flags, payload);
            source = std::mem::take(&mut source).packet(0, at, &packet);
            next[side] += payload.len() as u32 + u32::from(flags & 2 != 0);
        };
        send(0, 2, &[]);
        send(1, 0x12, &[]);
        if earlier > 0 {
            send(0, 0x18, &message(earlier, 0));
        }
        (0..100).for_each(|_| send(1, 0x10, &[]));
        let sent = u8::from(earlier > 0);
        send(0, 0x18, &message(6, sent));
        send(1, 0x18, &message(45, 0));
        send(0, 0x18, &message(6, sent + 1));
        send(1, 0x18, &message(7, 1));
        let rows = second_part(&Run::new("parts-refusal", &source.bytes()));
        let reason = match sure {
            true => "matched_by_order",
            false => "matched_by_order_unverified_boundary",
        };
        assert_eq!(rows, [reason; 2], "{earlier}");
    }
}
