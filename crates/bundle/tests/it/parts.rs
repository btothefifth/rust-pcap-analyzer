//! The parts of a long connection together report what the whole one does.
use pcap_evidence_bundle::{
    replay,
    rows::{rows, Base},
    Digest,
};
use pcap_evidence_export::{
    export_session,
    parts::{session_parts, Size},
    ports::Ports,
    replay_session,
    selection::{Options, Part, Selection, Sessions},
    source::Local,
    writer::Format,
    Limits,
};
use pcap_evidence_index::{
    build,
    build::{RANGE_INDEX, SESSIONS},
    IndexConfig, ObjectIdentity,
};
use pcap_evidence_testkit::{
    capture::PcapNg,
    json::{self, Value},
    modbus::adu,
    packet::{Ethernet, Ipv4, Tcp, ETHERTYPE_IPV4},
    scratch::Scratch,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

pub(crate) struct Link {
    pub(crate) source: PcapNg,
    at: u64,
    pub(crate) sequence: [u32; 2],
    port: u16,
}

impl Link {
    pub(crate) fn new() -> Self {
        Self::to(502)
    }

    pub(crate) fn to(port: u16) -> Self {
        let mut link = Self {
            source: PcapNg::new().interface_with_resolution(1, 65535, 9),
            at: 0,
            sequence: [100, 0],
            port,
        };
        link.packet(0, 2, &[]);
        link.sequence = [101, 500];
        link.packet(1, 0x12, &[]);
        link.sequence = [101, 501];
        link.packet(0, 0x10, &[]);
        link
    }

    pub(crate) fn poll(&mut self, id: u16, round: u16) {
        self.send(0, &request(id, round), &[], &[]);
        self.send(1, &answer(id, round), &[], &[]);
        self.packet(0, 0x10, &[]);
    }

    /// Send the last bytes of this side again.
    pub(crate) fn again(&mut self, side: usize, bytes: &[u8]) {
        self.sequence[side] -= bytes.len() as u32;
        self.packet(side, 0x18, bytes);
        self.sequence[side] += bytes.len() as u32;
    }

    pub(crate) fn frame(&mut self, packet: &[u8]) {
        self.at += 1;
        let frame = Ethernet::new(ETHERTYPE_IPV4).frame(packet);
        self.source = std::mem::take(&mut self.source).packet(0, self.at, &frame);
    }

    /// Send one segment in two fragments.
    fn fragments(&mut self, side: usize, bytes: &[u8]) {
        let (mut ip, segment) = self.segment(side, 0x18, bytes);
        ip.identification = self.at as u16;
        self.frame(&ip.clone().fragment(0, true).packet(&segment[..24]));
        self.frame(&ip.fragment(24, false).packet(&segment[24..]));
        self.sequence[side] += bytes.len() as u32;
    }

    /// The end of a packet whose start nobody captured.
    fn stray(&mut self) {
        let (mut ip, segment) = self.segment(1, 0x18, &[0; 40]);
        ip.identification = 9999;
        self.frame(&ip.fragment(24, false).packet(&segment[24..]));
    }

    pub(crate) fn segment(&self, side: usize, flags: u8, payload: &[u8]) -> (Ipv4, Vec<u8>) {
        let ends = [([192, 0, 2, 1], 41000), ([192, 0, 2, 2], self.port)];
        let ((from, from_port), (to, to_port)) = (ends[side], ends[1 - side]);
        let segment = Tcp {
            sequence: self.sequence[side],
            acknowledgment: self.sequence[1 - side],
            flags,
            ..Tcp::new(from_port, to_port)
        }
        .segment_ipv4(from, to, payload);
        (Ipv4::new(from, to, 6), segment)
    }

    pub(crate) fn packet(&mut self, side: usize, flags: u8, payload: &[u8]) {
        let (ip, segment) = self.segment(side, flags, payload);
        self.frame(&ip.packet(&segment));
    }

    /// `cuts` divides the bytes into segments, `lost` are the ones nobody captured.
    pub(crate) fn send(&mut self, side: usize, bytes: &[u8], cuts: &[usize], lost: &[usize]) {
        let mut edges = vec![0];
        edges.extend(cuts.iter().filter(|&&c| c < bytes.len()));
        edges.push(bytes.len());
        for (i, edge) in edges.windows(2).enumerate() {
            if !lost.contains(&i) {
                self.packet(side, 0x18, &bytes[edge[0]..edge[1]]);
            }
            self.sequence[side] += (edge[1] - edge[0]) as u32;
        }
    }
}

pub(crate) fn answer(id: u16, value: u16) -> Vec<u8> {
    let [high, low] = value.to_be_bytes();
    adu(id, 1, &[3, 4, high, low, 1, 2])
}

pub(crate) fn request(id: u16, register: u16) -> Vec<u8> {
    let [high, low] = register.to_be_bytes();
    adu(id, 1, &[3, high, low, 0, 2])
}

/// One message with the packets that carry it, and the status and reason of its pairing.
type Statement = (String, String, String);

/// A pair stays in one part, unless its answer came later than any part has to look, or
/// was captured first.
fn whole_pairs(docs: &[Value]) {
    for doc in docs {
        let Some(reported) = doc.get("reported") else {
            continue;
        };
        if doc.str_at("pairing.status") == "paired" && reported.array_at("requests").is_empty() {
            let frames = |role| {
                let fields = doc.array_at("fields").iter();
                let fields = fields.filter(move |f| f.str_at("role") == role);
                let ids = fields.flat_map(|f| f.array_at("witnesses"));
                let of = |id: &Value| {
                    let mut all = doc.array_at("references").iter();
                    let r = all.find(|r| r.str_at("sha256") == id.as_str().unwrap());
                    r.unwrap().dec_at("frame")
                };
                ids.map(of).collect::<Vec<_>>()
            };
            let (asked, answered) = (frames("request"), frames("response"));
            let (asked, answered) = (asked.iter().min(), answered.iter().max());
            let (asked, answered) = (asked.unwrap(), answered.unwrap());
            assert!(
                answered < asked || answered - asked > 32,
                "{asked} {answered}"
            );
        }
    }
}

/// Every message that the bundles report. A part leaves the others to its neighbors.
fn statements(docs: Vec<Value>) -> Vec<Statement> {
    let mut all = Vec::new();
    for doc in docs {
        let refs: BTreeMap<_, _> = doc
            .array_at("references")
            .iter()
            .map(|r| (r.str_at("sha256"), r))
            .collect();
        let mut place = BTreeMap::new();
        for field in doc.array_at("fields") {
            if field.str_at("name") != "transaction_id" {
                continue;
            }
            let role = field.str_at("role");
            let place = place.entry(role).or_insert(0u64);
            *place += 1;
            if let Some(reported) = doc.get("reported") {
                let mine = reported.array_at(&format!("{role}s"));
                if !mine
                    .iter()
                    .any(|n| n.as_str() == Some(&(*place - 1).to_string()))
                {
                    continue;
                }
            }
            let frames: Vec<_> = field
                .array_at("witnesses")
                .iter()
                .map(|id| refs[id.as_str().unwrap()].dec_at("frame"))
                .collect();
            all.push((
                format!("{role} {} at {frames:?}", field.at("value")),
                doc.str_at("pairing.status").to_owned(),
                doc.str_at("pairing.reason").to_owned(),
            ));
        }
    }
    all.sort_unstable();
    all
}

/// The messages that the bundles report, with the packets of each.
pub(crate) fn messages(docs: Vec<Value>) -> Vec<String> {
    statements(docs)
        .into_iter()
        .map(|(message, ..)| message)
        .collect()
}

fn exactly(statement: Statement) -> Statement {
    statement
}

pub(crate) fn is_sure((_, _, reason): &&Statement) -> bool {
    ["matching_identifiers_not_causality", "matched_by_order"].contains(&&**reason)
}

fn only_messages((message, ..): Statement) -> Statement {
    (message, String::new(), String::new())
}

/// Lost bytes give the parts without them other reasons.
fn without_reasons((message, status, _): Statement) -> Statement {
    (message, status, String::new())
}

/// Nothing says where the messages of a part begin once a packet was not readable alone.
fn beyond_the_start((message, status, reason): Statement) -> Statement {
    let reason = match &*reason {
        "candidate_unverified_boundary" => "matching_identifiers_not_causality".to_owned(),
        _ => reason.replace("_unverified_boundary", ""),
    };
    (message, status, reason)
}

pub(crate) struct Run {
    root: Scratch,
    run: PathBuf,
    store: Local,
    session: String,
    ports: Ports,
}

impl Run {
    pub(crate) fn new(source: &[u8]) -> Self {
        let root = Scratch::new("bundle-parts");
        let object = ObjectIdentity {
            store: "local".into(),
            key: "capture".into(),
            version: "v1".into(),
        };
        let path = root.write("source", source);
        let config = IndexConfig::new(object.clone());
        let run = build(&path, &root, &config).unwrap().directory;
        let mut store = Local::new(&root);
        store.original(&object, &path).unwrap();
        let session = json::lines(fs::read(run.join(SESSIONS)).unwrap())[0]
            .str_at("identity")
            .to_owned();
        Self {
            root,
            run,
            store,
            session,
            ports: Ports::default(),
        }
    }

    pub(crate) fn parts(&self, packets: u64, payload_bytes: u64) -> Vec<Part> {
        let limits = Limits::default();
        let ids = std::slice::from_ref(&self.session);
        let sessions = Sessions::single(&self.run, ids, &limits).unwrap();
        let sessions = sessions.on(self.ports.clone());
        let size = Size {
            packets,
            payload_bytes,
        };
        let docs = session_parts(sessions, &self.store, size, &limits).unwrap();
        json::document(docs[0].encode())
            .array_at("parts")
            .iter()
            .map(|row| Part {
                first: row.dec_at("first"),
                last: row.dec_at("last"),
                start: row.at("start").as_str().map(|text| text.parse().unwrap()),
                later: row.at("later").as_str().map(str::to_owned),
            })
            .collect()
    }

    /// What `read` makes of an export of the session or of a part, bound to `snapshot`.
    fn exported<T>(
        &self,
        part: Option<Part>,
        snapshot: Option<Digest>,
        read: impl FnOnce(&Path, &BTreeMap<u32, PathBuf>) -> T,
    ) -> T {
        let options = Options {
            sessions: vec![self.session.clone()],
            part,
            ports: self.ports.clone(),
            ..Default::default()
        };
        let limits = Limits::default();
        let selection = Selection::single(&self.run, &options, &limits).unwrap();
        let dest = self.root.join("export");
        fs::create_dir(&dest).unwrap();
        let format = Format::PcapNg;
        export_session(&selection, &self.store, &dest, format, snapshot, &limits).unwrap();
        let found = read(&dest, &[(0, self.run.join(RANGE_INDEX))].into());
        fs::remove_dir_all(dest).unwrap();
        found
    }

    pub(crate) fn bundles(&self, part: Option<Part>) -> Vec<Value> {
        self.exported(part, None, |dest, indexes| {
            let bundles = replay(dest, indexes, None, false).unwrap();
            let docs = bundles.iter().map(|b| b.json().encode());
            docs.map(json::document).collect()
        })
    }

    /// The analysis of the session or of a part, and the rows that a search keeps of it.
    pub(crate) fn rows(&self, part: Option<Part>) -> [Value; 2] {
        let key = [7; 32];
        self.exported(part, Some(key), |dest, indexes| {
            let base = r#"{"capture_point":"local","epoch":"e","revision":"1","session":"s"}"#;
            let base = Base::parse(base, &key).unwrap();
            let analysis = replay_session(dest, Some(key), &Limits::default()).unwrap();
            let rows = rows(dest, indexes, key, false, None, &base).unwrap();
            [analysis, rows].map(|all| json::document(all.encode()))
        })
    }

    /// Whether all parts together say what the whole session does, about each message
    /// once. `view` selects what to compare. No part is ever sure where the whole is not,
    /// except that one message without a partner makes the whole doubt others with that
    /// identifier.
    fn compare(&self, sizes: &[(u64, u64)], view: fn(Statement) -> Statement) -> usize {
        let viewed = |all: Vec<_>| {
            let mut all: Vec<_> = all.into_iter().map(view).collect();
            all.sort_unstable();
            all
        };
        let whole = statements(self.bundles(None));
        let id = |s: &Statement| s.0.split(' ').nth(1).unwrap().to_owned();
        let reused = whole.iter().filter(|s| s.2 == "identifier_reuse");
        let reused: BTreeSet<_> = reused.map(id).collect();
        let doubted = |s: &&Statement| is_sure(s) || reused.contains(&id(s));
        let sure: BTreeSet<_> = whole.iter().filter(doubted).map(|s| s.0.clone()).collect();
        let whole = viewed(whole);
        for &(packets, payload_bytes) in sizes {
            let parts = self.parts(packets, payload_bytes);
            assert!(parts.len() > 1);
            let docs = parts
                .iter()
                .flat_map(|part| self.bundles(Some(part.clone())));
            let docs: Vec<_> = docs.collect();
            whole_pairs(&docs);
            let found = statements(docs);
            for one in found.iter().filter(is_sure) {
                assert!(sure.contains(&one.0), "{one:?} {packets} {payload_bytes}");
            }
            let found = viewed(found);
            for (found, whole) in found.iter().zip(&whole) {
                assert_eq!(found, whole, "{packets} {payload_bytes}");
            }
            assert_eq!(found.len(), whole.len());
        }
        whole.len()
    }
}

/// Requests in batches of one to four, each message in several packets.
fn batches(rounds: u16) -> (Vec<u8>, usize) {
    let mut link = Link::new();
    let (mut id, mut messages) = (0u16, 0);
    for round in 0..rounds {
        let ids = id..id + round % 4 + 1;
        id = ids.end;
        for id in ids.clone() {
            let request = request(id, round * 7);
            link.send(0, &request, &[usize::from(round) % 12], &[]);
            messages += 1;
        }
        for id in ids {
            // One answer in fifteen loses a packet, and one in forty is never sent.
            let lost: &[usize] = if id % 15 == 7 { &[0] } else { &[] };
            if id % 40 != 13 {
                link.send(1, &answer(id, id), &[4, 9], lost);
                messages += usize::from(lost.is_empty());
            }
            link.packet(0, 0x10, &[]);
        }
    }
    (link.source.bytes(), messages)
}

const ANY: u64 = 1 << 20;

#[test]
fn parts_of_a_connection_report_the_same_transactions_as_the_whole() {
    let (source, messages) = batches(60);
    let run = Run::new(&source);
    let count = run.compare(&[(7, ANY), (40, ANY), (1000, 300)], without_reasons);
    assert_eq!(count, messages);
    // An edge at every packet.
    let (source, messages) = batches(12);
    let run = Run::new(&source);
    assert_eq!(run.compare(&[(1, ANY)], without_reasons), messages);
}

#[test]
fn parts_pair_a_reused_identifier_by_order_like_the_whole() {
    let mut link = Link::new();
    for round in 0..80u16 {
        link.send(0, &request(0, round), &[], &[]);
        link.send(1, &answer(0, round), &[usize::from(round) % 12], &[]);
        if round % 3 == 0 {
            link.packet(0, 0x10, &[]);
        }
    }
    let run = Run::new(&link.source.bytes());
    let count = run.compare(&[(5, ANY), (33, ANY)], exactly);
    assert_eq!(count, 160);
}

/// A connection that uses one identifier. Every eighth exchange has packets out of
/// order, one sent again or, if there are any, one in fragments. Nothing is lost.
fn disturbed(rounds: u16, fragments: bool) -> Vec<u8> {
    let mut link = Link::new();
    for round in 0..rounds {
        let (asked, answered) = (request(0, round), answer(0, round));
        let (length, cut) = (answered.len() as u32, 5);
        match round % 32 {
            // The second half of the answer comes first.
            3 => {
                link.send(0, &asked, &[], &[]);
                link.sequence[1] += cut as u32;
                link.packet(1, 0x18, &answered[cut..]);
                link.sequence[1] -= cut as u32;
                link.packet(1, 0x18, &answered[..cut]);
                link.sequence[1] += length;
            }
            // The request is sent again after its answer.
            11 => {
                link.send(0, &asked, &[], &[]);
                link.send(1, &answered, &[], &[]);
                link.again(0, &asked);
            }
            // The answer is sent again after the next exchange.
            19 => {
                link.send(0, &asked, &[], &[]);
                link.send(1, &answered, &[], &[]);
                link.sequence[1] -= length;
                let old = link.sequence[1];
                link.sequence[1] += length;
                link.poll(0, round);
                let next = std::mem::replace(&mut link.sequence[1], old);
                link.packet(1, 0x18, &answered);
                link.sequence[1] = next;
            }
            27 if fragments => {
                link.send(0, &asked, &[], &[]);
                link.fragments(1, &answered);
            }
            _ => link.poll(0, round),
        }
    }
    link.source.bytes()
}

#[test]
fn an_edge_next_to_disordered_packets_loses_nothing() {
    // Edges near every packet of one round of disturbances.
    let sizes: Vec<_> = (80..180).step_by(9).map(|packets| (packets, ANY)).collect();
    let run = Run::new(&disturbed(100, false));
    assert!(run.compare(&sizes, exactly) > 200);
    let run = Run::new(&disturbed(100, true));
    assert!(run.compare(&sizes, beyond_the_start) > 200);
}

#[test]
fn a_message_is_reported_once_whatever_the_parts_make_of_it() {
    // One answer too many makes all messages with its identifier uncertain, but only
    // in the parts that show it.
    let mut link = Link::new();
    for round in 0..160u16 {
        link.send(0, &request(round % 3, round), &[], &[]);
        if round % 50 == 20 {
            link.send(1, &answer(round % 3, 7), &[], &[]);
        }
        link.send(1, &answer(round % 3, round), &[], &[]);
    }
    let run = Run::new(&link.source.bytes());
    let sizes: Vec<_> = (30..60).step_by(5).map(|packets| (packets, ANY)).collect();
    assert_eq!(run.compare(&sizes, only_messages), 323);

    // The client never waits, so an exchange lies across every edge. One answer in
    // twenty comes long after its request.
    let mut link = Link::new();
    let mut owed = std::collections::VecDeque::new();
    for round in 0..160u16 {
        link.send(0, &request(round % 40, round), &[], &[]);
        if round % 20 == 9 {
            owed.push_back((round + 45, round % 40, round));
        } else {
            owed.push_front((round + 2, round % 40, round));
        }
        while let Some(i) = owed.iter().position(|&(due, ..)| due <= round) {
            let (_, id, value) = owed.remove(i).unwrap();
            link.send(1, &answer(id, value), &[], &[]);
        }
    }
    let run = Run::new(&link.source.bytes());
    assert!(run.compare(&sizes, only_messages) > 300);
}

#[test]
fn a_message_in_two_segments_across_an_edge_is_reported_once() {
    // Sixteen requests wait at any time, so no place is at rest. The device sends each
    // header on its own, and a request crosses with it.
    let run = |side: usize| {
        let mut link = Link::new();
        for round in 0..200u16 {
            let messages = [request(round + 16, round), answer(round, round)];
            let (split, other) = (&messages[side], &messages[1 - side]);
            link.send(side, &split[..7], &[], &[]);
            link.send(1 - side, other, &[], &[]);
            link.send(side, &split[7..], &[], &[]);
        }
        Run::new(&link.source.bytes())
    };
    let sizes: Vec<_> = (40..52).map(|packets| (packets, ANY)).collect();
    for side in [0, 1] {
        assert_eq!(run(side).compare(&sizes, only_messages), 400);
    }
}

#[test]
fn an_answer_captured_just_before_its_request_is_paired_in_every_part() {
    let mut link = Link::new();
    for round in 0..200u16 {
        let (asked, answered) = (request(round, round), answer(round, round));
        // The answer acknowledges the request, which the capture holds after it.
        link.sequence[0] += asked.len() as u32;
        link.packet(1, 0x18, &answered);
        link.sequence[0] -= asked.len() as u32;
        link.send(0, &asked, &[], &[]);
        link.sequence[1] += answered.len() as u32;
    }
    let run = Run::new(&link.source.bytes());
    let sizes: Vec<_> = (40..52).map(|packets| (packets, ANY)).collect();
    assert_eq!(run.compare(&sizes, exactly), 400);
}

/// The reason that a request with this address and no answer has none.
fn unanswered(run: &Run, id: u16, part: Option<Part>) -> Vec<(String, String)> {
    statements(run.bundles(part))
        .into_iter()
        .filter(|(message, status, _)| {
            message.starts_with(&format!("request {id} ")) && status != "paired"
        })
        .map(|(_, status, reason)| (status, reason))
        .collect()
}

#[test]
fn bytes_lost_inside_a_part_are_not_taken_for_its_edge() {
    let mut link = Link::new();
    for round in 0..60 {
        link.poll(round, round);
    }
    // Half of one answer, and then a fragment that belongs to no known packet.
    link.send(0, &request(60, 60), &[], &[]);
    link.send(1, &answer(60, 60), &[9], &[1]);
    link.stray();
    for round in 61..120 {
        link.poll(round, round);
    }
    let run = Run::new(&link.source.bytes());
    let part = Part {
        first: 100,
        last: 280,
        start: None,
        later: None,
    };
    let whole = unanswered(&run, 60, None);
    assert_eq!(whole.len(), 1);
    assert_eq!(unanswered(&run, 60, Some(part)), whole);
}

#[test]
fn a_device_on_another_port_says_the_same_once_that_port_is_known() {
    let run = |port: u16| {
        let mut link = Link::to(port);
        for round in 0..60 {
            link.poll(round % 7, round);
        }
        Run::new(&link.source.bytes())
    };
    let usual = run(502);
    let mut other = run(5020);
    let unknown = statements(other.bundles(None));
    assert!(!unknown.iter().any(|s| is_sure(&s)), "{unknown:?}");
    assert!(other
        .ports
        .option("--modbus-port", "502,5020", true)
        .unwrap());
    let said = statements(usual.bundles(None));
    assert_eq!(said.iter().filter(is_sure).count(), 120);
    assert_eq!(statements(other.bundles(None)), said);
    let parts = usual.parts(20, ANY);
    let ours = other.parts(20, ANY);
    assert!(parts.len() > 5);
    assert_eq!(ours.len(), parts.len());
    for (part, ours) in parts.into_iter().zip(ours) {
        assert_eq!(format!("{ours:?}"), format!("{part:?}"));
        let said = statements(usual.bundles(Some(part)));
        assert_eq!(statements(other.bundles(Some(ours))), said);
    }
}

/// A start is only a statement of whoever divided the session. The response itself shows how many
/// registers it has.
#[test]
fn a_late_answer_names_its_register_only_if_it_has_as_many_as_the_start_says() {
    let mut link = Link::new();
    link.send(0, &request(500, 9), &[], &[]);
    for round in 0..60 {
        link.poll(round, round);
    }
    link.send(1, &answer(500, 9), &[], &[]);
    (60..70).for_each(|round| link.poll(round, round));
    let run = Run::new(&link.source.bytes());
    let parts = run.parts(60, ANY);
    let reads = |part: &&Part| {
        part.start
            .as_ref()
            .is_some_and(|start| !start.reads.is_empty())
    };
    let part = parts.iter().find(reads).unwrap();
    let late = |more: u16| {
        let mut part = part.clone();
        let reads = &mut part.start.as_mut().unwrap().reads;
        reads.values_mut().for_each(|[_, count]| *count += more);
        let [_, rows] = run.rows(Some(part));
        let mut rows = rows.at("projection").array_at("rows").iter();
        let row = rows.find(|row| row.str_at("outcome") == "asked_earlier");
        row.unwrap().at("address_basis").as_str().map(str::to_owned)
    };
    assert_eq!(late(0).as_deref(), Some("earlier_request"));
    assert_eq!(late(1), None);
}

/// The evidence for one transaction has a limit, and a client can send all requests with one
/// identifier.
#[test]
fn messages_that_cannot_be_paired_have_evidence_however_many_there_are() {
    let mut full = vec![3, 250];
    full.extend([1; 250]);
    let full = adu(0, 1, &full);
    let asked = adu(0, 1, &[3, 0, 9, 0, 125]);
    let mut link = Link::new();
    // Three requests are always under way, and then the device repeats its last response.
    link.send(0, &asked, &[], &[]);
    link.send(0, &asked, &[], &[]);
    for _ in 0..40 {
        link.send(0, &asked, &[], &[]);
        link.send(1, &full, &[], &[]);
    }
    for _ in 0..40 {
        link.send(1, &full, &[], &[]);
    }
    let docs = Run::new(&link.source.bytes()).bundles(None);
    let all = statements(docs);
    assert_eq!(all.len(), 122);
    assert!(all.iter().all(|s| s.2 == "identifier_reuse"), "{all:?}");
}
