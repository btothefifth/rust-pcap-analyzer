//! Each transaction's evidence covers its own messages and the losses near
//! them. Together the bundles still cover every range of the flow.
use pcap_evidence_bundle::{capture, reference::Reference, Bundle};
use pcap_evidence_testkit::{
    capture::PcapNg,
    json::{self, Value},
    modbus::adu,
    packet::{Ethernet, Ipv4, Tcp, ETHERTYPE_IPV4},
};
use std::collections::BTreeSet;

struct Stream {
    cap: PcapNg,
    at: u64,
    seq: [u32; 2],
}
impl Stream {
    fn new() -> Self {
        let mut s = Self {
            cap: PcapNg::new().interface_with_resolution(1, 65535, 9),
            at: 0,
            seq: [100, 500],
        };
        s.packet(0, 2, &[]);
        s.seq[0] = 101;
        s.packet(1, 0x12, &[]);
        s.seq = [101, 501];
        s
    }
    /// The bytes occupy the stream even when `captured` is false.
    fn send(&mut self, side: usize, payload: &[u8], captured: bool) {
        if captured {
            self.packet(side, 0x18, payload);
        }
        self.seq[side] += payload.len() as u32;
    }
    fn packet(&mut self, side: usize, flags: u8, payload: &[u8]) {
        let ends = [([192, 0, 2, 1], 41000), ([192, 0, 2, 2], 502)];
        let ((src, sport), (dst, dport)) = (ends[side], ends[1 - side]);
        let segment = Tcp {
            sequence: self.seq[side],
            acknowledgment: self.seq[1 - side],
            flags,
            ..Tcp::new(sport, dport)
        }
        .segment_ipv4(src, dst, payload);
        let frame = Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(src, dst, 6).packet(&segment));
        self.at += 1;
        self.cap = std::mem::take(&mut self.cap).packet(0, self.at, &frame);
    }
    fn poll(&mut self, id: u16, response: bool) {
        self.send(0, &adu(id, 1, &[3, 0, 7, 0, 1]), true);
        self.send(1, &adu(id, 1, &[3, 2, 0, 21]), response);
    }
    fn bundles(self) -> (Vec<Bundle>, Vec<Value>) {
        let bundles = capture(&self.cap.bytes(), None, false).unwrap();
        let docs = bundles
            .iter()
            .map(|b| json::document(b.json().encode()))
            .collect();
        (bundles, docs)
    }
}

fn polls(n: u16) -> Vec<Value> {
    let mut s = Stream::new();
    (0..n).for_each(|id| s.poll(id, true));
    s.bundles().1
}

fn parameter<'a>(doc: &'a Value, name: &str) -> &'a str {
    let pair = doc.str_at("pairing.reference");
    json::where_str(doc.array_at("references"), "sha256", pair)[0]
        .array_at("parameters")
        .iter()
        .find(|p| p.str_at("name") == name)
        .unwrap()
        .str_at("value")
}

fn reasons(doc: &Value) -> Vec<&str> {
    doc.array_at("undecoded")
        .iter()
        .map(|r| r.str_at("reason"))
        .collect()
}

#[test]
fn one_poll_costs_the_same_in_a_long_connection() {
    let short = polls(3);
    let long = polls(400);
    assert_eq!(long.len(), 400);
    for doc in &long {
        assert_eq!(doc.str_at("pairing.status"), "paired");
        assert_eq!(doc.array_at("observations").len(), 2);
        assert_eq!(doc.array_at("packets").len(), 2);
        assert_eq!(
            doc.array_at("references").len(),
            short[1].array_at("references").len()
        );
        assert_eq!(parameter(doc, "flow_ranges"), "800");
    }
}

#[test]
fn a_gap_is_reported_beside_the_messages_it_separates_and_no_others() {
    let mut s = Stream::new();
    for id in 0..12 {
        s.poll(id, !(3..6).contains(&id));
    }
    let (_, docs) = s.bundles();
    // A loss qualifies the pairs after it. It breaks none of those whose two sides were
    // captured.
    assert_eq!(docs.len(), 12);
    let mut near = vec![];
    for doc in &docs {
        let id =
            json::where_str(doc.array_at("fields"), "name", "transaction_id")[0].u64_at("value");
        assert_eq!(
            (doc.str_at("pairing.status"), doc.str_at("pairing.reason")),
            match id {
                0..3 => ("paired", "matching_identifiers_not_causality"),
                3..6 => ("unpaired", "response_may_lie_in_transport_loss"),
                _ => ("paired", "candidate_unverified_boundary"),
            },
            "{id}"
        );
        match reasons(doc).as_slice() {
            [] => assert_eq!(doc.array_at("observations").len(), 2),
            ["missing_capture_bytes"] => near.push(id),
            other => panic!("{other:?}"),
        }
    }
    near.sort_unstable();
    assert_eq!(near, [2, 3, 4, 5, 6]);
}

#[test]
fn unframed_bytes_after_the_last_message_are_reported_apart() {
    let mut s = Stream::new();
    s.poll(0, true);
    let before = polls(1).remove(0);
    s.send(0, &[0xff; 12], true);
    s.send(0, &[0xfe; 12], true);
    let (_, docs) = s.bundles();
    let values = |docs: &[Value]| {
        docs.iter()
            .flat_map(|d| d.array_at("fields"))
            .map(|f| (f.str_at("name").to_string(), f.at("value").clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(values(&docs), values(std::slice::from_ref(&before)));
    let (framed, unframed): (Vec<_>, Vec<_>) =
        docs.iter().partition(|d| !d.array_at("fields").is_empty());
    for doc in &framed {
        assert_eq!(reasons(doc), Vec::<&str>::new());
        // The verdict is still bound to the bytes outside its own bundle.
        assert_eq!(
            parameter(doc, "flow_ranges_sha256"),
            parameter(unframed[0], "flow_ranges_sha256")
        );
        assert_eq!(parameter(doc, "flow_ranges"), "4");
    }
    assert_eq!(unframed.len(), 1);
    assert_eq!(unframed[0].str_at("pairing.reason"), "no_framed_message");
    assert_eq!(reasons(unframed[0]), ["no_framed_message"; 2]);
}

#[test]
fn bundles_together_cover_every_range_and_packet_of_the_flow() {
    let mut s = Stream::new();
    for id in 0..40 {
        s.poll(id, id % 7 != 3);
        if id % 5 == 0 {
            // Half of a request is lost, so its remainder never frames.
            let msg = adu(900 + id, 1, &[3, 0, 9, 0, 1]);
            s.send(0, &msg[..6], false);
        }
    }
    s.send(1, &[0xee; 30], true);
    let (bundles, docs) = s.bundles();
    let mut ranges = BTreeSet::new();
    for doc in &docs {
        for r in doc.array_at("observations") {
            ranges.insert((
                r.u64_at("direction"),
                r.str_at("offset").parse::<i64>().unwrap(),
                r.dec_at("length") as i64,
            ));
        }
    }
    assert_eq!(ranges.len().to_string(), parameter(&docs[0], "flow_ranges"));
    for direction in 0..2 {
        let mut end = 0;
        for (_, at, length) in ranges.iter().filter(|r| r.0 == direction) {
            assert_eq!(*at, end, "direction {direction}");
            end = at + length;
        }
    }
    for b in &bundles {
        assert!(b.references().len() <= 4096);
        for r in b.references().values() {
            if let Reference::Derived(d) = r {
                assert!(d.inputs.iter().all(|id| b.references().contains_key(id)));
            }
        }
    }
}

#[test]
fn unframed_bytes_that_share_a_packet_with_a_message_are_reported_apart() {
    let read = |id| adu(id, 1, &[3, 0, 7, 0, 1]);
    let answer = |id| adu(id, 1, &[3, 2, 0, 21]);
    // A message, a header with a bad protocol identifier and another message.
    let mut broken = [read(1), read(2), read(3)].concat();
    broken[14] = 9;
    // The end of a write that began before the capture, then a message.
    let midstream = [&[0x55; 20][..], &read(1)].concat();
    for (syn, bytes, unframed) in [
        (true, broken, ("12", "24")),
        (false, midstream, ("0", "20")),
    ] {
        let mut s = Stream::new();
        if !syn {
            s.cap = PcapNg::new().interface_with_resolution(1, 65535, 9);
        }
        s.send(0, &bytes, true);
        s.send(1, &answer(1), true);
        let (_, docs) = s.bundles();
        let mut found = vec![];
        for doc in &docs {
            let ranges = doc.array_at("observations");
            for region in doc.array_at("undecoded") {
                assert_eq!(region.str_at("reason"), "no_framed_message");
                for index in region.array_at("ranges") {
                    let range = &ranges[index.as_u64().unwrap() as usize];
                    found.push((range.str_at("offset"), range.str_at("length")));
                }
            }
        }
        assert_eq!(found, [unframed], "syn {syn}");
    }
}

#[test]
fn a_desynchronized_flow_still_yields_bounded_bundles() {
    let mut s = Stream::new();
    s.poll(0, true);
    for i in 0..3000 {
        s.send(0, &[0xff, i as u8, 3], true);
    }
    let (bundles, docs) = s.bundles();
    assert!(docs.len() > 2);
    assert_eq!(
        docs.iter().map(|d| reasons(d).len()).sum::<usize>(),
        3000,
        "each unframed segment is reported once"
    );
    assert!(bundles.iter().all(|b| b.references().len() <= 4096));
}
