//! The packets of a session, one page at a time.
use crate::parts::{object, Run};
use pcap_evidence_core::{hex, Error};
use pcap_evidence_export::{
    packets::{session_packets, From, Page},
    selection::{Members, Sessions},
    source::Local,
    Limits,
};
use pcap_evidence_index::{
    chain::{declaration::Declaration, Chain},
    IndexConfig,
};
use pcap_evidence_testkit::{
    capture::PcapNg,
    json::{self, Value},
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    scratch::Scratch,
    tiny_capture::{ipv4_fragment, tcp, tunneled},
};
use std::{fs, path::Path};

fn page(from: From, count: usize, data_bytes: usize) -> Page {
    Page {
        from,
        count,
        data_bytes,
    }
}

impl Run {
    fn packets(&self, session: usize, page: Page, limits: &Limits) -> Result<Value, Error> {
        let ids = &self.sessions[session..=session];
        let sessions = Sessions::single(&self.run, ids, limits)?;
        let doc = session_packets(sessions, &self.store, page, limits)?;
        Ok(json::document(doc.encode()))
    }
}

fn places(doc: &Value) -> Vec<u64> {
    let rows = doc.array_at("packets").iter();
    rows.map(|row| row.dec_at("packet")).collect()
}

#[test]
fn pages_of_a_rotation_have_each_packet_once() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/rotated/long");
    let expected = json::document(fs::read(source.join("expected.json")).unwrap());
    let id = expected.str_at("sessions.target.identity");
    let expected = expected.array_at("sessions.target.packets");
    let declaration = Declaration::read(&source.join("chain.json")).unwrap();
    let mut config = IndexConfig::new(declaration.members[0].object.clone());
    config.max_sessions = 16;
    let root = Scratch::new("packets-chain");
    let chain = Chain::open(&root, declaration, config).unwrap();
    let mut store = Local::new(&root);
    for member in &chain.declaration().members {
        let path = source.join(format!("{}.pcap", member.sequence));
        store.original(&member.object, &path).unwrap();
        let prepared = chain.prepare(member.sequence, &path).unwrap();
        assert!(prepared.commit().unwrap());
    }
    let limits = Limits::default();
    let list = |members: Option<Members>, page| {
        let sessions = Sessions::chain(&chain, 1, None, members, &[id.into()], &limits).unwrap();
        session_packets(sessions, &store, page, &limits).map(|doc| json::document(doc.encode()))
    };
    let member = |place: u64| expected[place as usize - 1].u64_at("member") as u32;
    let all = expected.len() as u64;
    let last = member(all);
    assert!(last > 1);
    for count in [1, 3, expected.len() + 1] {
        for from in 1..=all {
            let doc = list(None, page(From::Packet(from), count, 1 << 16)).unwrap();
            let end = (from + count as u64 - 1).min(all);
            assert_eq!(places(&doc), (from..=end).collect::<Vec<_>>());
            assert_eq!(
                doc.at("next").as_dec(),
                (end < all).then_some(end + 1),
                "{from} {count}"
            );
            for (row, packet) in doc
                .array_at("packets")
                .iter()
                .zip(&expected[from as usize - 1..])
            {
                assert_eq!(row.u64_at("member"), packet.u64_at("member"));
                for name in ["frame", "timestamp_ns", "record_sha256"] {
                    assert_eq!(row.at(name), packet.at(name));
                }
                assert_eq!(
                    row.u64_at("captured_bytes"),
                    packet.u64_at("captured_length")
                );
                assert_eq!(
                    row.u64_at("original_bytes"),
                    packet.u64_at("original_length")
                );
                let data = hex::decode(row.str_at("data_hex")).unwrap();
                let digest = pcap_evidence_core::sha256::digest(&data);
                assert_eq!(hex::encode(&digest), packet.str_at("packet_sha256"));
            }
            // The files before the page are not needed.
            let known = page(From::Packet(from), count, 1 << 16);
            assert_eq!(list(Some(member(from)..=last), known).unwrap(), doc);
            if member(from) < last {
                let error = list(Some(member(from) + 1..=last), known).unwrap_err();
                assert_eq!(error.field, "export_members");
            }
        }
    }
    let doc = list(None, page(From::Packet(all + 1), 3, 0)).unwrap();
    assert!(places(&doc).is_empty() && doc.at("next").is_null());
    // Damage in a later file, after the page that ends there.
    let place = (1..all).find(|&n| member(n) != member(n + 1)).unwrap();
    assert_eq!(member(place + 2), member(place + 1));
    let sequence = member(place + 1);
    let mut raw = fs::read(source.join(format!("{sequence}.pcap"))).unwrap();
    let damaged = &expected[place as usize + 1];
    let at = damaged.dec_at("record_offset") + damaged.u64_at("record_length") - 6;
    raw[at as usize] ^= 1;
    // It is marked in the store when it is found.
    let other = Scratch::new("packets-chain-damage");
    let mut broken = Local::new(&other);
    for member in &chain.declaration().members {
        let mut path = source.join(format!("{}.pcap", member.sequence));
        if member.sequence == sequence {
            path = root.write("damaged", &raw);
        }
        broken.original(&member.object, &path).unwrap();
    }
    let read = |count| {
        let sessions = Sessions::chain(&chain, 1, None, None, &[id.into()], &limits).unwrap();
        session_packets(
            sessions,
            &broken,
            page(From::Packet(place), count, 0),
            &limits,
        )
    };
    let doc = json::document(read(2).unwrap().encode());
    assert_eq!(
        (places(&doc), doc.dec_at("next")),
        (vec![place, place + 1], place + 2)
    );
    assert_eq!(read(3).unwrap_err().field, "source_mismatch");
    // A time in the last file, from one that begins earlier.
    let time = expected[all as usize - 1]
        .str_at("timestamp_ns")
        .parse()
        .unwrap();
    let doc = list(None, page(From::Time(time), 3, 0)).unwrap();
    assert_eq!(places(&doc), [all]);
    let doc = list(None, page(From::Time(time + 1), 3, 0)).unwrap();
    assert!(places(&doc).is_empty() && doc.at("next").is_null());
}

/// Packets of one connection at these times, in microseconds. One has no time.
fn timed(times: &[Option<u64>]) -> Vec<u8> {
    let mut source = PcapNg::new().interface_with_resolution(1, 65535, 9);
    for (i, time) in times.iter().enumerate() {
        let frame = tcp(false, 100 + i as u32, 0, 0x18, b"a");
        source = match time {
            Some(time) => source.packet(0, *time, &frame),
            None => source.simple_packet(frame.len() as u32, &frame),
        };
    }
    source.bytes()
}

#[test]
fn a_page_begins_with_the_first_packet_at_a_time() {
    // The clock was set back.
    let times = [Some(50), Some(100), None, Some(20), Some(30), Some(200)];
    let run = Run::new("packets-times", &timed(&times));
    for (time, first) in [
        (i128::MIN, 1),
        (50, 1),
        (51, 2),
        (100, 2),
        (101, 6),
        (200, 6),
        (201, 7),
    ] {
        for limits in [
            Limits::default(),
            Limits {
                max_packets: 1,
                ..Default::default()
            },
        ] {
            let doc = run
                .packets(0, page(From::Time(time), 2, 0), &limits)
                .unwrap();
            let last = (first + 1).min(6);
            assert_eq!(places(&doc), (first..=last).collect::<Vec<_>>(), "{time}");
            assert_eq!(doc.at("next").as_dec(), (last < 6).then_some(last + 1));
        }
    }
}

#[test]
fn a_time_between_two_nanoseconds_is_not_known() {
    let frame = tcp(false, 100, 0, 0x18, b"a");
    let source = [5000, 5001, 6000]
        .iter()
        .fold(
            PcapNg::new().interface_with_resolution(1, 65535, 12),
            |source, time| source.packet(0, *time, &frame),
        )
        .bytes();
    let run = Run::new("packets-picoseconds", &source);
    let limits = Limits::default();
    let doc = run.packets(0, page(From::Time(5), 9, 0), &limits).unwrap();
    let times = doc.array_at("packets").iter();
    let times: Vec<_> = times.map(|row| row.at("timestamp_ns").as_dec()).collect();
    assert_eq!(times, [Some(5), None, Some(6)]);
    let doc = run.packets(0, page(From::Time(6), 9, 0), &limits).unwrap();
    assert_eq!(places(&doc), [3]);
}

#[test]
fn a_row_says_who_sent_what() {
    let udp = Udp::new(5000, 53).datagram_ipv4([10, 0, 0, 3], [10, 0, 0, 4], b"question");
    let udp = Ipv4::new([10, 0, 0, 3], [10, 0, 0, 4], 17).packet(&udp);
    let icmp = Ipv4::new([10, 0, 0, 5], [10, 0, 0, 6], 1).packet(&[8, 0, 0, 0, 0, 1, 0, 1]);
    // Only a header, without a checksum.
    let sctp = [11, 90, 11, 89, 0, 0, 0, 1, 0, 0, 0, 0];
    let sctp = Ipv4::new([10, 0, 0, 7], [10, 0, 0, 8], 132).packet(&sctp);
    // With an empty chunk of 20 bytes.
    let mut chunk = vec![11, 90, 11, 89, 0, 0, 0, 1, 0, 0, 0, 0, 11, 0, 0, 20];
    chunk.resize(32, 0);
    let chunk = Ipv4::new([10, 0, 0, 7], [10, 0, 0, 8], 132).packet(&chunk);
    let chunk = Ethernet::new(ETHERTYPE_IPV4).frame(&chunk);
    let asked = tcp(false, 100, 7, 0x18, b"abcdef");
    let tunnel = tunneled("vxlan", 7, false, &asked);
    let source = PcapNg::new()
        .interface_with_resolution(1, 65535, 9)
        .packet(0, 1, &asked)
        .packet(0, 2, &tcp(true, 7, 106, 0x12, b""))
        // Only the header was kept, so the index gives it to no session.
        .enhanced_packet(0, 3, 60, &asked[..54])
        .packet(0, 4, &Ethernet::new(ETHERTYPE_IPV4).frame(&udp))
        .packet(0, 5, &Ethernet::new(ETHERTYPE_IPV4).frame(&icmp))
        .packet(0, 6, &tunnel)
        .packet(0, 7, &Ethernet::new(ETHERTYPE_IPV4).frame(&sctp))
        // The tunnel again, in two fragments. Nobody can see the packet inside from one of them.
        .packet(0, 8, &ipv4_fragment(&tunnel, 0..40, true))
        .packet(0, 9, &ipv4_fragment(&tunnel, 40..tunnel.len() - 34, false))
        .packet(0, 10, &ipv4_fragment(&chunk, 0..24, true))
        .packet(0, 11, &ipv4_fragment(&chunk, 24..32, false));
    let run = Run::new("packets-rows", &source.bytes());
    let mut seen = Vec::new();
    for session in 0..run.sessions.len() {
        let doc = run
            .packets(session, page(From::Packet(1), 9, 4), &Limits::default())
            .unwrap();
        for row in doc.array_at("packets") {
            let end = |side: &str| {
                let port = row.at(&format!("{side}.port")).as_u64();
                let address = row.str_at(&format!("{side}.address"));
                port.map_or(address.into(), |port| format!("{address}:{port}"))
            };
            assert_eq!(row.str_at("data_hex").len(), 8);
            seen.push(format!(
                "{} {} > {} {}/{} {:?} {} {}",
                row.str_at("frame"),
                end("source"),
                end("destination"),
                row.at("transport").as_str().unwrap_or("-"),
                row.u64_at("ip_protocol"),
                row.at("payload_bytes").as_u64(),
                row.u64_at("captured_bytes"),
                row.u64_at("original_bytes"),
            ));
            if row.str_at("frame") == "2" {
                assert_eq!(
                    ["sequence", "acknowledgement", "flags"]
                        .map(|name| row.u64_at(&format!("tcp.{name}"))),
                    [7, 106, 0x12]
                );
            }
        }
    }
    seen.sort();
    assert_eq!(
        seen,
        [
            "1 10.0.0.1:1000 > 10.0.0.2:2000 tcp/6 Some(6) 60 60",
            "10 10.0.0.7 > 10.0.0.8 -/132 None 58 58",
            "11 10.0.0.7 > 10.0.0.8 -/132 None 42 42",
            "2 10.0.0.2:2000 > 10.0.0.1:1000 tcp/6 Some(0) 54 54",
            "4 10.0.0.3:5000 > 10.0.0.4:53 udp/17 Some(8) 50 50",
            "5 10.0.0.5 > 10.0.0.6 -/1 None 42 42",
            "6 10.0.0.1:1000 > 10.0.0.2:2000 tcp/6 Some(6) 110 110",
            "7 10.0.0.7:2906 > 10.0.0.8:2905 sctp/132 None 46 46",
            "8 192.0.2.1 > 192.0.2.2 -/17 None 74 74",
            "9 192.0.2.1 > 192.0.2.2 -/17 None 70 70",
        ]
    );
}

#[test]
fn a_page_that_nobody_can_make_is_refused() {
    let run = Run::new("packets-refused", &timed(&[Some(1); 40]));
    let limits = Limits::default();
    let refused = |page, limits: &Limits| run.packets(0, page, limits).unwrap_err().field;
    assert_eq!(
        refused(page(From::Packet(0), 1, 0), &limits),
        "packets_page"
    );
    assert_eq!(
        refused(page(From::Packet(1), 0, 0), &limits),
        "packets_page"
    );
    let small = Limits {
        max_document_bytes: 8 << 10,
        ..Default::default()
    };
    assert!(run.packets(0, page(From::Packet(1), 5, 0), &small).is_ok());
    assert_eq!(
        refused(page(From::Packet(1), 40, 0), &small),
        "report_bytes"
    );
    let both = [run.sessions[0].clone(), "0".repeat(64)];
    assert!(Sessions::single(&run.run, &both, &limits).is_err());
    // What the capture had when it was imported is not there any more.
    fs::write(run.root.join("source"), timed(&[Some(2); 40])).unwrap();
    let mut store = Local::new(&run.root);
    store.original(&object(), &run.root.join("source")).unwrap();
    let sessions = Sessions::single(&run.run, &run.sessions, &limits).unwrap();
    let error = session_packets(sessions, &store, page(From::Packet(3), 1, 0), &limits);
    assert_eq!(error.unwrap_err().field, "source_mismatch");
}

#[test]
fn damage_beside_a_page_does_not_matter_to_it() {
    let run = Run::new("packets-damage", &timed(&[Some(1); 6]));
    let mut source = fs::read(run.root.join("source")).unwrap();
    // The payload of the fifth packet.
    let place = source.len() - (source.len() - 28 - 20) / 6 - 20;
    source[place] ^= 1;
    fs::write(run.root.join("source"), &source).unwrap();
    let limits = Limits::default();
    let read = |page| {
        // Damage that was found once closes the file for this store.
        let root = Scratch::new("packets-damage-store");
        let mut store = Local::new(&root);
        store.original(&object(), &run.root.join("source")).unwrap();
        let sessions = Sessions::single(&run.run, &run.sessions, &limits).unwrap();
        session_packets(sessions, &store, page, &limits).map(|doc| json::document(doc.encode()))
    };
    let known: Vec<_> = (1..=6)
        .map(|n| read(page(From::Packet(n), 1, 0)).is_ok())
        .collect();
    assert_eq!(known.iter().filter(|ok| !**ok).count(), 1, "{known:?}");
    let damaged = known.iter().position(|ok| !ok).unwrap() as u64 + 1;
    let doc = read(page(From::Packet(1), damaged as usize - 1, 0)).unwrap();
    assert_eq!(doc.dec_at("next"), damaged);
    assert!(read(page(From::Packet(damaged + 1), 9, 0)).is_ok());
    // A time is looked for in blocks.
    let error = read(page(From::Time(0), 1, 0)).unwrap_err();
    assert_eq!(error.field, "source_mismatch");
}
