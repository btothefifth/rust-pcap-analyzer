//! The evidence of DNP3 and IEC 104 messages, and what it says of bytes that it cannot read.
use pcap_evidence_bundle::{capture, Bundle, Field};
use pcap_evidence_testkit::{
    dnp3::link_frame,
    json,
    talk::{Network, Random, Wire},
};
use std::collections::BTreeMap;

/// The bundles of one conversation.
fn bundles(port: u16, messages: &[(usize, Vec<u8>)]) -> Vec<Bundle> {
    let mut wire = Wire::default();
    for (side, bytes) in messages {
        for piece in bytes.chunks(1400) {
            wire.send(*side, piece);
        }
    }
    let captured = wire.capture(port, 0, Network::default(), &mut Random(1));
    capture(&captured.bytes, None, true).unwrap()
}

/// A DNP3 fragment in as many frames as it needs.
fn frames(side: usize, fragment: &[u8]) -> Vec<u8> {
    let (control, to, from) = [(0xc4, 10, 1), (0x44, 1, 10)][side];
    let pieces: Vec<_> = fragment.chunks(249).collect();
    let mut out = vec![];
    for (n, piece) in pieces.iter().enumerate() {
        let ends = (u8::from(n == 0) << 6) | (u8::from(n + 1 == pieces.len()) << 7);
        let user = [&[ends | n as u8 & 63], *piece].concat();
        out.extend(link_frame(control, to, from, &user));
    }
    out
}

fn poll(objects: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let answer = [&[0xc1, 129, 0, 0], objects].concat();
    vec![
        (0, frames(0, &[0xc1, 1, 60, 2, 6])),
        (1, frames(1, &answer)),
    ]
}

/// The values of the fields with this name of one side, as they are written.
fn values(bundle: &Bundle, role: &str, name: &str) -> Vec<String> {
    let fields = bundle.fields().iter();
    let named = fields.filter(|f| f.role == role && f.name == name);
    let text = |f: &Field| f.value.encode().trim_matches('"').to_owned();
    named.map(text).collect()
}

/// The reasons for which bytes were not read, with how many bytes there are.
fn unread(bundle: &Bundle) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let doc = json::document(bundle.json().encode());
    let observations = doc.array_at("observations");
    for item in doc.array_at("undecoded") {
        let ranges = item.array_at("ranges").iter();
        let length = |i: &json::Value| observations[i.as_u64().unwrap() as usize].dec_at("length");
        *out.entry(item.str_at("reason").to_owned()).or_default() +=
            ranges.map(length).sum::<u64>();
    }
    out
}

fn nothing() -> BTreeMap<String, u64> {
    BTreeMap::new()
}

#[test]
fn a_dnp3_message_names_its_stations_and_values() {
    let found = bundles(20000, &poll(&[30, 2, 0, 0, 1, 1, 7, 0, 1, 8, 0]));
    let [bundle] = &found[..] else {
        panic!("{}", found.len())
    };
    for (role, from, to) in [("request", "1", "10"), ("response", "10", "1")] {
        assert_eq!(values(bundle, role, "source"), [from]);
        assert_eq!(values(bundle, role, "destination"), [to]);
    }
    assert_eq!(values(bundle, "response", "value"), ["7", "8"]);
    assert_eq!(unread(bundle), nothing());
}

#[test]
fn bytes_behind_an_unknown_object_are_said_to_be_unread() {
    let known = [30, 2, 0, 0, 0, 1, 7, 0];
    let unknown = [200, 1, 0, 0, 0, 1, 2, 3];
    let found = bundles(20000, &poll(&[known, unknown].concat()));
    assert_eq!(values(&found[0], "response", "value"), ["7"]);
    // They lie in two blocks of the frame, of which each ends with a check sum.
    let reason = "dnp3_group_variation_outside_subset".to_owned();
    assert_eq!(unread(&found[0]), BTreeMap::from([(reason, 8 + 2 * 2)]));
}

#[test]
fn a_message_with_more_values_than_places_ends_where_the_room_does() {
    for (count, whole) in [(1000_u16, true), (2000, false)] {
        let last = (count - 1).to_le_bytes();
        let mut objects = vec![30, 4, 1, 0, 0, last[0], last[1]];
        objects.extend((0..count).flat_map(u16::to_le_bytes));
        let found = bundles(20000, &poll(&objects));
        let bundle = &found[0];
        let read = values(bundle, "response", "value");
        let expected: Vec<_> = (0..read.len()).map(|n| n.to_string()).collect();
        assert_eq!(read, expected);
        assert!(bundle.references().len() <= 4096);
        if whole {
            assert_eq!((read.len(), unread(bundle)), (1000, nothing()));
        } else {
            assert!(read.len() > 1000, "{}", read.len());
            let unread = unread(bundle);
            assert_eq!(Vec::from_iter(unread.keys()), ["evidence_references"]);
            let bytes = &unread["evidence_references"];
            // The rest of the values, and what the link layer adds: 43 bytes to each 249.
            let rest = 2 * (2000 - read.len() as u64);
            let added = rest / 249 * 43;
            assert!((rest + added..=rest + added + 43).contains(bytes));
        }
    }
}

#[test]
fn an_iec_104_message_has_evidence_of_each_object() {
    let frame = |body: &[u8]| [&[0x68, body.len() as u8], body].concat();
    let set = |cause: u8, qualifier: u8| {
        frame(&[
            0, 0, 0, 0, 49, 1, cause, 0, 9, 0, 5, 0, 0, 0xf6, 0xff, qualifier,
        ])
    };
    let unknown = frame(&[2, 0, 2, 0, 99, 1, 3, 0, 9, 0, 5, 0, 0, 1, 2]);
    let found = bundles(2404, &[(0, set(6, 0x85)), (1, set(7, 0x85)), (1, unknown)]);
    let [alone, pair] = &found[..] else {
        panic!("{}", found.len())
    };
    for role in ["request", "response"] {
        assert_eq!(values(pair, role, "common_address"), ["9"]);
        assert_eq!(values(pair, role, "ioa"), ["5"]);
        assert_eq!(values(pair, role, "scaled"), ["-10"]);
        // The highest bit of the qualifier says that this is a select.
        assert_eq!(values(pair, role, "qualifier"), ["5"]);
        assert_eq!(values(pair, role, "select"), ["true"]);
    }
    assert_eq!(unread(pair), nothing());
    assert_eq!(values(alone, "response", "type_id"), ["99"]);
    let reason = "asdu_type_not_implemented".to_owned();
    assert_eq!(unread(alone), BTreeMap::from([(reason, 5)]));
}

/// Each case is what the station says after a request, and what of it nobody can read.
#[test]
fn bytes_of_no_whole_message_are_said_to_be_unread() {
    let value = [30, 2, 0, 0, 0, 1, 7, 0];
    let answer = |control: u8| frames(1, &[&[control, 129, 0, 0][..], &value].concat());
    let cut = |bytes: Vec<u8>| bytes[..bytes.len() - 1].to_vec();
    let rest = answer(0xc1).len() as u64 - 1;
    let confirmed = [0x68, 14, 0, 0, 0, 0, 45, 1, 7, 0, 9, 0, 5, 0, 0, 1];
    let asked = [0x68, 14, 0, 0, 0, 0, 45, 1, 6, 0, 9, 0, 5, 0, 0, 1];
    let read = || frames(0, &[0xc1, 1, 60, 2, 6]);
    for (port, ask, told, reason, bytes) in [
        // The capture ends within the second message.
        (
            20000,
            read(),
            [answer(0xc1), cut(answer(0xc2))].concat(),
            "no_framed_message",
            rest,
        ),
        (
            2404,
            asked.to_vec(),
            [&confirmed[..], &confirmed[..9]].concat(),
            "no_framed_message",
            9,
        ),
        // An answer in parts, of which the last never comes. Its last byte says where.
        (
            20000,
            read(),
            [answer(0x81), answer(0x02)].concat(),
            "application_fragments_missing",
            1,
        ),
    ] {
        let found = bundles(port, &[(0, ask), (1, told)]);
        let all: Vec<_> = found.iter().map(unread).collect();
        let expected = BTreeMap::from([(reason.to_owned(), bytes)]);
        assert!(all.contains(&expected), "{port} {all:?}");
    }
}
