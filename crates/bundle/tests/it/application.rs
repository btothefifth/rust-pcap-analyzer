//! The same synthetic Modbus exchange controls the endpoint, unit ID,
//! function and first contributing packet times independently.
use pcap_evidence_bundle::{capture, mapped_capture, model::Maps};
use pcap_evidence_testkit::{
    capture::PcapNg,
    json::{self, Value},
    modbus::adu,
    packet::{Ethernet, Ipv4, Tcp, ETHERTYPE_IPV4},
};

fn frame(reverse: bool, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let client = ([192, 0, 2, 1], 41000);
    let server = ([192, 0, 2, 2], 502);
    let ((src, sport), (dst, dport)) = if reverse {
        (server, client)
    } else {
        (client, server)
    };
    let segment = Tcp {
        sequence: seq,
        acknowledgment: ack,
        flags,
        ..Tcp::new(sport, dport)
    }
    .segment_ipv4(src, dst, payload);
    Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(src, dst, 6).packet(&segment))
}

fn handshake() -> PcapNg {
    PcapNg::new()
        .interface_with_resolution(1, 65535, 9)
        .packet(0, 1, &frame(false, 100, 0, 2, &[]))
        .packet(0, 2, &frame(true, 500, 101, 0x12, &[]))
        .packet(0, 3, &frame(false, 101, 501, 0x10, &[]))
}

fn exchange(request: Option<&[u8]>, response: Option<&[u8]>, response_ns: Option<u64>) -> Vec<u8> {
    let mut cap = handshake();
    let mut next = 101;
    if let Some(pdu) = request {
        let msg = adu(42, 1, pdu);
        cap = cap.packet(0, 10, &frame(false, next, 501, 0x18, &msg));
        next += msg.len() as u32;
    }
    if let Some(pdu) = response {
        let packet = frame(true, 501, next, 0x18, &adu(42, 1, pdu));
        cap = match response_ns {
            Some(ns) => cap.packet(0, ns, &packet),
            None => cap.simple_packet(packet.len() as u32, &packet),
        };
    }
    cap.bytes()
}

const READ: &[u8] = &[3, 0, 7, 0, 1];
const REPLY: &[u8] = &[3, 2, 0, 21];
const HOLDING: &str = r#"{"name":"setpoint","address":7,"type":"u16","swap_bytes_in_word":false,"scale_numerator":"1","scale_denominator":"1","offset_numerator":"0","offset_denominator":"1","unit":"kPa"}"#;
const INPUT: &str = r#"{"name":"temperature","address":7,"type":"i16","swap_bytes_in_word":false,"scale_numerator":"1","scale_denominator":"2","offset_numerator":"0","offset_denominator":"1","unit":"degC"}"#;
const FOREVER: &str = r#""all_time""#;

fn version(id: &str, validity: &str, holding: &str) -> String {
    format!(
        r#"{{
        "identifier":"valve", "version":"{id}",
        "server":{{"address":"192.0.2.2","port":502}}, "unit_id":1,
        "scope":{{"capture_point":"tap","interface":{{"section":0,"interface":0,"link_interface":null}},"vlans":[],"tunnel_path":[]}},
        "validity":{validity}, "holding":[{holding}], "input":[{INPUT}]
    }}"#
    )
}

fn maps(versions: &[String]) -> Maps {
    Maps::parse(&format!(
        r#"{{"schema":"pcap-evidence.register-model.v2","maps":[{}]}}"#,
        versions.join(",")
    ))
    .unwrap()
}

fn fixed() -> Maps {
    maps(&[version("v1", FOREVER, HOLDING)])
}

// Untimed data can produce a separate unpaired transaction for each side.
// Match the same transaction across the two runs without assuming row order.
fn apply(bytes: &[u8], maps: &Maps) -> Vec<Value> {
    let plain = capture(bytes, None, false)
        .unwrap()
        .into_iter()
        .map(|b| json::document(b.json().encode()))
        .collect::<Vec<_>>();
    let mapped = mapped_capture(bytes, None, false, maps, "tap").unwrap();
    assert_eq!(plain.len(), mapped.len());
    assert!(!mapped.is_empty());
    mapped
        .into_iter()
        .map(|b| {
            let doc = json::document(b.json().encode());
            let before = plain
                .iter()
                .find(|p| {
                    p.at("flow") == doc.at("flow") && p.at("transaction") == doc.at("transaction")
                })
                .unwrap();
            assert_eq!(before.at("fields"), doc.at("fields"));
            assert!(before.array_at("interpretations").is_empty());
            doc
        })
        .collect()
}

fn only<'a>(docs: &'a [Value], role: &str) -> &'a Value {
    let rows = docs
        .iter()
        .flat_map(|b| b.array_at("interpretations"))
        .filter(|r| r.str_at("role") == role)
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 1, "{role}: {rows:?}");
    rows[0]
}

#[test]
fn holding_and_input_reads_at_the_same_address_select_distinct_fields() {
    let maps = fixed();
    for (function, space, name, value, unit) in [
        (3, "holding", "setpoint", "21", "kPa"),
        (4, "input", "temperature", "21/2", "degC"),
    ] {
        let bytes = exchange(
            Some(&[function, 0, 7, 0, 1]),
            Some(&[function, 2, 0, 21]),
            Some(19),
        );
        let docs = apply(&bytes, &maps);
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].str_at("pairing.status"), "paired");
        let row = only(&docs, "response");
        assert_eq!(row.str_at("status"), "interpreted");
        assert_eq!(row.str_at("space"), space);
        assert_eq!(row.u64_at("address"), 7);
        assert_eq!(row.str_at("name"), name);
        assert_eq!(row.str_at("value"), value);
        assert_eq!(row.str_at("unit"), unit);
        assert_eq!(row.str_at("map_id"), "valve");
        assert_eq!(row.array_at("field_references").len(), 1);
    }
}

#[test]
fn partially_observed_scalars_on_both_edges_leave_the_inner_field_intact() {
    let wide = |name: &str, address: u16| {
        format!(
            r#"{{"name":"{name}","address":{address},"type":"u32","word_order":["0","1"],"swap_bytes_in_word":false,"scale_numerator":"1","scale_denominator":"1","offset_numerator":"0","offset_denominator":"1","unit":"count"}}"#
        )
    };
    let inner = HOLDING.replace(r#""address":7"#, r#""address":8"#);
    let fields = [wide("left", 6), inner, wide("right", 9)].join(",");
    let maps = maps(&[version("v1", FOREVER, &fields)]);
    let bytes = exchange(
        Some(&[3, 0, 7, 0, 3]),
        Some(&[3, 6, 0, 11, 0, 21, 0, 31]),
        Some(19),
    );
    let docs = apply(&bytes, &maps);
    let rows = docs
        .iter()
        .flat_map(|d| d.array_at("interpretations"))
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 3);
    for name in ["left", "right", "setpoint"] {
        let row = rows
            .iter()
            .find(|r| r.at("name").as_str() == Some(name))
            .unwrap();
        assert_eq!(row.array_at("field_references").len(), 1);
        if name == "setpoint" {
            assert_eq!(row.str_at("status"), "interpreted");
            assert_eq!(row.str_at("value"), "21");
        } else {
            assert_eq!(row.str_at("status"), "unavailable");
            assert_eq!(row.str_at("reason"), "model_field_not_fully_observed");
            assert!(row.at("value").is_null());
        }
    }
}

#[test]
fn inconsistent_or_missing_requests_and_untimed_responses_leave_reads_unaddressed() {
    let maps = fixed();
    for (request, ns, reason) in [
        (
            Some(&[3, 0, 7, 0, 2][..]),
            Some(19),
            "inconsistent_response",
        ),
        (None, Some(19), "request_not_observed"),
        (Some(READ), None, "ambiguous_stream_context"),
    ] {
        let bytes = exchange(request, Some(REPLY), ns);
        let docs = apply(&bytes, &maps);
        let doc = docs
            .iter()
            .find(|d| {
                d.array_at("fields")
                    .iter()
                    .any(|f| f.str_at("name") == "register_u16")
            })
            .unwrap();
        assert_eq!(doc.str_at("pairing.reason"), reason);
        let register = doc
            .array_at("fields")
            .iter()
            .find(|f| f.str_at("name") == "register_u16")
            .unwrap();
        assert_eq!(register.u64_at("value"), 21);
        assert!(register.at("address").is_null());
        let row = only(&docs, "response");
        assert_eq!(row.str_at("status"), "unavailable");
        assert_eq!(row.str_at("reason"), "address_not_established");
        assert!(row.at("address").is_null());
        assert!(row.at("value").is_null());
    }
}

const FIRST: &str = r#"{"start_unix_ns":"10","end_unix_ns":"20"}"#;
const NEXT: &str = r#"{"start_unix_ns":"20","end_unix_ns":"30"}"#;

#[test]
fn exact_response_boundary_distinguishes_a_gap_from_an_adjacent_version() {
    let first = version("v1", FIRST, HOLDING);
    let gap = maps(std::slice::from_ref(&first));
    let change = maps(&[version("v2", NEXT, HOLDING), first]);
    for (ns, models, failure) in [
        (19, &gap, None),
        (20, &gap, Some("map_time_mismatch")),
        (20, &change, Some("map_version_changed_within_transaction")),
    ] {
        let docs = apply(&exchange(Some(READ), Some(REPLY), Some(ns)), models);
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].str_at("pairing.status"), "paired");
        let row = only(&docs, "response");
        assert_eq!(row.dec_at("request_unix_ns"), 10);
        assert_eq!(row.dec_at("response_unix_ns"), ns);
        assert_eq!(row.str_at("version"), "v1");
        if let Some(reason) = failure {
            assert_eq!(row.str_at("status"), "unavailable");
            assert_eq!(row.str_at("reason"), reason);
            assert!(row.at("value").is_null());
            assert_eq!(
                row.at("response_version").as_str(),
                if reason == "map_time_mismatch" {
                    None
                } else {
                    Some("v2")
                }
            );
        } else {
            assert_eq!(row.str_at("status"), "interpreted");
            assert_eq!(row.str_at("value"), "21");
        }
    }
}

#[test]
fn single_register_write_uses_request_time_without_treating_echo_as_a_measurement() {
    let models = maps(&[version("v1", FIRST, HOLDING), version("v2", NEXT, HOLDING)]);
    let write = &[6, 0, 7, 0, 21][..];
    for echo in [None, Some(write)] {
        let docs = apply(&exchange(Some(write), echo, Some(20)), &models);
        let row = only(&docs, "request");
        assert_eq!(row.str_at("status"), "interpreted");
        assert_eq!(row.str_at("version"), "v1");
        assert_eq!(row.str_at("space"), "holding");
        assert_eq!(row.u64_at("address"), 7);
        assert_eq!(row.str_at("value"), "21");
        assert_eq!(row.dec_at("request_unix_ns"), 10);
        assert!(!docs
            .iter()
            .flat_map(|d| d.array_at("interpretations"))
            .any(|r| r.str_at("role") == "response" && r.str_at("status") == "interpreted"));
    }
}

#[test]
fn split_adus_use_first_contributing_frames_even_when_the_value_arrives_after_expiry() {
    let models = maps(&[version("v1", FIRST, HOLDING), version("v2", NEXT, HOLDING)]);
    let (req, resp) = (adu(42, 1, READ), adu(42, 1, REPLY));
    let next = 101 + req.len() as u32;
    // Only the MBAP header is in each first segment. All register bytes
    // arrive at 20 ns, when v2 is already in effect.
    let capture = handshake()
        .packet(0, 10, &frame(false, 101, 501, 0x18, &req[..7]))
        .packet(0, 11, &frame(false, 108, 501, 0x18, &req[7..]))
        .packet(0, 19, &frame(true, 501, next, 0x18, &resp[..7]))
        .packet(0, 20, &frame(true, 508, next, 0x18, &resp[7..]))
        .bytes();
    let docs = apply(&capture, &models);
    let row = only(&docs, "response");
    assert_eq!(row.dec_at("request_unix_ns"), 10);
    assert_eq!(row.dec_at("response_unix_ns"), 19);
    assert_eq!(row.str_at("version"), "v1");
    assert_eq!(row.str_at("status"), "interpreted");
    assert_eq!(row.str_at("value"), "21");
}

#[test]
fn a_partial_float_keeps_adjacent_scaled_values_but_a_quantity_mismatch_has_no_addresses() {
    let fields = r#"{"name":"speed","address":100,"type":"ieee754_binary32","word_order":["1","0"],"swap_bytes_in_word":false,"scale_numerator":"1","scale_denominator":"1","offset_numerator":"0","offset_denominator":"1","unit":"rpm"},
        {"name":"pressure","address":102,"type":"u16","swap_bytes_in_word":false,"scale_numerator":"1","scale_denominator":"100","offset_numerator":"0","offset_denominator":"1","unit":"kPa"},
        {"name":"temperature","address":103,"type":"i16","swap_bytes_in_word":false,"scale_numerator":"1","scale_denominator":"10","offset_numerator":"0","offset_denominator":"1","unit":"degC"}"#;
    let models = maps(&[version("v1", FOREVER, fields)]);
    let full = [3, 8, 0, 0, 0x3f, 0xc0, 0, 125, 0xff, 0xf1];
    let partial = [3, 6, 0x3f, 0xc0, 0, 125, 0xff, 0xf1];
    for (start, count, reply) in [
        (100, 4, &full[..]),
        (101, 3, &partial[..]),
        (101, 3, &full[..]),
    ] {
        let bytes = exchange(Some(&[3, 0, start, 0, count]), Some(reply), Some(19));
        let docs = apply(&bytes, &models);
        assert_eq!(docs.len(), 1);
        let doc = &docs[0];
        if reply[1] != count * 2 {
            assert_eq!(doc.str_at("pairing.reason"), "inconsistent_response");
            let row = only(&docs, "response");
            assert_eq!(row.str_at("reason"), "address_not_established");
            assert!(row.at("map_id").is_null());
            assert!(row.at("request_unix_ns").is_null());
            assert_eq!(row.array_at("field_references").len(), 4);
            assert!(doc
                .array_at("fields")
                .iter()
                .filter(|f| f.str_at("name") == "register_u16")
                .all(|f| f.at("address").is_null()));
            continue;
        }
        let rows = doc.array_at("interpretations");
        assert_eq!(rows.len(), 3);
        let find = |name: &str| rows.iter().find(|r| r.str_at("name") == name).unwrap();
        let float = find("speed");
        if start == 100 {
            assert_eq!(float.str_at("value"), "1.5");
            assert_eq!(float.str_at("raw_bits"), "3fc00000");
            assert_eq!(float.array_at("field_references").len(), 2);
        } else {
            assert_eq!(float.str_at("reason"), "model_field_not_fully_observed");
            assert!(float.at("value").is_null());
            assert_eq!(float.array_at("field_references").len(), 1);
        }
        assert_eq!(find("pressure").str_at("value"), "5/4");
        assert_eq!(find("temperature").str_at("value"), "-3/2");
        for r in rows {
            assert_eq!(r.str_at("version"), "v1");
            assert_eq!(r.str_at("map_sha256").len(), 64);
        }
    }
}
