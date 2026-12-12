use super::MAX_OPTIONS;
use crate::{
    layers::transport_metadata,
    provenance::PacketId,
    wire::{self, ChecksumContext, Datagram, Scope},
};
use pcap_evidence_testkit::{
    json::{document, Value},
    packet::{ipv6_address, Ipv6},
};

fn datagram(bytes: &[u8]) -> Datagram {
    let ip = Ipv6::new(ipv6_address("2001:db8::1"), ipv6_address("2001:db8::2"), 58);
    let id = PacketId {
        capture: [1; 32],
        frame: 1,
        record_offset: 24,
    };
    let scope = Scope {
        section: 0,
        interface: 0,
        link_interface: None,
        vlans: vec![],
        tunnel: Default::default(),
    };
    wire::decode_packet(229, &ip.packet(bytes), id, scope).unwrap()
}

fn metadata(d: &Datagram) -> Value {
    let (name, data) = transport_metadata(d).unwrap().unwrap();
    assert_eq!(name, "icmpv6");
    document(data.encode())
}

fn body(bytes: &[u8]) -> Value {
    metadata(&datagram(bytes)).at("neighbor_discovery").clone()
}

#[test]
fn router_advertisement_ranges_timers_and_ordered_options() {
    let mut b = vec![
        134, 0, 0, 0, 64, 0x80, 7, 8, 0, 0, 0x75, 0x30, 0, 0, 3, 0xe8,
    ];
    b.extend([5, 1, 0, 0, 0, 0, 5, 0xdc]);
    b.extend([250, 1, 1, 2, 3, 4, 5, 6]);
    b.extend([250, 1, 6, 5, 4, 3, 2, 1]);
    let nd = body(&b);
    assert_eq!(nd.str_at("kind"), "router_advertisement");
    assert_eq!(nd.str_at("status"), "framed");
    assert_eq!(nd.u64_at("current_hop_limit"), 64);
    assert!(nd.bool_at("managed"));
    assert!(!nd.bool_at("other_configuration"));
    assert_eq!(nd.u64_at("router_lifetime_seconds"), 1800);
    assert_eq!(nd.u64_at("reachable_time_ms"), 30000);
    assert_eq!(nd.u64_at("retrans_timer_ms"), 1000);
    assert_eq!(nd.str_at("field_ranges[3].name"), "router_lifetime_seconds");
    assert_eq!(nd.dec_at("field_ranges[3].start"), 6);
    assert_eq!(nd.dec_at("field_ranges[3].end"), 8);
    assert_eq!(nd.u64_at("options[0].mtu"), 1500);
    assert_eq!(nd.dec_at("options[0].offset"), 16);
    assert_eq!(nd.u64_at("options[0].length_bytes"), 8);
    assert_eq!(nd.u64_at("options[1].type"), 250);
    assert_eq!(nd.dec_at("options[2].offset"), 32);
    assert!(!nd.has("options[2].mtu"));
}

#[test]
fn target_destination_and_advertisement_flags_have_distinct_ranges() {
    let mut b = vec![135, 0, 0, 0, 0, 0, 0, 0];
    b.extend(ipv6_address("2001:db8::15"));
    let nd = body(&b);
    assert_eq!(nd.str_at("target_address"), "2001:db8::15");
    assert!(!nd.has("router"));
    b[0] = 136;
    b[4] = 0xa0;
    let nd = body(&b);
    assert!(nd.bool_at("router"));
    assert!(!nd.bool_at("solicited"));
    assert!(nd.bool_at("override"));
    assert_eq!(nd.str_at("target_address"), "2001:db8::15");
    b[0] = 137;
    b[4] = 0;
    b.extend(ipv6_address("2001:db8::16"));
    let nd = body(&b);
    assert_eq!(nd.str_at("destination_address"), "2001:db8::16");
    assert_eq!(nd.dec_at("field_ranges[0].start"), 8);
    assert_eq!(nd.dec_at("field_ranges[0].end"), 24);
    assert_eq!(nd.dec_at("field_ranges[1].start"), 24);
    assert_eq!(nd.dec_at("field_ranges[1].end"), 40);
}

#[test]
fn reject_short_headers_bad_code_and_incomplete_extent() {
    for (kind, size) in [(133, 8), (134, 16), (135, 24), (136, 24), (137, 40)] {
        let mut b = vec![0; size];
        b[0] = kind;
        for n in 4..size {
            assert_eq!(body(&b[..n]).str_at("status"), "short_header");
        }
        assert_eq!(body(&b).str_at("status"), "framed");
        b[1] = 1;
        assert_eq!(body(&b).str_at("status"), "unsupported_code");
    }
    let mut d = datagram(&[133, 0, 0, 0, 0, 0, 0, 0]);
    d.declared_payload_len += 8;
    assert_eq!(
        metadata(&d).str_at("neighbor_discovery.status"),
        "incomplete_datagram"
    );
}

#[test]
fn malformed_or_over_budget_options_never_publish_a_partial_list() {
    let mut b = vec![134; 16];
    b[1] = 0;
    b.extend([1, 1, 0, 0, 0, 0, 0, 0]);
    let mut prefix = vec![0; 32];
    prefix[..3].copy_from_slice(&[3, 4, 129]);
    for (tail, status) in [
        (vec![1], "short_option"),
        (vec![2, 2, 0, 0, 0, 0, 0, 0], "short_option"),
        (vec![255, 0], "invalid_option_length"),
        (vec![3, 1, 0, 0, 0, 0, 0, 0], "invalid_option_length"),
        (
            vec![5, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "invalid_option_length",
        ),
        (prefix, "invalid_prefix_length"),
    ] {
        let nd = body(&[b.as_slice(), &tail].concat());
        assert_eq!(nd.str_at("status"), status);
        assert!(!nd.has("options"));
        assert!(!nd.has("current_hop_limit"));
    }
    let option = [250, 1, 0, 0, 0, 0, 0, 0];
    b.extend(option.repeat(MAX_OPTIONS - 1));
    assert_eq!(body(&b).array_at("options").len(), MAX_OPTIONS);
    b.extend(option);
    let nd = body(&b);
    assert_eq!(nd.str_at("status"), "option_limit");
    assert!(!nd.has("options"));
}

#[test]
fn checksum_verdict_and_unrelated_icmp_stay_separate() {
    let mut d = datagram(&[133, 0, 0, 0, 0, 0, 0, 0]);
    assert!(!metadata(&d).bool_at("checksum_valid"));
    d.checksum_context = ChecksumContext::Unsupported;
    let m = metadata(&d);
    assert!(m.at("checksum_valid").is_null());
    assert_eq!(m.str_at("neighbor_discovery.kind"), "router_solicitation");
    d.protocol = 1;
    let (name, m) = transport_metadata(&d).unwrap().unwrap();
    assert_eq!(name, "icmp");
    assert!(!document(m.encode()).has("neighbor_discovery"));
    let echo = metadata(&datagram(&[128, 0, 0, 0, 0, 1, 0, 2]));
    assert_eq!(echo.u64_at("echo.sequence"), 2);
    assert!(!echo.has("neighbor_discovery"));
}

#[test]
fn transport_keys_and_checksum_do_not_require_discovery_projection() {
    let d = datagram(&[133, 0, 0, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0, 0, 5, 220]);
    let (protocol, summary) = crate::layers::read_transport_metadata(&d, false)
        .unwrap()
        .unwrap();
    assert_eq!(protocol, "icmpv6");
    let (_, detailed) = transport_metadata(&d).unwrap().unwrap();
    let crate::json::Json::Object(mut fields) = detailed else {
        panic!("metadata object")
    };
    assert_eq!(fields.pop().unwrap().0, "neighbor_discovery");
    assert_eq!(summary, crate::json::Json::Object(fields));
}
