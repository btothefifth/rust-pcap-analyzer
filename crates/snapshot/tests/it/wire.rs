use crate::common;
use common::*;
use pcap_evidence_core::capture::{CaptureIter, ParseMode};
use pcap_evidence_core::wire::{self, *};
use pcap_evidence_core::{ErrorCode, Limits};
use pcap_evidence_testkit::capture::Pcap;
use pcap_evidence_testkit::json;
use pcap_evidence_testkit::packet::{ipv6_address, Ipv6};
fn packet() -> Vec<u8> {
    let bytes = fixture("ethernet_udp_le_us.pcap");
    let parsed: Vec<_> = CaptureIter::new(&bytes, Limits::default(), ParseMode::Strict)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    parsed[1].packet().unwrap().1.to_vec()
}
#[test]
fn ethernet_ipv4_udp_checksum_and_payload() {
    let net = decode_packet(1, &packet(), id(1), scope()).unwrap();
    assert_eq!(net.ip_checksum, Checksum::Valid);
    let transport = decode_transport(&net, ChecksumPolicy::RequireValid).unwrap();
    match transport {
        Transport::Udp(u) => {
            assert_eq!(u.source.port, 12000);
            assert_eq!(u.destination.port, 12001);
            assert_eq!(u.payload.data(), b"evidence");
            assert_eq!(u.checksum, Checksum::Valid);
            assert_eq!(u.payload.spans()[0].packet_start, 42);
        }
        _ => panic!("UDP expected"),
    }
}
#[test]
fn vlan_and_double_vlan_shift_offsets_without_changing_payload() {
    let raw = packet();
    for tags in [vec![7u16], vec![7u16, 42]] {
        let mut tagged = raw[..12].to_vec();
        tagged.extend_from_slice(&0x8100u16.to_be_bytes());
        for (i, tag) in tags.iter().enumerate() {
            tagged.extend_from_slice(&tag.to_be_bytes());
            tagged.extend_from_slice(
                &(if i + 1 == tags.len() {
                    0x0800u16
                } else {
                    0x8100u16
                })
                .to_be_bytes(),
            );
        }
        tagged.extend_from_slice(&raw[14..]);
        let net = decode_packet(1, &tagged, id(1), scope()).unwrap();
        assert_eq!(net.scope.vlans, tags);
        assert!(
            matches!(decode_transport(&net, ChecksumPolicy::RequireValid).unwrap(), Transport::Udp(u) if u.payload.data() == b"evidence")
        );
    }
}
#[test]
fn sll_sll2_raw_and_loopback_use_their_own_header_sizes() {
    let original = packet();
    let ip = &original[14..];
    for link in [0, 101, 108, 113, 228, 276] {
        let mut data = match link {
            0 => 2u32.to_le_bytes().to_vec(),
            108 => 2u32.to_be_bytes().to_vec(),
            113 => {
                let mut h = vec![0; 16];
                h[14..16].copy_from_slice(&0x0800u16.to_be_bytes());
                h
            }
            276 => {
                let mut h = vec![0; 20];
                h[..2].copy_from_slice(&0x0800u16.to_be_bytes());
                h
            }
            _ => vec![],
        };
        data.extend_from_slice(ip);
        let net = decode_packet(link, &data, id(1), scope()).unwrap();
        assert!(
            matches!(decode_transport(&net, ChecksumPolicy::RequireValid).unwrap(), Transport::Udp(u) if u.payload.data() == b"evidence")
        );
    }
}
#[test]
fn invalid_checksum_can_be_observed_without_silent_packet_loss() {
    let mut data = packet();
    data[49] ^= 1;
    let net = decode_packet(1, &data, id(1), scope()).unwrap();
    assert!(
        matches!(decode_transport(&net, ChecksumPolicy::Observe).unwrap(), Transport::Udp(u) if u.checksum == Checksum::Invalid)
    );
    assert_eq!(
        decode_transport(&net, ChecksumPolicy::RequireValid)
            .unwrap_err()
            .code,
        ErrorCode::Checksum
    );
}
#[test]
fn original_length_never_authorizes_read_beyond_captured_bytes() {
    let data = packet();
    assert_eq!(
        decode_packet(1, &data[..40], id(1), scope())
            .unwrap_err()
            .code,
        ErrorCode::Truncated
    );
}
#[test]
fn ipv6_extension_length_is_checked_before_dereference() {
    let mut data = vec![0; 48];
    data[0] = 0x60;
    data[4..6].copy_from_slice(&8u16.to_be_bytes());
    data[6] = 0;
    data[40] = 17;
    data[41] = 255;
    assert_eq!(
        decode_packet(229, &data, id(1), scope()).unwrap_err().code,
        ErrorCode::Truncated
    );
}
#[test]
fn ipv6_atomic_fragment_not_queued_for_other_fragments() {
    let mut data = vec![0; 56];
    data[0] = 0x60;
    data[4..6].copy_from_slice(&16u16.to_be_bytes());
    data[6] = 44;
    data[40] = 17;
    data[44..48].copy_from_slice(&7u32.to_be_bytes());
    data[48..50].copy_from_slice(&1u16.to_be_bytes());
    data[50..52].copy_from_slice(&2u16.to_be_bytes());
    data[52..54].copy_from_slice(&8u16.to_be_bytes());
    let net = decode_packet(229, &data, id(1), scope()).unwrap();
    assert!(net.fragment.is_none());
    assert!(
        matches!(decode_transport(&net, ChecksumPolicy::Observe).unwrap(), Transport::Udp(u) if u.checksum == Checksum::Invalid)
    );
}
#[test]
fn ipv6_zero_checksum_is_not_ipv4_optional_checksum_semantics() {
    let mut data = packet();
    data[40..42].fill(0);
    let net = decode_packet(1, &data, id(1), scope()).unwrap();
    assert!(
        matches!(decode_transport(&net, ChecksumPolicy::RequireValid).unwrap(), Transport::Udp(u) if u.checksum == Checksum::NotPresent)
    );
}
#[test]
fn unknown_ether_type_is_typed_not_guessed_as_ip() {
    let mut data = packet();
    data[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    assert_eq!(
        decode_packet(1, &data, id(1), scope()).unwrap_err().code,
        ErrorCode::UnsupportedNetwork
    );
}

fn ipv6_udp(next: u8, extension: &[u8], checksum: u16) -> Vec<u8> {
    // UDP ports 1 and 2 with no payload; the caller chooses the checksum to test.
    let mut payload = extension.to_vec();
    payload.extend_from_slice(&[0, 1, 0, 2, 0, 8]);
    payload.extend_from_slice(&checksum.to_be_bytes());
    Ipv6 {
        hop_limit: 0,
        ..Ipv6::new(
            ipv6_address("2001:db8::1"),
            ipv6_address("2001:db8::2"),
            next,
        )
    }
    .packet(&payload)
}

fn type2_routing(next: u8) -> Vec<u8> {
    let mut extension = vec![next, 2, 2, 1, 0, 0, 0, 0];
    extension.extend_from_slice(&ipv6_address("2001:db8::3"));
    extension
}

fn assert_unchecked(datagram: &Datagram) {
    assert!(
        matches!(decode_transport(datagram, ChecksumPolicy::Observe).unwrap(), Transport::Udp(u) if u.checksum == Checksum::NotChecked)
    );
    let error = decode_transport(datagram, ChecksumPolicy::RequireValid).unwrap_err();
    assert_eq!(error.code, ErrorCode::UnsupportedNetwork);
    assert_eq!(error.field, "transport_checksum_operands");
}

#[test]
fn ipv6_routing_checksum_operands_are_unsupported_instead_of_invalid() {
    // RFC 8200 8.1 / RFC 6275 6.4.1. Independent one's-complement
    // arithmetic: src ::1 + final dst ::3 + pseudo-header + UDP = 0x5b9a.
    // Its complement is 0xa465; the in-flight base destination is ::2.
    let data = ipv6_udp(43, &type2_routing(17), 0xa465);
    assert_eq!(data.len(), 72);
    let net = decode_packet(229, &data, id(1), scope()).unwrap();
    assert_eq!(
        net.destination,
        "2001:db8::2".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(net.checksum_context, ChecksumContext::Unsupported);
    assert_unchecked(&net);

    let mut tcp = data[..64].to_vec();
    tcp[40] = 6;
    tcp[4..6].copy_from_slice(&44u16.to_be_bytes());
    let mut segment = vec![0; 20];
    segment[..4].copy_from_slice(&[0, 1, 0, 2]);
    segment[12] = 0x50;
    segment[13] = 2;
    // Independent sum with final destination ::3 is 0xab95.
    segment[16..18].copy_from_slice(&0x546au16.to_be_bytes());
    tcp.extend_from_slice(&segment);
    let tcp = decode_packet(229, &tcp, id(5), scope()).unwrap();
    assert!(
        matches!(decode_transport(&tcp, ChecksumPolicy::Observe).unwrap(), Transport::Tcp(t) if t.checksum == Checksum::NotChecked)
    );
    assert_eq!(
        decode_transport(&tcp, ChecksumPolicy::RequireValid)
            .unwrap_err()
            .code,
        ErrorCode::UnsupportedNetwork
    );

    // An IPv6 UDP checksum of zero remains definitively invalid, even when
    // the pseudo-header operands are otherwise unavailable.
    let zero = decode_packet(229, &ipv6_udp(43, &type2_routing(17), 0), id(6), scope()).unwrap();
    assert!(
        matches!(decode_transport(&zero, ChecksumPolicy::Observe).unwrap(), Transport::Udp(u) if u.checksum == Checksum::Invalid)
    );
    assert_eq!(
        decode_transport(&zero, ChecksumPolicy::RequireValid)
            .unwrap_err()
            .code,
        ErrorCode::Checksum
    );

    // Do not accidentally confer support by a coincidentally matching base
    // checksum, zero Segments Left, or another routing type.
    for ty in [0, 2, 4, 255] {
        let mut extension = type2_routing(17);
        extension[2] = ty;
        extension[3] = 0;
        assert_unchecked(
            &decode_packet(229, &ipv6_udp(43, &extension, 0xa466), id(2), scope()).unwrap(),
        );
    }

    // The closest supported path keeps real checksum validation.
    let plain = decode_packet(229, &ipv6_udp(17, &[], 0xa466), id(3), scope()).unwrap();
    assert_eq!(plain.checksum_context, ChecksumContext::BaseAddresses);
    assert!(
        matches!(decode_transport(&plain, ChecksumPolicy::RequireValid).unwrap(), Transport::Udp(u) if u.checksum == Checksum::Valid)
    );
    let mut damaged = ipv6_udp(17, &[], 0xa466);
    damaged[41] ^= 1;
    let damaged = decode_packet(229, &damaged, id(4), scope()).unwrap();
    assert!(
        matches!(decode_transport(&damaged, ChecksumPolicy::Observe).unwrap(), Transport::Udp(u) if u.checksum == Checksum::Invalid)
    );
}

#[test]
fn checksum_context_survives_fragment_reassembly_and_post_fragment_extensions() {
    use pcap_evidence_core::fragment::{FragmentOutcome, FragmentReassembler};
    // Put a routing header before the fragment header, then split the UDP
    // datagram at eight bytes. The second fragment retains the same context.
    let extension = type2_routing(44);
    let mut data = ipv6_udp(43, &extension, 0xa465);
    data.splice(64..64, [17, 0, 0, 1, 0, 0, 0, 7]);
    data[4..6].copy_from_slice(&40u16.to_be_bytes());
    let mut tail = data[..72].to_vec();
    tail.extend_from_slice(b"evidence");
    tail[66..68].copy_from_slice(&8u16.to_be_bytes());
    let mut fragments = FragmentReassembler::new(Limits::default()).unwrap();
    assert!(matches!(
        fragments
            .push(decode_packet(229, &tail, id(1), scope()).unwrap(), 1)
            .unwrap(),
        FragmentOutcome::Pending
    ));
    let first = decode_packet(229, &data, id(2), scope()).unwrap();
    let FragmentOutcome::Complete(joined, _) = fragments.push(first, 2).unwrap() else {
        panic!("fragments must join")
    };
    assert_eq!(joined.checksum_context, ChecksumContext::Unsupported);
    assert_unchecked(&joined);

    // Reach the transport decoder's extension scan after real fragment
    // reconstruction. This structural input is not a claim of valid extension
    // ordering: routing operand semantics stay unsupported at either scan.
    let full = ipv6_udp(43, &type2_routing(17), 0xa465);
    let fragment = |offset: u16, more: bool, payload: &[u8], frame| {
        let mut raw = full[..40].to_vec();
        raw[6] = 44;
        raw[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        raw.extend_from_slice(&[43, 0]);
        raw.extend_from_slice(&(offset | u16::from(more)).to_be_bytes());
        raw.extend_from_slice(&8u32.to_be_bytes());
        raw.extend_from_slice(payload);
        decode_packet(229, &raw, id(frame), scope()).unwrap()
    };
    let mut fragments = FragmentReassembler::new(Limits::default()).unwrap();
    assert!(matches!(
        fragments
            .push(fragment(0, true, &full[40..56], 3), 3)
            .unwrap(),
        FragmentOutcome::Pending
    ));
    let FragmentOutcome::Complete(joined, _) = fragments
        .push(fragment(16, false, &full[56..], 4), 4)
        .unwrap()
    else {
        panic!("post-fragment extensions must join")
    };
    assert_eq!(joined.checksum_context, ChecksumContext::BaseAddresses);
    assert_unchecked(&joined);
}

#[test]
fn checksum_affected_home_address_and_source_route_options_remain_unchecked() {
    // RFC 6275 6.3 alignment: PadN ends at offset six; Home Address TLV
    // then consumes 18 bytes. UDP checksum uses home source ::3 (0xa464).
    let mut options = vec![17, 2, 1, 2, 0, 0, 0xc9, 16];
    options.extend_from_slice(
        &"2001:db8::3"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    assert_unchecked(&decode_packet(229, &ipv6_udp(60, &options, 0xa464), id(1), scope()).unwrap());
    let padding = [17, 0, 1, 4, 0, 0, 0, 0];
    let net = decode_packet(229, &ipv6_udp(60, &padding, 0xa466), id(2), scope()).unwrap();
    assert!(
        matches!(decode_transport(&net, ChecksumPolicy::RequireValid).unwrap(), Transport::Udp(u) if u.checksum == Checksum::Valid)
    );
    let malformed = [17, 0, 1, 5, 0, 0, 0, 0];
    assert_eq!(
        decode_packet(229, &ipv6_udp(60, &malformed, 0xa466), id(3), scope())
            .unwrap_err()
            .code,
        ErrorCode::Truncated
    );

    for ty in [131, 137] {
        let mut ip = packet()[14..].to_vec();
        ip.splice(20..20, [ty, 7, 4, 10, 0, 0, 3, 0]);
        ip[0] = 0x47;
        let total = ip.len() as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip[10..12].fill(0);
        let checksum = internet_checksum(&ip[..28]);
        ip[10..12].copy_from_slice(&checksum.to_be_bytes());
        assert_unchecked(&decode_packet(228, &ip, id(4), scope()).unwrap());
    }
}

fn sll2(ip: &[u8], interface: u32) -> Vec<u8> {
    let mut data = vec![0; 20];
    data[..2].copy_from_slice(&0x0800u16.to_be_bytes());
    data[4..8].copy_from_slice(&interface.to_be_bytes());
    data.extend_from_slice(ip);
    data
}

#[test]
fn sll2_interfaces_partition_real_fragment_reassembly_and_preserve_container_scope() {
    use pcap_evidence_core::fragment::{FragmentOutcome, FragmentReassembler};
    let mut first = packet()[14..42].to_vec();
    first[2..4].copy_from_slice(&28u16.to_be_bytes());
    first[4..6].copy_from_slice(&7u16.to_be_bytes());
    first[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    let mut last = first[..20].to_vec();
    last.extend_from_slice(b"evidence");
    last[6..8].copy_from_slice(&1u16.to_be_bytes());
    let mut fragments = FragmentReassembler::new(Limits::default()).unwrap();
    let mut container = scope();
    container.section = 4;
    container.interface = 9;
    let decode = |ip: &[u8], nic, frame| {
        decode_packet(276, &sll2(ip, nic), id(frame), container.clone()).unwrap()
    };
    assert!(matches!(
        fragments.push(decode(&first, 2, 1), 1).unwrap(),
        FragmentOutcome::Pending
    ));
    assert!(matches!(
        fragments.push(decode(&last, 3, 2), 2).unwrap(),
        FragmentOutcome::Pending
    ));
    let FragmentOutcome::Complete(joined, packets) =
        fragments.push(decode(&last, 2, 3), 3).unwrap()
    else {
        panic!("same NIC must complete")
    };
    assert_eq!(joined.scope.section, 4);
    assert_eq!(joined.scope.interface, 9);
    assert_eq!(joined.scope.link_interface, Some(2));
    assert_eq!(packets, vec![id(1), id(3)]);
    assert_eq!(&joined.payload.data()[8..], b"evidence");
    let FragmentOutcome::Complete(joined, packets) =
        fragments.push(decode(&first, 3, 4), 4).unwrap()
    else {
        panic!("second NIC must complete independently")
    };
    assert_eq!(joined.scope.link_interface, Some(3));
    assert_eq!(packets, vec![id(2), id(4)]);
    assert!(fragments.finish().is_empty());

    let mut other_container = container.clone();
    other_container.interface = 2;
    let a = decode_packet(276, &sll2(&first, 3), id(5), other_container).unwrap();
    let mut other_container = container;
    other_container.interface = 3;
    let b = decode_packet(276, &sll2(&last, 2), id(6), other_container).unwrap();
    assert_ne!(a.scope, b.scope);
    let mut fragments = FragmentReassembler::new(Limits::default()).unwrap();
    assert!(matches!(
        fragments.push(a, 5).unwrap(),
        FragmentOutcome::Pending
    ));
    assert!(matches!(
        fragments.push(b, 6).unwrap(),
        FragmentOutcome::Pending
    ));
    assert_eq!(fragments.finish().len(), 2);
}

#[test]
fn sll2_interfaces_partition_actual_tcp_generations() {
    use pcap_evidence_core::tcp::{OverlapPolicy, TcpTracker};
    let mut ip = packet()[14..34].to_vec();
    ip[2..4].copy_from_slice(&40u16.to_be_bytes());
    ip[9] = 6;
    let mut tcp = vec![0; 20];
    tcp[..4].copy_from_slice(&[0, 1, 0, 2]);
    tcp[4..8].copy_from_slice(&100u32.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 2;
    ip.extend_from_slice(&tcp);
    let mut tracker = TcpTracker::new(Limits::default(), 1_000_000).unwrap();
    for (frame, nic) in [(1, 2), (2, 3), (3, 2)] {
        let net = decode_packet(276, &sll2(&ip, nic), id(frame), scope()).unwrap();
        let Transport::Tcp(segment) = decode_transport(&net, ChecksumPolicy::Observe).unwrap()
        else {
            panic!("TCP expected")
        };
        tracker.ingest(net.scope, id(frame), None, segment).unwrap();
    }
    let flows = tracker.finish(OverlapPolicy::RejectConflict).unwrap();
    assert_eq!(flows.len(), 2);
    assert_eq!(flows[0].key.scope.link_interface, Some(2));
    assert_eq!(flows[0].packets, vec![id(1), id(3)]);
    assert_eq!(flows[1].key.scope.link_interface, Some(3));
    assert_eq!(flows[1].packets, vec![id(2)]);

    // The real capture engine and report retain the same namespace split.
    let capture = capture_packets(276, &[sll2(&ip, 2), sll2(&ip, 3), sll2(&ip, 2)]);
    let analysis =
        pcap_evidence::engine::analyze(&capture, pcap_evidence::engine::Config::default()).unwrap();
    assert_eq!(analysis.flows().len(), 2);
    let report = json::document(pcap_evidence::report::analysis(&analysis, false).encode());
    assert!(report.any_member("link_interface", &2u64));
    assert!(report.any_member("link_interface", &3u64));
}

fn capture_packets(link: u32, packets: &[Vec<u8>]) -> Vec<u8> {
    Pcap::new(link)
        .packets(packets, |index| (1, index as u32))
        .bytes()
}

#[test]
fn real_engine_reports_unsupported_checksum_operands_without_false_invalid_warning() {
    use pcap_evidence::engine::{analyze, Config, Disposition};
    let capture = capture_packets(229, &[ipv6_udp(43, &type2_routing(17), 0xa465)]);
    let observed = analyze(&capture, Config::default()).unwrap();
    assert!(matches!(observed.packets[0].disposition, Disposition::Udp));
    assert_eq!(
        observed.packets[0].warnings,
        vec!["unsupported_udp_checksum_operands"]
    );
    let strict = analyze(
        &capture,
        Config {
            checksum_policy: ChecksumPolicy::RequireValid,
            ..Config::default()
        },
    )
    .unwrap();
    assert!(
        matches!(&strict.packets[0].disposition, Disposition::Rejected { reason: "transport_rejected", error: Some(error) } if error.code.as_str() == "unsupported_network" && error.field == "transport_checksum_operands")
    );
}

#[test]
fn ipv6_empty_no_next_header_with_link_padding_is_not_jumbo() {
    let mut packet = vec![0; 60];
    packet[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    packet[14] = 0x60;
    packet[20] = 59; // IPv6 No Next Header; 6 bytes L2 padding.
    let decoded = wire::decode_packet(1, &packet, id(1), scope()).unwrap();
    assert!(decoded.payload.is_empty());
    assert_eq!(decoded.protocol, 59);
}

fn tunnel_config() -> pcap_evidence::engine::Config {
    pcap_evidence::engine::Config {
        tunnels: Some(pcap_evidence::engine::Tunnels::default()),
        ..Default::default()
    }
}

#[test]
fn tunnel_decoding_is_configured_and_reports_tunnelled_tcp_flows() {
    use pcap_evidence::engine::{analyze, Disposition};
    let bytes = fixture("ipv6_gre_fragment.pcap");
    // Direct decoding (`--tunnel-depth 0`): GRE is an unsupported transport;
    // no flow is tunnelled.
    let direct = analyze(
        &bytes,
        pcap_evidence::engine::Config {
            tunnels: None,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(direct
        .flows()
        .iter()
        .all(|flow| flow.key.scope.tunnel.v1_labels().is_empty()));
    assert!(direct.packets.iter().all(|p| p.tunnel_path.is_empty()));
    // Tunnel decoding is the default.
    assert_eq!(
        pcap_evidence::engine::Config::default().tunnels,
        tunnel_config().tunnels
    );
    let layered = analyze(&bytes, Default::default()).unwrap();
    let tunnelled = layered
        .flows()
        .iter()
        .filter(|flow| flow.key.scope.tunnel.v1_labels().len() == 1)
        .count();
    assert!(tunnelled > 0);
    assert_eq!(layered.flows().len(), direct.flows().len() + tunnelled);
    assert!(layered.packets.iter().any(|p| {
        matches!(p.disposition, Disposition::Tcp { .. })
            && p.tunnel_path.len() == 1
            && p.tunnel_path[0].starts_with("gre:")
    }));
    let report = pcap_evidence::report::analysis(&layered, false).encode();
    assert!(report.contains("\"tunnels\":{\"max_depth\":\"4\",\"max_contexts\":\"32\"}"));
    assert!(report.contains("\"tunnel_path\":[\"gre:"));
    let direct_report = pcap_evidence::report::analysis(&direct, false).encode();
    assert!(!direct_report.contains("tunnel"));
}

#[test]
fn an_untunnelled_capture_keeps_its_whole_fragment_budget_with_tunnels_on() {
    use pcap_evidence::engine::analyze;
    use pcap_evidence_testkit::packet::Ipv4;
    // Forty first fragments of distinct UDP datagrams, none completed: forty
    // concurrent fragment sets, more than the 1024/32 a tunnel context gets.
    let packets: Vec<Vec<u8>> = (0..40u16)
        .map(|id| {
            Ipv4 {
                identification: id,
                flags_and_offset: 0x2000,
                ..Ipv4::new([10, 0, 0, 1], [10, 0, 0, 2], 17)
            }
            .packet(&[0; 16])
        })
        .collect();
    let bytes = Pcap::new(101)
        .packets(&packets, |index| (1, index as u32))
        .bytes();
    let tunnels = pcap_evidence::engine::Config::default().tunnels.unwrap();
    assert!(packets.len() > Limits::default().max_fragment_sets / tunnels.max_contexts);
    let analysis = analyze(&bytes, Default::default()).unwrap();
    assert_eq!(analysis.packets.len(), packets.len());
    // The untunnelled context's limit is the configured one, exactly as under
    // direct decoding: forty sets fit a limit of forty and not of thirty-nine,
    // whose tunnel share would be one.
    for (sets, fits) in [(40, true), (39, false)] {
        for tunnels in [Some(tunnels), None] {
            let config = pcap_evidence::engine::Config {
                limits: Limits {
                    max_fragment_sets: sets,
                    ..Limits::default()
                },
                tunnels,
                ..Default::default()
            };
            match analyze(&bytes, config) {
                Ok(_) => assert!(fits, "{sets} sets with {tunnels:?}"),
                Err(error) => {
                    assert!(!fits, "{sets} sets with {tunnels:?}: {error:?}");
                    assert_eq!(error.field, "fragment_sets");
                }
            }
        }
    }
}

#[test]
fn tunnel_options_are_bounded_like_the_stream_engine() {
    for (max_depth, max_contexts, valid) in [
        (4, 32, true),
        (0, 32, false),
        (17, 32, false),
        (4, 0, false),
        (4, 257, false),
    ] {
        let config = pcap_evidence::engine::Config {
            tunnels: Some(pcap_evidence::engine::Tunnels {
                max_depth,
                max_contexts,
            }),
            ..Default::default()
        };
        assert_eq!(
            config.validate().is_ok(),
            valid,
            "{max_depth} {max_contexts}"
        );
    }
}

#[test]
fn a_rejected_udp_tunnel_candidate_stays_on_the_delivered_packet() {
    use pcap_evidence::engine::{analyze, Disposition};
    use pcap_evidence_testkit::packet::{Ethernet, Ipv4, Udp};
    // UDP to the VXLAN port whose VXLAN flags are not 0x08: the candidate is
    // rejected and the datagram is still delivered as UDP.
    let (source, destination) = ([10, 0, 0, 1], [10, 0, 0, 2]);
    let udp = Udp::new(40000, 4789).datagram_ipv4(source, destination, &[0; 16]);
    let frame = Ethernet::new(0x0800).frame(&Ipv4::new(source, destination, 17).packet(&udp));
    let capture = capture_packets(1, &[frame]);
    let direct = analyze(&capture, Default::default()).unwrap();
    assert!(matches!(direct.packets[0].disposition, Disposition::Udp));
    assert!(direct.packets[0].warnings.is_empty());
    let layered = analyze(&capture, tunnel_config()).unwrap();
    let packet = &layered.packets[0];
    assert!(matches!(packet.disposition, Disposition::Udp), "{packet:?}");
    assert!(packet.warnings.is_empty(), "{packet:?}");
    let rejection = packet
        .tunnel_rejection
        .as_ref()
        .expect("the rejected candidate");
    assert!(rejection.field.contains("vxlan"), "{packet:?}");
}

#[test]
fn a_clean_supported_metadata_packet_is_not_a_diagnostic() {
    use pcap_evidence::engine::{analyze, Disposition};
    use pcap_evidence_testkit::packet::{internet_checksum, Ethernet, Ipv4};
    let (source, destination) = ([10, 0, 0, 1], [10, 0, 0, 2]);
    // An ICMP echo request with a valid checksum.
    let mut icmp = vec![8, 0, 0, 0, 0, 1, 0, 1, b'p', b'i', b'n', b'g'];
    let checksum = internet_checksum(&icmp);
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    let frame = Ethernet::new(0x0800).frame(&Ipv4::new(source, destination, 1).packet(&icmp));
    let analysis = analyze(&capture_packets(1, &[frame]), tunnel_config()).unwrap();
    let packet = &analysis.packets[0];
    assert!(
        matches!(
            packet.disposition,
            Disposition::Metadata {
                supported: true,
                ..
            }
        ),
        "{packet:?}"
    );
    assert!(packet.warnings.is_empty(), "{packet:?}");
    assert!(!analysis.has_diagnostics());
}

/// Each tunnel context gets an equal share of the fragment sets; a share
/// below one would let the contexts together exceed the configured cap.
#[test]
fn fewer_fragment_sets_than_tunnel_contexts_is_refused() {
    let mut config = tunnel_config();
    config.limits.max_fragment_sets = config.tunnels.as_ref().unwrap().max_contexts - 1;
    let error = config.validate().unwrap_err();
    assert_eq!(error.code, pcap_evidence_core::ErrorCode::Usage);
    config.limits.max_fragment_sets += 1;
    config.validate().unwrap();
}

/// Each tunnel context also gets an equal share of the retained fragment
/// payload; a share of zero bytes would refuse every tunnelled fragment.
#[test]
fn less_retained_payload_than_tunnel_contexts_is_refused() {
    let mut config = tunnel_config();
    config.limits.max_retained_payload = config.tunnels.as_ref().unwrap().max_contexts - 1;
    let error = config.validate().unwrap_err();
    assert_eq!(error.code, pcap_evidence_core::ErrorCode::Usage);
    assert_eq!(error.field, "tunnels");
    config.limits.max_retained_payload += 1;
    config.validate().unwrap();
}
