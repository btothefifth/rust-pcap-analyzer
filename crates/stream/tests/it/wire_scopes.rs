use pcap_evidence_core::{
    fragment::{FragmentOutcome, FragmentReassembler},
    provenance::{EvidenceBytes, PacketId},
    wire::{self, Checksum, ChecksumContext, ChecksumPolicy, Scope, Transport},
    Limits,
};
use pcap_evidence_stream::{
    analyze_reader, network, Event, EventKind, EventSink, EvidenceStatus, Registry, Result,
    StreamConfig,
};
use pcap_evidence_testkit::capture::Pcap;
use pcap_evidence_testkit::json;
use pcap_evidence_testkit::packet::{internet_checksum, ipv6_address, Ipv4, Ipv6, Udp};

fn scope() -> Scope {
    Scope {
        section: 4,
        interface: 9,
        link_interface: None,
        vlans: vec![],
        tunnel: Default::default(),
    }
}
fn id(frame: u64) -> PacketId {
    PacketId {
        capture: [1; 32],
        frame,
        record_offset: frame * 100,
    }
}
fn raw(bytes: &[u8], frame: u64) -> EvidenceBytes {
    EvidenceBytes::from_packet(bytes, id(frame), 0)
}
fn sll2(ether_type: u16, nic: u32, payload: &[u8]) -> Vec<u8> {
    let mut data = vec![0; 20];
    data[..2].copy_from_slice(&ether_type.to_be_bytes());
    data[4..8].copy_from_slice(&nic.to_be_bytes());
    data.extend_from_slice(payload);
    data
}
fn ipv4_udp() -> Vec<u8> {
    Ipv4::new([10, 0, 0, 1], [10, 0, 0, 2], 17).packet(&Udp::new(1, 2).datagram(&[]))
}
fn ipv6_routed_udp() -> Vec<u8> {
    // A type 2 routing header through ::3, then UDP ports 1 and 2 with no payload.
    let mut payload = vec![17, 2, 2, 1, 0, 0, 0, 0];
    payload.extend_from_slice(&ipv6_address("2001:db8::3"));
    // Independent sum with final destination ::3 is 0x5b9a.
    payload.extend_from_slice(&[0, 1, 0, 2, 0, 8, 0xa4, 0x65]);
    Ipv6 {
        hop_limit: 0,
        ..Ipv6::new(ipv6_address("2001:db8::1"), ipv6_address("2001:db8::2"), 43)
    }
    .packet(&payload)
}
fn ipv6_icmp(routed: bool) -> Vec<u8> {
    let mut ip = ipv6_routed_udp();
    ip[40] = 58;
    ip[64..72].copy_from_slice(&[128, 0, 0, 0, 0, 1, 0, 1]);
    let mut pseudo = ip[8..40].to_vec();
    pseudo.extend_from_slice(&8u32.to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(&ip[64..72]);
    let checksum = internet_checksum(&pseudo);
    ip[66..68].copy_from_slice(&checksum.to_be_bytes());
    if !routed {
        let message = ip[64..72].to_vec();
        ip.truncate(40);
        ip[6] = 58;
        ip[4..6].copy_from_slice(&8u16.to_be_bytes());
        ip.extend(message);
    }
    ip
}
fn capture(link: u32, packets: &[Vec<u8>]) -> Vec<u8> {
    Pcap::new(link)
        .packets(packets, |index| (1, index as u32))
        .bytes()
}
#[derive(Default)]
struct Collect(Vec<Event>);
impl EventSink for Collect {
    fn run_id(&self) -> &str {
        "wire-scopes"
    }
    fn emit(&mut self, event: &Event) -> Result<u64> {
        self.0.push(event.clone());
        Ok(self.0.len() as u64)
    }
}

#[test]
fn sll2_scope_survives_direct_and_mpls_decode_and_real_stream_keys() {
    let ip = ipv4_udp();
    for mpls in [false, true] {
        let mut payload = if mpls {
            0x00010140u32.to_be_bytes().to_vec()
        } else {
            vec![]
        };
        payload.extend_from_slice(&ip);
        let ty = if mpls { 0x8847 } else { 0x0800 };
        let first = sll2(ty, 2, &payload);
        let network::Decoded::Ip(decoded) = network::decode(276, &raw(&first, 1), scope()).unwrap()
        else {
            panic!("IP expected")
        };
        assert_eq!(decoded.scope.section, 4);
        assert_eq!(decoded.scope.interface, 9);
        assert_eq!(decoded.scope.link_interface, Some(2));
        assert_eq!(
            decoded.payload.spans()[0].packet_start,
            if mpls { 44 } else { 40 }
        );

        let packets = [first.clone(), sll2(ty, 3, &payload), first];
        let config = StreamConfig::default();
        let registry = Registry::builtins(&config).unwrap();
        let mut output = Collect::default();
        let summary = analyze_reader(
            capture(276, &packets).as_slice(),
            config,
            &registry,
            &mut output,
        )
        .unwrap();
        assert_eq!(summary.windows, 2);
        let starts: Vec<_> = output
            .0
            .iter()
            .filter(|event| event.kind() == EventKind::FlowStart)
            .collect();
        assert_eq!(starts.len(), 2);
        assert!(json::document(starts[0].data_json().encode()).any_member("link_interface", &2u64));
        assert!(json::document(starts[1].data_json().encode()).any_member("link_interface", &3u64));
    }
}

#[test]
fn normalization_retains_checksum_context_before_removing_fragmentable_extensions() {
    let full = ipv6_routed_udp();
    let fragment = |offset: u16, more: bool, payload: &[u8], frame| {
        let mut bytes = full[..40].to_vec();
        bytes[6] = 44;
        bytes[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        bytes.extend_from_slice(&[43, 0]);
        bytes.extend_from_slice(&(offset | u16::from(more)).to_be_bytes());
        bytes.extend_from_slice(&7u32.to_be_bytes());
        bytes.extend_from_slice(payload);
        wire::decode_packet(229, &bytes, id(frame), scope()).unwrap()
    };
    let mut fragments = FragmentReassembler::new(Limits::default()).unwrap();
    assert!(matches!(
        fragments
            .push(fragment(0, true, &full[40..56], 1), 1)
            .unwrap(),
        FragmentOutcome::Pending
    ));
    let FragmentOutcome::Complete(joined, _) = fragments
        .push(fragment(16, false, &full[56..], 2), 2)
        .unwrap()
    else {
        panic!("fragments must complete")
    };
    assert_eq!(joined.checksum_context, ChecksumContext::BaseAddresses);
    let normalized = network::normalize(joined).unwrap();
    assert_eq!(normalized.protocol, 17);
    assert_eq!(normalized.checksum_context, ChecksumContext::Unsupported);
    assert!(
        matches!(wire::decode_transport(&normalized, ChecksumPolicy::Observe).unwrap(), Transport::Udp(udp) if udp.checksum == Checksum::NotChecked)
    );
    assert_eq!(
        wire::decode_transport(&normalized, ChecksumPolicy::RequireValid)
            .unwrap_err()
            .field,
        "transport_checksum_operands"
    );
}

#[test]
fn stream_checksum_diagnostics_distinguish_unsupported_operands_from_invalid_bytes() {
    let bytes = capture(229, &[ipv6_routed_udp()]);
    let config = StreamConfig::default();
    let registry = Registry::builtins(&config).unwrap();
    let mut output = Collect::default();
    let summary = analyze_reader(bytes.as_slice(), config, &registry, &mut output).unwrap();
    assert_eq!(summary.windows, 1);
    assert!(output
        .0
        .iter()
        .any(|event| event.kind() == EventKind::Diagnostic
            && event.status == EvidenceStatus::Unsupported
            && event
                .data_json()
                .encode()
                .contains("unsupported_udp_checksum_operands")));
    assert!(!output.0.iter().any(|event| event
        .data_json()
        .encode()
        .contains("invalid_udp_checksum_observed")));

    let mut config = StreamConfig::default();
    config.base.checksum_policy = ChecksumPolicy::RequireValid;
    let registry = Registry::builtins(&config).unwrap();
    let mut output = Collect::default();
    let summary = analyze_reader(bytes.as_slice(), config, &registry, &mut output).unwrap();
    assert_eq!(summary.windows, 0);
    // A plain UDP datagram (no tunnel port) is refused by the transport stage,
    // as the snapshot does, not as an outer tunnel layer.
    assert!(output.0.iter().any(|event| {
        let data = event.data_json().encode();
        event.kind() == EventKind::Diagnostic
            && event.status == EvidenceStatus::Unsupported
            && data.contains("\"reason\":\"transport_rejected\"")
            && data.contains("transport_checksum_operands")
    }));
    assert!(!output
        .0
        .iter()
        .any(|event| event.data_json().encode().contains("outer_udp")));
}

#[test]
fn icmpv6_metadata_does_not_validate_unsupported_checksum_operands() {
    let plain = ipv6_icmp(false);
    let routed = ipv6_icmp(true);
    let decoded = wire::decode_packet(229, &routed, id(1), scope()).unwrap();
    assert_eq!(decoded.checksum_context, ChecksumContext::Unsupported);
    let (_, metadata) = network::transport_metadata(&decoded).unwrap().unwrap();
    assert!(json::document(metadata.encode()).any_member("checksum_valid", &json::Value::Null));
    let decoded = wire::decode_packet(229, &plain, id(2), scope()).unwrap();
    let (_, metadata) = network::transport_metadata(&decoded).unwrap().unwrap();
    assert!(json::document(metadata.encode()).any_member("checksum_valid", &true));

    let bytes = capture(229, &[plain, routed]);
    for strict in [false, true] {
        let mut config = StreamConfig::default();
        if strict {
            config.base.checksum_policy = ChecksumPolicy::RequireValid;
        }
        let registry = Registry::builtins(&config).unwrap();
        let mut output = Collect::default();
        analyze_reader(bytes.as_slice(), config, &registry, &mut output).unwrap();
        let metadata: Vec<_> = output
            .0
            .iter()
            .filter(|e| e.protocol.as_deref() == Some("icmpv6"))
            .collect();
        assert_eq!(metadata.len(), if strict { 1 } else { 2 });
        assert!(
            json::document(metadata[0].data_json().encode()).any_member("checksum_valid", &true)
        );
        assert_eq!(metadata[0].status, EvidenceStatus::Observed);
        if !strict {
            assert_eq!(metadata[1].status, EvidenceStatus::Unsupported);
        }
        // `DiagnosticKind::MetadataChecksumUnsupported`, or its refusal.
        let name = if strict {
            "transport_checksum_operands_rejected"
        } else {
            "unsupported_transport_checksum_operands"
        };
        assert!(output.0.iter().any(|e| e.kind() == EventKind::Diagnostic
            && e.data_json().encode().contains(name)
            && e.status
                == if strict {
                    EvidenceStatus::Rejected
                } else {
                    EvidenceStatus::Unsupported
                }));
    }
}
