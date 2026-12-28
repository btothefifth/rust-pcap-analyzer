use super::*;
use pcap_evidence_index::range::{MetadataEntry, MetadataKind, PacketEntry};
use pcap_evidence_testkit::packet::{ipv6_address, Ethernet, Ipv4, Ipv6, Udp, ETHERTYPE_IPV4};

const LOGICAL: Place = Place {
    section: 0,
    interface: 12,
    line: None,
};
const A: [u8; 4] = [192, 0, 2, 1];
const B: [u8; 4] = [192, 0, 2, 2];
const ROW: &str = r#"{"protocol":6,"scope":{"section":0,"interface":12,"link_interface":null,"vlans":[42],"tunnel_path":[]},"initiator":{"address":"192.0.2.1"},"responder":{"address":"192.0.2.2"}}"#;

fn packet(link_type: u32, data: Vec<u8>) -> Packet {
    Packet {
        member: 2,
        entry: PacketEntry {
            frame: 5,
            record_offset: 96,
            record_length: 32 + data.len() as u32,
            data_offset: 28,
            block: 1,
            timestamp: false,
            record_sha256: [0; 32],
        },
        interface: MetadataEntry {
            kind: MetadataKind::Interface,
            record_offset: 28,
            record_length: 20,
            record_sha256: [0; 32],
            section: 3,
            interface: 1,
            link_type,
            snaplen: 65535,
            resolution: None,
            offset_seconds: 0,
        },
        time: None,
        original_len: data.len() as u32,
        data,
    }
}

fn ethernet(ip: &[u8]) -> Packet {
    packet(1, Ethernet::new(ETHERTYPE_IPV4).vlan(42).frame(ip))
}

#[test]
fn logical_scope_is_independent_of_transport_and_endpoints() {
    let key = scope_key(ROW).unwrap();
    assert_eq!(
        key,
        r#"{"section":0,"interface":12,"link_interface":null,"vlans":[42],"tunnel_path":[]}"#
    );
    let other = ROW
        .replace("192.0.2.1", "203.0.113.7")
        .replace(":6,", ":17,");
    assert_eq!(key, scope_key(&other).unwrap());
    assert_ne!(key, scope_key(&ROW.replace("[42]", "[41]")).unwrap());
}

#[test]
fn a_noninitial_fragment_matches_either_direction_without_ports() {
    let p = ethernet(&Ipv4::new(B, A, 6).fragment(8, false).packet(&[0; 8]));
    assert!(applies(&p, &LOGICAL, ROW).unwrap());
    assert!(!applies(&p, &Place::on((3, 1)), ROW).unwrap());
    assert!(!applies(&p, &Place::on((1, 12)), ROW).unwrap());
    for other in [
        ROW.replace("[42]", "[41]"),
        ROW.replace("[42]", "[42,7]"),
        ROW.replace("192.0.2.1", "192.0.2.3"),
        ROW.replace(":6,", ":17,"),
    ] {
        assert!(!applies(&p, &LOGICAL, &other).unwrap());
    }
    let unknown = packet(1, vec![0; 4]);
    assert!(applies(&unknown, &LOGICAL, ROW).unwrap());
    assert!(!applies(&unknown, &Place::on((0, 13)), ROW).unwrap());
}

#[test]
fn sll2_interface_is_distinct_from_the_logical_interface() {
    let mut raw = vec![0u8; 20];
    raw[..2].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    raw[4..8].copy_from_slice(&7u32.to_be_bytes());
    raw.extend(Ipv4::new(A, B, 6).fragment(8, false).packet(&[0; 8]));
    let p = packet(276, raw);
    let row = ROW.replace("[42]", "[]").replace("null", "7");
    assert!(applies(&p, &LOGICAL, &row).unwrap());
    assert!(!applies(&p, &LOGICAL, &row.replace(":7,", ":8,")).unwrap());
}

#[test]
fn an_outer_fragment_can_rule_out_a_tunnel_before_the_inner_header_is_available() {
    let row = ROW.replace("[]", r#"["gre:Some(7)@198.51.100.1,198.51.100.2"]"#);
    let outer = Ipv4::new([198, 51, 100, 2], [198, 51, 100, 1], 47);
    let gre = [0x20, 0, 8, 0, 0, 0, 0, 7];
    let tail = ethernet(&outer.clone().fragment(16, false).packet(&gre));
    assert!(applies(&tail, &LOGICAL, &row).unwrap());
    assert!(applies(&tail, &LOGICAL, &row.replace("Some(7)", "None")).unwrap());
    assert!(!applies(&tail, &LOGICAL, &row.replace("100.1", "100.3")).unwrap());
    assert!(!applies(&tail, &LOGICAL, &row.replace("gre:Some(7)", "vxlan:7")).unwrap());
    let head = ethernet(&outer.clone().fragment(0, true).packet(&gre));
    assert!(applies(&head, &LOGICAL, &row).unwrap());
    assert!(!applies(&head, &LOGICAL, &row.replace("Some(7)", "Some(8)")).unwrap());

    // There is enough prefix to see both IP addresses but no full transport header.
    let mut payload = gre.to_vec();
    payload.extend(Ipv4::new(A, B, 6).header(40));
    payload.extend([0; 4]);
    let partial = ethernet(&outer.fragment(0, true).packet(&payload));
    assert!(applies(&partial, &LOGICAL, &row).unwrap());
    assert!(!applies(&partial, &LOGICAL, &row.replace("192.0.2.1", "192.0.2.3")).unwrap());
    assert!(!applies(&partial, &LOGICAL, &row.replace(":6,", ":17,")).unwrap());
}

#[test]
fn inner_fragment_keeps_both_vlan_layers_and_the_vni() {
    let row = ROW
        .replace("[]", r#"["vxlan:19@198.51.100.1,198.51.100.2"]"#)
        .replace("[42]", "[42,7]");
    let inner = Ipv4::new(A, B, 6).fragment(8, false).packet(&[0; 8]);
    let mut vxlan = vec![8, 0, 0, 0, 0, 0, 19, 0];
    vxlan.extend(Ethernet::new(ETHERTYPE_IPV4).vlan(7).frame(&inner));
    let (src, dst) = ([198, 51, 100, 1], [198, 51, 100, 2]);
    let udp = Udp::new(34567, 4789).datagram_ipv4(src, dst, &vxlan);
    let p = ethernet(&Ipv4::new(src, dst, 17).packet(&udp));
    assert!(applies(&p, &LOGICAL, &row).unwrap());
    assert!(!applies(&p, &LOGICAL, &row.replace("[42,7]", "[42,8]")).unwrap());
    assert!(!applies(&p, &LOGICAL, &row.replace("vxlan:19", "vxlan:20")).unwrap());

    // The first outer fragment has a complete VNI but no inner Ethernet.
    // It can rule out another VNI, while plain UDP is still possible if
    // the rest of the datagram would fail tunnel decoding.
    let prefix = ethernet(&Ipv4::new(src, dst, 17).fragment(0, true).packet(&udp[..16]));
    assert!(applies(&prefix, &LOGICAL, &row).unwrap());
    assert!(!applies(&prefix, &LOGICAL, &row.replace("vxlan:19", "vxlan:20")).unwrap());
    let outer = ROW
        .replace("192.0.2.", "198.51.100.")
        .replace(":6,", ":17,");
    assert!(applies(&prefix, &LOGICAL, &outer).unwrap());
    assert!(!applies(&p, &LOGICAL, &outer).unwrap());
}

#[test]
fn ipv6_post_fragment_extensions_are_only_read_from_the_first_fragment() {
    let row = ROW
        .replace("[42]", "[]")
        .replace("192.0.2.1", "2001:db8::1")
        .replace("192.0.2.2", "2001:db8::2");
    let v6 = Ipv6::new(ipv6_address("2001:db8::1"), ipv6_address("2001:db8::2"), 44);
    let mut payload = [60, 0, 0, 1, 0, 0, 0, 4, 17, 0, 0, 0, 0, 0, 0, 0];
    let first = packet(229, v6.packet(&payload));
    assert!(!applies(&first, &LOGICAL, &row).unwrap());
    assert!(applies(&first, &LOGICAL, &row.replace(":6,", ":17,")).unwrap());
    payload[3] = 8;
    let later = packet(229, v6.packet(&payload));
    assert!(applies(&later, &LOGICAL, &row).unwrap());
    assert!(!applies(&later, &LOGICAL, &row.replace("db8::1", "db8::3")).unwrap());
}

#[test]
fn a_fragment_on_a_line_has_the_network_of_the_first_side() {
    let p = ethernet(&Ipv4::new(B, A, 6).fragment(8, false).packet(&[0; 8]));
    let place = Place {
        line: Some(Side {
            number: 1,
            vlans: Some(vec![7]),
        }),
        ..LOGICAL
    };
    assert!(applies(&p, &place, &ROW.replace("[42]", "[7]")).unwrap());
    assert!(!applies(&p, &place, ROW).unwrap());
}
