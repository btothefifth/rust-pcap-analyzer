use pcap_evidence_product::{layer, protocols::Protocol};
use pcap_evidence_testkit::{hex, json};

fn frame() -> &'static [u8] {
    &include_bytes!("../fixtures/lldp.pcap")[40..]
}

#[test]
fn vlan_and_ethernet_padding_do_not_move_lldp_relative_tlv_ranges() {
    let mut tagged = frame()[..12].to_vec();
    tagged.extend(hex::decode("88a8 000a 8100 0014"));
    tagged.extend(&frame()[12..]);
    tagged.extend([0; 20]);
    let (at, d) = layer::decode(1, &tagged).unwrap().unwrap();
    assert_eq!(at, 22);
    assert_eq!(d.protocol, Protocol::Lldp);
    assert_eq!(d.consumed, frame().len() - 14);
    let r = json::document(d.json().encode());
    assert_eq!(r.str_at("fields.ttl_seconds"), "120");
    let tlvs = r.array_at("fields.lldp_tlvs");
    assert_eq!(tlvs.len(), 7);
    assert_eq!(tlvs[0].str_at("value.identifier.mac_hex"), "020000000001");
    assert_eq!(tlvs[1].str_at("value.identifier.text"), "eth0");
    assert!(!tlvs[2].bool_at("value.shutdown"));
    assert_eq!(tlvs[3].str_at("value.text"), "switch");
    assert_eq!(tlvs[4].u64_at("value.enabled"), 4);
    assert!(tlvs[4].bool_at("value.enabled_subset"));
    assert_eq!(tlvs[5].str_at("value.network.address"), "192.0.2.17");
    assert_eq!(tlvs[5].u64_at("value.interface_number"), 7);
    let mut cursor = at;
    for tlv in tlvs {
        assert_eq!(tlv.dec_at("start") as usize + at, cursor);
        let header = u16::from_be_bytes([tagged[cursor], tagged[cursor + 1]]);
        assert_eq!(tlv.u64_at("type"), u64::from(header >> 9));
        cursor += 2 + usize::from(header & 511);
        assert_eq!(tlv.dec_at("end") as usize + at, cursor);
    }
    assert_eq!(cursor, at + d.consumed);
}

#[test]
fn lldp_refuses_bad_order_missing_end_repeated_singletons_and_over_budget_tlvs() {
    let bytes = &frame()[14..];
    for cut in 0..bytes.len() {
        assert!(Protocol::Lldp.decode(&bytes[..cut]).is_err(), "{cut}");
    }
    let prefix = hex::decode("0202 07 61 0402 05 62 0602 0000");
    for suffix in [
        "020207610000",
        "060200220000",
        "000101",
        "0a01010a01020000",
        "10090501c00002010200000000",
        "fe030001020000",
    ] {
        let mut b = prefix.clone();
        b.extend(hex::decode(suffix));
        assert!(Protocol::Lldp.decode(&b).is_err(), "{suffix}");
    }
    for index in [0, 1, 2, 9, 11, 16, 17] {
        let mut b = bytes.to_vec();
        b[index] = 0;
        assert!(Protocol::Lldp.decode(&b).is_err(), "{index}");
    }
    let mut wire = prefix;
    wire.extend([0xfe, 4, 0, 0, 0, 1].repeat(124));
    wire.extend([0, 0]);
    let r = json::document(Protocol::Lldp.decode(&wire).unwrap().json().encode());
    assert!(r.bool_at("fields.lldp_tlvs[2].value.shutdown"));
    wire.splice(12..12, [0xfe, 4, 0, 0, 0, 2]);
    assert_eq!(Protocol::Lldp.decode(&wire).unwrap_err().field, "lldp_tlvs");
}
