use pcap_evidence_protocols::ProtocolId;

#[test]
fn protocol_names_round_trip_and_are_the_output_spelling() {
    for id in ProtocolId::ALL {
        assert_eq!(ProtocolId::from_name(id.as_str()), Some(id));
        assert_eq!(id.to_string(), id.as_str());
    }
    assert_eq!(ProtocolId::Dnp3.as_str(), "dnp3");
    assert_eq!(ProtocolId::Modbus.as_str(), "modbus");
    assert_eq!(ProtocolId::Iec104.as_str(), "iec104");
    assert_eq!(ProtocolId::from_name("DNP3"), None);
    assert_eq!(ProtocolId::from_name(""), None);
}
