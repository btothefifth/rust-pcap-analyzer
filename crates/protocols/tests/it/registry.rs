//! The one registry: registration, order and the probe contract.
use pcap_evidence_protocols::registry::{check, Detector, Refusal, Registry, Violation};
use pcap_evidence_protocols::{
    Probe, ProbeInput, ProbeResult, ProbeStrength, ProbeTransport, ProtocolId,
};

struct Fixed(&'static str, ProbeResult);
impl Detector for Fixed {
    fn protocol(&self) -> &'static str {
        self.0
    }
    fn detect(&self, _: &ProbeInput<'_>) -> ProbeResult {
        self.1.clone()
    }
}

fn matched(protocol: &'static str, examined_bytes: usize) -> ProbeResult {
    ProbeResult::Match {
        protocol,
        strength: ProbeStrength::HeaderStructure,
        examined_bytes,
        reason: "test",
    }
}

fn input(prefix: &[u8]) -> ProbeInput<'_> {
    ProbeInput {
        transport: ProbeTransport::Tcp,
        source_port: 1,
        destination_port: 2,
        prefix,
    }
}

#[test]
fn names_are_unique_and_nonempty_before_capacity_is_checked() {
    let mut registry: Registry<dyn Detector> = Registry::new(1);
    registry
        .register(Box::new(Fixed("a", ProbeResult::NoMatch)))
        .unwrap();
    assert_eq!(
        registry.register(Box::new(Fixed("a", ProbeResult::NoMatch))),
        Err(Refusal::Name)
    );
    assert_eq!(
        registry.register(Box::new(Fixed("", ProbeResult::NoMatch))),
        Err(Refusal::Name)
    );
    assert_eq!(
        registry.register(Box::new(Fixed("b", ProbeResult::NoMatch))),
        Err(Refusal::Full)
    );
    assert_eq!(registry.names(), ["a"]);
    assert_eq!(registry.position("a"), Some(0));
    assert_eq!(registry.position("b"), None);
}

#[test]
fn every_result_is_returned_in_registration_order_and_checked() {
    let mut registry: Registry<dyn Detector> = Registry::new(8);
    for entry in [
        Fixed("first", matched("first", 2)),
        Fixed("second", matched("second", 1)),
        Fixed("short", ProbeResult::NeedMore { minimum_total: 2 }),
        Fixed("foreign", matched("first", 1)),
        Fixed("none", ProbeResult::NoMatch),
    ] {
        registry.register(Box::new(entry)).unwrap();
    }
    let bytes = [0u8; 2];
    let input = input(&bytes);
    let results: Vec<_> = registry
        .detect(&input)
        .map(|(entry, result)| (entry.protocol(), result))
        .collect();
    assert_eq!(
        results,
        [
            ("first", Ok(matched("first", 2))),
            ("second", Ok(matched("second", 1))),
            ("short", Err(Violation::NeedMoreWithinPrefix)),
            ("foreign", Err(Violation::InvalidMatch)),
            ("none", Ok(ProbeResult::NoMatch)),
        ]
    );
}

#[test]
fn the_contract_bounds_extents_and_names() {
    assert_eq!(
        check(&matched("x", 0), 4, Some("x")),
        Err(Violation::InvalidMatch)
    );
    assert_eq!(
        check(&matched("x", 5), 4, Some("x")),
        Err(Violation::InvalidMatch)
    );
    assert_eq!(check(&matched("x", 4), 4, Some("x")), Ok(()));
    assert_eq!(
        check(&matched("y", 4), 4, Some("x")),
        Err(Violation::InvalidMatch)
    );
    // An unbound probe may name any protocol, but not none.
    assert_eq!(check(&matched("y", 4), 4, None), Ok(()));
    assert_eq!(
        check(&matched("", 4), 4, None),
        Err(Violation::InvalidMatch)
    );
    assert_eq!(
        check(&ProbeResult::NeedMore { minimum_total: 4 }, 4, None),
        Err(Violation::NeedMoreWithinPrefix)
    );
    assert_eq!(
        check(&ProbeResult::NeedMore { minimum_total: 5 }, 4, None),
        Ok(())
    );
}

struct ProbeOf(&'static dyn Probe);
impl Probe for ProbeOf {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn probe(&self, input: &ProbeInput<'_>) -> ProbeResult {
        self.0.probe(input)
    }
}

#[test]
fn bare_probes_register_under_their_probe_name() {
    let mut registry: Registry<dyn Probe> = Registry::new(4);
    for id in ProtocolId::ALL {
        registry.register(Box::new(ProbeOf(id.probe()))).unwrap();
    }
    assert_eq!(
        registry.names(),
        ["dnp3_link_crc", "modbus_tcp_mbap", "iec104_apci"]
    );
}

#[test]
fn built_in_protocols_detect_with_their_probe_and_name_themselves() {
    let modbus = [0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1];
    let input = input(&modbus);
    for id in ProtocolId::ALL {
        let result = Detector::detect(&id, &input);
        assert_eq!(result, id.probe().probe(&input));
        if let ProbeResult::Match { protocol, .. } = result {
            assert_eq!(protocol, id.as_str());
        }
    }
    assert!(matches!(
        Detector::detect(&ProtocolId::Modbus, &input),
        ProbeResult::Match {
            protocol: "modbus",
            ..
        }
    ));
}
