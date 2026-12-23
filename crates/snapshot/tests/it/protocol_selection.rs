//! How the engine chooses an application protocol for a flow.
use crate::common::*;
use pcap_evidence::detection;
use pcap_evidence::engine::{self, analyze, ApplicationData, Config};

#[test]
fn engine_does_not_silently_choose_between_conflicting_protocol_endpoints() {
    // The fixture's Modbus service is 502 and client port is read from the first
    // observed flow. Configuring that distinct port as DNP3 creates a conflict
    // when 502 is not configured for Modbus.
    let capture = fixture("modbus_tcp.pcap");
    let initial = engine::analyze(&capture, Config::default()).unwrap();
    let flow = &initial.flows()[0];
    let other = if flow.key.a.port == 502 {
        flow.key.b.port
    } else {
        flow.key.a.port
    };
    let config = Config {
        dnp3_ports: vec![other],
        modbus_ports: vec![],
        ..Config::default()
    };
    let analysis = engine::analyze(&capture, config.clone()).unwrap();
    assert!(!analysis.applications().is_empty());
    assert!(analysis
        .applications()
        .iter()
        .all(|app| app.protocol == "ambiguous" && matches!(app.data, ApplicationData::Failed(_))));
    assert!(analysis.transactions.is_empty());
    assert_eq!(
        detection::classify_flow(flow, &config).unwrap().basis,
        "content_and_configured_port_hint"
    );
    // On its own port, content is not in doubt because of the client's port.
    let config = Config {
        dnp3_ports: vec![other],
        ..Config::default()
    };
    let analysis = engine::analyze(&capture, config).unwrap();
    assert_eq!(analysis.selections()[0].basis, "content");
    assert!(analysis
        .applications()
        .iter()
        .all(|app| app.protocol == "modbus"));
    assert!(!analysis.transactions.is_empty());
}

#[test]
fn root_engine_recognizes_modbus_without_configured_fixture_port() {
    let config = Config {
        modbus_ports: vec![65001],
        dnp3_ports: vec![65002],
        ..Config::default()
    };
    let analysis = analyze(include_bytes!("../fixtures/modbus_tcp.pcap"), config).unwrap();
    assert!(analysis
        .applications()
        .iter()
        .any(|a| a.protocol == "modbus"));
    assert!(analysis
        .flows()
        .iter()
        .any(|f| detection::classify_flow(f, analysis.config())
            .unwrap()
            .basis
            == "content"));
}
