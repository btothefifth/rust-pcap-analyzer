//! Port-list arguments update the configured ports all at once or not at all.
use pcap_evidence::cli_ports::extend_ports;

#[test]
fn repeated_and_csv_ports_share_transactional_semantics() {
    let mut p = vec![20000];
    extend_ports(&mut p, "20001,20002", true).unwrap();
    extend_ports(&mut p, "20002,20003", false).unwrap();
    assert_eq!(p, vec![20001, 20002, 20003]);
}

#[test]
fn invalid_port_does_not_partially_update() {
    let mut p = vec![502];
    assert!(extend_ports(&mut p, "503,65536", true).is_err());
    assert_eq!(p, vec![502]);
}

#[test]
fn empty_port_list_is_usage_error() {
    let mut p = vec![502];
    assert!(extend_ports(&mut p, "", true).is_err());
    assert_eq!(p, vec![502]);
}
