//! The analysis options the three CLIs share. Port-list arguments update the
//! configured ports all at once or not at all.
use pcap_evidence::cli_options::{apply, extend_ports};
use pcap_evidence::engine::Config;
use pcap_evidence_core::capture::ParseMode;
use pcap_evidence_core::tcp::OverlapPolicy;
use pcap_evidence_core::wire::ChecksumPolicy;
use pcap_evidence_core::ErrorCode;

#[test]
fn shared_options_set_their_field_and_other_flags_are_left_to_the_caller() {
    let mut config = Config::default();
    assert!(apply(&mut config, "--evidence", "", true).unwrap());
    assert!(apply(&mut config, "--strict-checksums", "", true).unwrap());
    assert!(apply(&mut config, "--overlap", "last", true).unwrap());
    assert!(apply(&mut config, "--modbus-port", "1502", true).unwrap());
    assert!(apply(&mut config, "--modbus-port", "1503", false).unwrap());
    assert_eq!(config.parse_mode, ParseMode::Evidence);
    assert_eq!(config.checksum_policy, ChecksumPolicy::RequireValid);
    assert_eq!(config.overlap_policy, OverlapPolicy::LastObserved);
    assert_eq!(config.modbus_ports, [1502, 1503]);

    let before = format!("{config:?}");
    assert!(!apply(&mut config, "--output", "x", true).unwrap());
    let error = apply(&mut config, "--overlap", "middle", true).unwrap_err();
    assert_eq!(error.code, ErrorCode::Usage);
    assert_eq!(format!("{config:?}"), before);
}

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
