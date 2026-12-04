//! OPC UA diagnostic info string-table indices and the security context.
use super::*;

#[test]
fn opcua_diagnostic_singleton_masks_name_the_correct_string_table_index() {
    // OPC 10000-6 5.2.2.12 Table 22: bit 0x04 is LocalizedText,
    // bit 0x08 is Locale. The indices themselves are retained, not resolved.
    for (mask, name, absent) in [
        (4, "localized_text", "locale"),
        (8, "locale", "localized_text"),
    ] {
        let diagnostic = [mask | 0x40, 0, 0, 0, 0, mask, 1, 0, 0, 0];
        let report = opcua::service(
            &evidence(&write_response(&diagnostic, None), 1),
            &Limits::default(),
        )
        .unwrap();
        assert!(report.notes.is_empty());
        let decoded = member(field(&report, "service_header"), "diagnostic").unwrap();
        assert_eq!(member(decoded, name), Some(&Json::from("0")));
        assert_eq!(member(decoded, absent), None);
        let inner = member(decoded, "inner").unwrap();
        assert_eq!(member(inner, name), Some(&Json::from("1")));
        assert_eq!(member(inner, absent), None);
    }
}

#[test]
fn opcua_diagnostic_wire_order_and_nested_result_indices_are_preserved() {
    // Locale precedes LocalizedText on the wire, despite mask-bit ordering.
    let diagnostic = [0x4c, 0, 0, 0, 0, 1, 0, 0, 0, 0x0c, 1, 0, 0, 0, 0, 0, 0, 0];
    let report = opcua::service(
        &evidence(&write_response(&diagnostic, Some(&diagnostic)), 1),
        &Limits::default(),
    )
    .unwrap();
    assert!(report.notes.is_empty());
    for decoded in [
        member(field(&report, "service_header"), "diagnostic").unwrap(),
        field(&report, "diagnostic[0]"),
    ] {
        assert_eq!(member(decoded, "locale"), Some(&Json::from("0")));
        assert_eq!(member(decoded, "localized_text"), Some(&Json::from("1")));
        let inner = member(decoded, "inner").unwrap();
        assert_eq!(member(inner, "locale"), Some(&Json::from("1")));
        assert_eq!(member(inner, "localized_text"), Some(&Json::from("0")));
    }
}

#[test]
fn opcua_complete_singleton_write_response_uses_explicit_security_context() {
    let mut body = vec![1, 0, 0xa4, 2];
    body.extend_from_slice(&[0; 16]);
    body.extend_from_slice(&[4, 0, 0, 0, 0]);
    body.extend_from_slice(&[1, 0, 0, 0, 1, 0, 0, 0, b'x']);
    body.extend_from_slice(&[0; 3]);
    body.extend_from_slice(&[0; 8]);
    assert_eq!(body.len(), 45);
    let mut chunk = Vec::from(*b"MSGF");
    chunk.extend_from_slice(&((24 + body.len()) as u32).to_le_bytes());
    chunk.extend_from_slice(&[0; 16]); // channel, token, sequence, request
    chunk.extend_from_slice(&body);
    let report = deep::decode(
        "opcua_tcp",
        &evidence(&chunk, 1),
        &deep::Context {
            ua_security_none: true,
            ..deep::Context::default()
        },
        &Limits::default(),
    )
    .unwrap();
    assert!(report.notes.is_empty());
    let service = pcap_evidence_testkit::json::document(field(&report, "service").encode());
    assert!(service.any_member("localized_text", "0"));
    // Neither a member nor a string value named "locale" appears.
    assert!(service.find_all("locale").is_empty());
    assert!(!service
        .descendants()
        .iter()
        .any(|value| **value == "locale"));
}
