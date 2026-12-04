//! Modbus through the history consumer: the same messages and limits at every page size.
use super::common::{consume, consume_packets, consume_with_limits};
use pcap_evidence_protocols::depth::Limits;
use pcap_evidence_testkit::json;

#[test]
fn modbus_mask_write_keeps_both_echo_roles_across_history_pages() {
    let adu = [0, 1, 0, 0, 0, 8, 1, 22, 0, 8, 0xff, 0, 0, 1];
    for page in [1, 5, 64] {
        let (result, output) = consume("modbus", &adu, 1024, page);
        result.unwrap();
        assert!(output.contains("unresolved_role"));
        assert_eq!(output.matches("and_mask").count(), 2);
        assert!(output.contains("analysis.complete"));
    }
}

#[test]
fn history_modbus_nested_interpretations_obey_field_budget() {
    let adu = [0, 1, 0, 0, 0, 8, 1, 22, 0, 8, 0xff, 0, 0, 1];
    for page in [1, 3, adu.len()] {
        for (fields, elements, spans, decoded) in [
            (1, 1, 1, 0),
            (8, 2, 8, 1),
            (15, 4, 16, 1),
            (16, 3, 16, 1),
            (16, 4, 13, 1),
            (16, 4, 14, 1),
            (16, 4, 15, 1),
            (16, 4, 16, 2),
        ] {
            let (result, output) = consume_with_limits(
                "modbus",
                &adu,
                page,
                Limits {
                    fields,
                    elements,
                    spans,
                    ..Limits::default()
                },
            );
            result.unwrap();
            assert!(output.contains("analysis.complete"));
            assert_eq!(
                output.matches("and_mask").count(),
                decoded,
                "{fields}/{elements}/{spans}, page {page}"
            );
            if spans == 13 {
                let events = json::lines(&output);
                assert!(events
                    .iter()
                    .any(|event| event.any_member("code", "semantic_tail_spans")));
                let digest =
                    pcap_evidence_core::sha256::hex(&pcap_evidence_core::sha256::digest(&adu[8..]));
                let expected = json::document(format!(
                    r#"{{"range":{{"start":"8","end":"14"}},"evidence":{{"byte_length":"6","reconstructed_sha256":"{digest}","packets":[],"spans":[]}}}}"#
                ));
                assert!(
                    events
                        .iter()
                        .any(|event| event.find_all("undecoded_tail").contains(&&expected)),
                    "limited tail: {output}"
                );
            }
            assert_eq!(output.contains("limit_exceeded"), decoded < 2);
        }
    }
}

#[test]
fn modbus_history_message_quota_is_shared_across_pages() {
    let adu = [0, 1, 0, 0, 0, 8, 1, 22, 0, 8, 0xff, 0, 0, 1];
    for count in [2, 3] {
        let payload = adu.repeat(count);
        let mut reference = None;
        for page in [1, adu.len(), payload.len()] {
            let (result, output) = consume_with_limits(
                "modbus",
                &payload,
                page,
                Limits {
                    elements: 2,
                    ..Limits::default()
                },
            );
            assert_eq!(
                json::count_members(&json::lines(&output), "kind", "protocol.message"),
                2
            );
            if count == 2 {
                result.unwrap();
                assert!(output.contains("analysis.complete"));
            } else {
                assert_eq!(result.unwrap_err().field, "messages_per_feed");
                assert!(output.contains("analysis.aborted"));
                assert_eq!(
                    json::lines(&output)
                        .last()
                        .unwrap()
                        .at("event.data.consumed_until"),
                    "28"
                );
            }
            assert_eq!(reference.get_or_insert_with(|| output.clone()), &output);
        }
    }
}

#[test]
fn history_drains_a_complete_frame_before_charging_later_packet_spans() {
    let adu = [0, 1, 0, 0, 0, 3, 1, 0x83, 2];
    for spans in [1, 2, 3] {
        let mut expected = None;
        for page in [1, 9, 14] {
            let (result, output) = consume_packets(
                "modbus",
                &[&adu[..4], &adu[4..], &adu[..5]],
                page,
                Limits {
                    spans,
                    ..Limits::default()
                },
            );
            if spans == 1 {
                assert_eq!(result.unwrap_err().field, "stream_buffer_spans");
                assert!(!output.contains("protocol.message"));
            } else {
                result.unwrap();
                assert_eq!(output.matches("protocol.message").count(), 1);
                assert!(output.contains("application.incomplete"));
            }
            assert_eq!(expected.get_or_insert_with(|| output.clone()), &output);
        }
    }
}
