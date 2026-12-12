//! ISO COTP reassembly through the history consumer: retained payload budget, end of TSDU,
//! and connection changes.
use super::common::consume;
use pcap_evidence_testkit::json;

#[test]
fn retained_payload_rejection_aborts_actual_history_consumer() {
    let payload = [3, 0, 0, 9, 2, 0xf0, 0, 5, 0, 3, 0, 0, 7, 2, 0xf0, 0x80];
    let (result, output) = consume("iso_cotp", &payload, 1, 3);
    assert_eq!(result.unwrap_err().field, "cotp_retained_bytes");
    assert!(output.contains("analysis.aborted"));
    assert!(!output.contains("analysis.complete"));
    assert!(!output.contains("protocol.message"));
}

#[test]
fn cotp_completion_survives_history_pages_and_releases_payload_budget() {
    let payload = [
        3, 0, 0, 8, 2, 0xf0, 0, 5, 3, 0, 0, 8, 2, 0xf0, 0x80, 0, 3, 0, 0, 9, 2, 0xf0, 0x80, 5, 0,
    ];
    let (result, output) = consume("iso_cotp", &payload, 2, 3);
    result.unwrap();
    assert_eq!(
        json::count_members(&json::lines(&output), "kind", "protocol.message"),
        2
    );
    assert!(output.contains("analysis.complete"));
    assert!(!output.contains("analysis.aborted"));
}

#[test]
fn empty_cotp_fragment_is_incomplete_until_eot_in_actual_history_consumer() {
    for page_bytes in [1, 7, 64] {
        let mut payload = vec![3, 0, 0, 7, 2, 0xf0, 0];
        let (result, output) = consume("iso_cotp", &payload, 2, page_bytes);
        result.unwrap();
        assert_eq!(
            json::count_members(&json::lines(&output), "kind", "application.incomplete"),
            1
        );
        assert!(!output.contains("protocol.message"));
        assert!(output.contains("analysis.complete"));

        payload.extend_from_slice(&[3, 0, 0, 9, 2, 0xf0, 0x80, 5, 0]);
        let (result, output) = consume("iso_cotp", &payload, 2, page_bytes);
        result.unwrap();
        assert_eq!(
            json::count_members(&json::lines(&output), "kind", "protocol.message"),
            1
        );
        assert!(!output.contains("application.incomplete"));
        assert!(output.contains("analysis.complete"));
    }
}

#[test]
fn cotp_connection_change_aborts_actual_history_consumer_with_empty_pending_data() {
    for kind in [0xe0, 0xd0, 0x80, 0xc0] {
        for page_bytes in [1, 64] {
            let mut payload = vec![3, 0, 0, 7, 2, 0xf0, 0];
            if kind == 0xc0 {
                payload.extend([3, 0, 0, 10, 5, kind, 0, 0, 0, 1]);
            } else {
                payload.extend([3, 0, 0, 11, 6, kind, 0, 0, 0, 1, 0]);
            }
            let (result, output) = consume("iso_cotp", &payload, 2, page_bytes);
            assert_eq!(result.unwrap_err().field, "cotp_connection_boundary");
            assert!(output.contains("analysis.aborted"));
            assert!(!output.contains("analysis.complete"));
            assert!(!output.contains("protocol.message"));
        }
    }
}

#[test]
fn segmented_mms_read_keeps_the_same_value_across_sealed_history_pages() {
    use super::common::consume_packets;
    use pcap_evidence_protocols::depth::Limits;
    use pcap_evidence_testkit::hex::decode;
    // The integer -129 crosses both the transport unit and packet boundaries.
    let first =
        decode("0300002002f000 01000100 61173015 020103 a010 a10e 020111 a409 a107 8502 ff");
    let last = decode("0300000b02f080 7f800103");
    let mut chain = None;
    for page in [1, 2, 17, 43] {
        let (result, output) =
            consume_packets("iso_cotp", &[&first, &last], page, Limits::default());
        result.unwrap();
        assert_eq!(
            json::count_members(&json::lines(&output), "kind", "protocol.message"),
            1
        );
        assert!(output.contains("mms_candidate"));
        assert!(output.contains("mms_results"));
        assert!(output.contains("\"value\":\"-129\""));
        assert!(output.contains("analysis.complete"));
        assert_eq!(chain.get_or_insert(output.clone()), &output);
    }
}
