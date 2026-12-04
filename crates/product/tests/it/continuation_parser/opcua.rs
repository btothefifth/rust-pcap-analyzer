//! OPC UA chunk assembly and secure-channel sequencing across pages.
use super::*;

#[test]
fn ua_retained_limit_covers_all_channels_and_requests() {
    let mut parser = ua_parser(1);
    let (mut at, mut output) = (0, Vec::new());
    let error = feed(
        &mut parser,
        &mut at,
        &ua(7, 1, 42, 1, b'C', &[0, 1]),
        &mut output,
    )
    .unwrap_err();
    assert_eq!(error.field, "ua_retained_bytes");
    assert!(output.is_empty());
    for channels in [[7, 7, 7], [7, 8, 9]] {
        let mut parser = ua_parser(2);
        let (mut at, mut output) = (0, Vec::new());
        for (i, channel) in channels[..2].iter().enumerate() {
            let sequence = if channels[0] == channels[1] {
                i as u32 + 1
            } else {
                1
            };
            feed(
                &mut parser,
                &mut at,
                &ua(*channel, i as u32 + 1, 42, sequence, b'C', &[0]),
                &mut output,
            )
            .unwrap();
        }
        let sequence = if channels[0] == channels[2] { 3 } else { 1 };
        let error = feed(
            &mut parser,
            &mut at,
            &ua(channels[2], 3, 42, sequence, b'C', &[0]),
            &mut output,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::LimitExceeded);
        assert_eq!(error.field, "ua_retained_bytes");
        assert!(output.is_empty());
        parser.cut("test_budget_boundary").unwrap();
        feed(
            &mut parser,
            &mut at,
            &ua(7, 4, 42, 77, b'F', &[0, 1]),
            &mut output,
        )
        .unwrap();
        assert_eq!(output.len(), 1);
    }
}

#[test]
fn ua_final_and_abort_release_retention_and_abort_consumes_sequence() {
    let mut parser = ua_parser(3);
    let (mut at, mut output) = (0, Vec::new());
    for bytes in [
        ua(7, 1, 42, 1, b'C', &[0]),
        ua(7, 2, 42, 2, b'C', &[0]),
        ua(7, 1, 42, 3, b'F', &[1]),
        ua(7, 3, 42, 4, b'C', &[0, 1]),
        ua(7, 3, 42, 5, b'A', &[]),
        ua(7, 2, 42, 6, b'F', &[1]),
        ua(7, 4, 42, 7, b'F', &[0, 1]),
    ] {
        feed(&mut parser, &mut at, &bytes, &mut output).unwrap();
    }
    assert_eq!(output.len(), 4);
    assert!(output[1].report.json().encode().contains("message_aborted"));
    assert!(parser.finish().unwrap().is_none());
}

#[test]
fn ua_abort_with_sequence_gap_rejects_and_requires_cut() {
    let mut parser = ua_parser(4);
    let (mut at, mut output) = (0, Vec::new());
    feed(
        &mut parser,
        &mut at,
        &ua(7, 1, 42, 1, b'C', &[0]),
        &mut output,
    )
    .unwrap();
    let error = feed(
        &mut parser,
        &mut at,
        &ua(7, 1, 42, 3, b'A', &[]),
        &mut output,
    )
    .unwrap_err();
    assert_eq!(error.field, "ua_sequence");
    let error = feed(
        &mut parser,
        &mut at,
        &ua(7, 2, 42, 4, b'F', &[0, 1]),
        &mut output,
    )
    .unwrap_err();
    assert_eq!(error.field, "continuation_requires_cut");
    assert!(output.is_empty());
    parser.cut("test_abort_sequence_boundary").unwrap();
    feed(
        &mut parser,
        &mut at,
        &ua(7, 2, 42, 4, b'F', &[0, 1]),
        &mut output,
    )
    .unwrap();
    assert_eq!(output.len(), 1);
}

#[test]
fn ua_token_change_cannot_resume_rejected_assembly() {
    let mut parser = ua_parser(8);
    let (mut at, mut output) = (0, Vec::new());
    feed(
        &mut parser,
        &mut at,
        &ua(7, 1, 42, 1, b'C', &[0]),
        &mut output,
    )
    .unwrap();
    let error = feed(
        &mut parser,
        &mut at,
        &ua(7, 1, 43, 2, b'C', &[1]),
        &mut output,
    )
    .unwrap_err();
    assert_eq!(error.field, "ua_token");
    let error = feed(
        &mut parser,
        &mut at,
        &ua(7, 1, 42, 3, b'F', &[1]),
        &mut output,
    )
    .unwrap_err();
    assert_eq!(error.field, "continuation_requires_cut");
    assert!(output.is_empty());
    parser.cut("test_token_boundary").unwrap();
    feed(
        &mut parser,
        &mut at,
        &ua(7, 2, 43, 3, b'F', &[0, 1]),
        &mut output,
    )
    .unwrap();
    assert_eq!(output[0].report.evidence.packets().len(), 1);
}

#[test]
fn ua_renewal_and_close_share_channel_sequence_across_pages() {
    let mut parser = ua_parser(256);
    let body = ua_request_body(631);
    let mut bytes = ua(7, 1, 42, 1, b'F', &body);
    bytes.extend_from_slice(&ua_open(7, 2, UA_NONE, true));
    bytes.extend_from_slice(&ua(7, 3, 43, 3, b'F', &body));
    bytes.extend_from_slice(&ua_close(7, 4));
    let (mut at, mut output) = (0, Vec::new());
    for page in bytes.chunks(5) {
        feed(&mut parser, &mut at, page, &mut output).unwrap();
    }
    assert_eq!(output.len(), 4);
    assert_eq!(output[0].report.evidence.data(), body);
    assert_eq!(output[2].report.evidence.data(), body);
    assert!(output[1].report.json().encode().contains("sequence_number"));
    assert!(parser.finish().unwrap().is_none());
}

#[test]
fn ua_open_and_close_bad_sequences_require_cut_and_discard_pending_msg() {
    for kind in [b"OPN", b"CLO"] {
        for sequence in [0, 1, 3] {
            // reorder, reuse, gap
            let mut parser = ua_parser(256);
            let (mut at, mut output) = (0, Vec::new());
            feed(
                &mut parser,
                &mut at,
                &ua(7, 1, 42, 1, b'C', &[0]),
                &mut output,
            )
            .unwrap();
            let bad = if kind == b"OPN" {
                ua_open(7, sequence, UA_NONE, true)
            } else {
                ua_close(7, sequence)
            };
            let error = feed(&mut parser, &mut at, &bad, &mut output).unwrap_err();
            assert_eq!(error.field, "ua_sequence");
            assert_eq!(
                error.offset,
                if kind == b"OPN" {
                    (24 + UA_NONE.len()) as u64
                } else {
                    16
                }
            );
            let next = ua(7, 1, 42, 2, b'F', &[1]);
            let error = feed(&mut parser, &mut at, &next, &mut output).unwrap_err();
            assert_eq!(error.field, "continuation_requires_cut");
            assert!(output.is_empty());
            parser.cut("test_open_close_sequence_boundary").unwrap();
            let body = ua_request_body(631);
            feed(
                &mut parser,
                &mut at,
                &ua(7, 9, 42, 20, b'F', &body),
                &mut output,
            )
            .unwrap();
            assert_eq!(output.len(), 1);
            assert_eq!(output[0].report.evidence.data(), body);
            assert_eq!(output[0].report.evidence.packets().len(), 1);
        }
    }
}

#[test]
fn ua_open_keeps_channel_and_request_assembly_scopes_distinct() {
    let mut parser = ua_parser(256);
    let (mut at, mut output) = (0, Vec::new());
    let body = ua_request_body(631);
    for bytes in [
        ua(7, 1, 42, 10, b'C', &body[..3]),
        ua_open(8, 70, UA_NONE, false),
        ua_open(7, 11, UA_NONE, true),
        ua(7, 1, 42, 12, b'F', &body[3..]),
        ua(8, 3, 99, 71, b'F', &body),
    ] {
        feed(&mut parser, &mut at, &bytes, &mut output).unwrap();
    }
    assert_eq!(output.len(), 4);
    assert_eq!(output[2].report.evidence.data(), body);
    assert_eq!(output[2].report.evidence.packets().len(), 2);
    assert!(parser.finish().unwrap().is_none());
}

#[test]
fn ua_opaque_open_and_context_do_not_admit_plaintext_sequence() {
    let mut parser = ua_parser(256);
    let (mut at, mut output) = (0, Vec::new());
    let body = ua_request_body(631);
    feed(
        &mut parser,
        &mut at,
        &ua(7, 1, 42, 1, b'F', &body),
        &mut output,
    )
    .unwrap();
    let opaque = ua_open(
        7,
        800,
        b"http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
        true,
    );
    feed(&mut parser, &mut at, &opaque, &mut output).unwrap();
    feed(
        &mut parser,
        &mut at,
        &ua(7, 3, 42, 2, b'F', &body),
        &mut output,
    )
    .unwrap();
    assert_eq!(output.len(), 3);
    let json = output[1].report.json().encode();
    assert!(json.contains("secure_payload_requires_explicit_crypto_context"));
    assert!(!json.contains("sequence_number"));
    assert!(!json.contains("service_header"));
    let mut parser = Parser::new("opcua_tcp", Limits::default(), Context::default()).unwrap();
    let (mut at, mut output) = (0, Vec::new());
    for bytes in [
        ua_open(7, 800, UA_NONE, true),
        ua_close(7, 9),
        ua(7, 3, 42, 42, b'F', &body),
    ] {
        feed(&mut parser, &mut at, &bytes, &mut output).unwrap();
    }
    assert_eq!(output.len(), 3);
    assert!(output.iter().all(|item| item
        .report
        .json()
        .encode()
        .contains("secure_payload_requires_explicit_crypto_context")));
}

#[test]
fn ua_open_and_close_obey_channel_budget_and_sequence_wrap() {
    for first in [ua_open(7, 1, UA_NONE, true), ua_close(7, 1)] {
        let mut parser = Parser::new(
            "opcua_tcp",
            Limits {
                active: 1,
                ..Limits::default()
            },
            Context {
                ua_security_none: true,
                ..Context::default()
            },
        )
        .unwrap();
        let (mut at, mut output) = (0, Vec::new());
        feed(&mut parser, &mut at, &first, &mut output).unwrap();
        let error = feed(
            &mut parser,
            &mut at,
            &ua_open(8, 1, UA_NONE, true),
            &mut output,
        )
        .unwrap_err();
        assert_eq!(error.field, "ua_channels");
        parser.cut("test_channel_budget_boundary").unwrap();
        feed(
            &mut parser,
            &mut at,
            &ua_open(8, 1, UA_NONE, true),
            &mut output,
        )
        .unwrap();
    }
    let mut parser = ua_parser(256);
    let (mut at, mut output) = (0, Vec::new());
    for bytes in [
        ua(7, 1, 42, u32::MAX, b'F', &[0, 1]),
        ua_open(7, 1, UA_NONE, true),
        ua_close(7, 2),
    ] {
        feed(&mut parser, &mut at, &bytes, &mut output).unwrap();
    }
    assert_eq!(output.len(), 3);
}
