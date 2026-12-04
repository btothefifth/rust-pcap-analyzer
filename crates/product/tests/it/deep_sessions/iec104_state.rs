//! IEC 104 session state across failed reports and gaps.
use super::*;

#[test]
fn iec104_failed_report_preserves_session_state_in_both_directions() {
    let limits = Limits::default();
    let mut short = limits.clone();
    short.fields = 1;
    for direction in 0..=1 {
        let request = evidence(&[0x68, 4, 7, 0, 0, 0], 1);
        let confirmation = evidence(&[0x68, 4, 11, 0, 0, 0], 2);
        let mut session = iec104::Session::default();
        let before = session.json();
        assert!(session.observe(direction, &request, &short).is_err());
        assert_eq!(session.json(), before);
        let report = session
            .observe(1 - direction, &confirmation, &limits)
            .unwrap();
        assert!(report
            .notes
            .iter()
            .any(|n| n.code == "start_confirmation_without_request"));

        session.observe(direction, &request, &limits).unwrap();
        let report = session
            .observe(1 - direction, &confirmation, &limits)
            .unwrap();
        assert!(!report
            .notes
            .iter()
            .any(|n| n.code == "start_confirmation_without_request"));
        assert_eq!(session.active, Some(true));
        let before = session.json();
        let stop = evidence(&[0x68, 4, 19, 0, 0, 0], 3);
        assert!(session.observe(direction, &stop, &short).is_err());
        assert_eq!(session.json(), before);
        session.observe(direction, &stop, &limits).unwrap();
        assert_eq!(session.active, Some(false));
    }
}

#[test]
fn iec104_gap_invalidates_pending_start_requests_in_both_directions() {
    let limits = Limits::default();
    for direction in 0..=1 {
        let mut session = iec104::Session::default();
        session
            .observe(direction, &evidence(&[0x68, 4, 7, 0, 0, 0], 1), &limits)
            .unwrap();
        session.gap();
        assert_eq!(session.active, None);
        let confirmation = session
            .observe(
                1 - direction,
                &evidence(&[0x68, 4, 11, 0, 0, 0], 2),
                &limits,
            )
            .unwrap();
        assert!(confirmation
            .notes
            .iter()
            .any(|note| note.code == "start_confirmation_without_request"));
        assert!(session.tainted);
    }
}

#[test]
fn iec104_contiguous_and_post_gap_start_pairs_remain_observable() {
    let limits = Limits::default();
    for direction in 0..=1 {
        for gap_first in [false, true] {
            let mut session = iec104::Session::default();
            if gap_first {
                session.gap();
            }
            session
                .observe(direction, &evidence(&[0x68, 4, 7, 0, 0, 0], 1), &limits)
                .unwrap();
            let confirmation = session
                .observe(
                    1 - direction,
                    &evidence(&[0x68, 4, 11, 0, 0, 0], 2),
                    &limits,
                )
                .unwrap();
            assert!(!confirmation
                .notes
                .iter()
                .any(|note| note.code == "start_confirmation_without_request"));
            assert_eq!(session.active, Some(true));
            assert_eq!(session.tainted, gap_first);
        }
    }
}
