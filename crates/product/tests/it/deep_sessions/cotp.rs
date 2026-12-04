//! COTP session scopes: interleaving, gaps, controls and rejected pushes.
use super::*;

#[test]
fn cotp_interleaved_scopes_complete_independently_with_source_spans() {
    let mut session = CotpSession::new(Limits::default()).unwrap();
    assert!(session
        .push("A", &dt(b"A", false, 1), 1)
        .unwrap()
        .completed
        .is_none());
    let b = session
        .push("B", &dt(b"B", true, 2), 2)
        .unwrap()
        .completed
        .unwrap();
    assert_eq!(b.data(), b"B");
    assert!(b.validate());
    assert_eq!(b.packets().len(), 1);
    let ac = session
        .push("A", &dt(b"C", true, 3), 3)
        .unwrap()
        .completed
        .unwrap();
    assert_eq!(ac.data(), b"AC");
    assert!(ac.validate());
    assert_eq!(ac.packets().len(), 2);
    assert_eq!(
        session
            .push("A", &dt(b"D", true, 4), 4)
            .unwrap()
            .completed
            .unwrap()
            .data(),
        b"D"
    );
}

#[test]
fn cotp_gap_cuts_only_its_named_scope() {
    let mut session = CotpSession::new(Limits::default()).unwrap();
    session.push("A", &dt(b"A", false, 1), 1).unwrap();
    session.push("B", &dt(b"discard", false, 2), 2).unwrap();
    session.gap("B");
    assert_eq!(
        session
            .push("A", &dt(b"C", true, 3), 3)
            .unwrap()
            .completed
            .unwrap()
            .data(),
        b"AC"
    );
    let b = session
        .push("B", &dt(b"new", true, 4), 4)
        .unwrap()
        .completed
        .unwrap();
    assert_eq!(b.data(), b"new");
    assert_eq!(b.packets().len(), 1);
}

#[test]
fn cotp_connection_controls_and_malformed_input_cut_only_the_named_scope() {
    for control in [
        vec![3, 0, 0, 11, 6, 0xe0, 0, 0, 0, 1, 0],
        vec![3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 1, 0],
        vec![3, 0, 0, 11, 6, 0x80, 0, 0, 0, 1, 0],
        vec![3, 0, 0, 11, 6, 0xc0, 0, 0, 0, 1, 0],
        vec![3, 0],
    ] {
        let mut session = CotpSession::new(Limits::default()).unwrap();
        session.push("A", &dt(b"A", false, 1), 1).unwrap();
        session.push("B", &dt(b"B", false, 2), 2).unwrap();
        assert!(session.push("A", &evidence(&control, 3), 3).is_err());
        let a = session
            .push("A", &dt(b"C", true, 4), 4)
            .unwrap()
            .completed
            .unwrap();
        assert_eq!(a.data(), b"C");
        assert_eq!(a.packets().len(), 1);
        let b = session
            .push("B", &dt(b"D", true, 5), 5)
            .unwrap()
            .completed
            .unwrap();
        assert_eq!(b.data(), b"BD");
        assert_eq!(b.packets().len(), 2);
    }
}

#[test]
fn cotp_expedited_data_preserves_the_ordinary_tsdu() {
    let mut session = CotpSession::new(Limits::default()).unwrap();
    session.push("A", &dt(b"A", false, 1), 1).unwrap();
    let expedited = evidence(&[3, 0, 0, 8, 2, 0x10, 0x80, 0], 2);
    assert!(session.push("A", &expedited, 2).is_err());
    let data = session
        .push("A", &dt(b"B", true, 3), 3)
        .unwrap()
        .completed
        .unwrap();
    assert_eq!(data.data(), b"AB");
}

#[test]
fn cotp_rejected_push_does_not_advance_or_retain_a_scope_counter() {
    let limits = Limits {
        active: 1,
        retained_bytes: 2,
        ..Limits::default()
    };
    let mut session = CotpSession::new(limits).unwrap();
    session.push("A", &dt(b"A", false, 1), 1).unwrap();
    assert!(session.push("B", &dt(b"B", true, 2), 2).is_err());
    assert!(session.push("A", &dt(b"too big", true, 3), 3).is_err());
    assert_eq!(
        session
            .push("A", &dt(b"C", true, 4), 4)
            .unwrap()
            .completed
            .unwrap()
            .data(),
        b"AC"
    );
    assert_eq!(
        session
            .push("B", &dt(b"B", true, 5), 5)
            .unwrap()
            .completed
            .unwrap()
            .data(),
        b"B"
    );
}
