//! Bounded IP fragment reconstruction. Missing bytes are never synthesized.
mod prefix;
mod quarantine;
mod set;

pub use prefix::{CachedPrefixObserver, PrefixObserver};
pub use set::{FragmentNotice, FragmentOutcome, FragmentReassembler};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provenance::{EvidenceBytes, PacketId};
    use crate::wire::{Checksum, ChecksumContext, Datagram, FragmentInfo, Scope};
    use crate::Limits;
    use std::cell::Cell;
    thread_local! { pub(super) static OVERLAP_COMPARISONS: Cell<usize> = const { Cell::new(0) }; }

    #[test]
    fn plain_quarantine_keeps_notices_without_comparing_payload_again() {
        let mut sets = FragmentReassembler::new(Limits {
            max_fragments_per_set: 4,
            max_retained_payload: 16,
            ..Limits::default()
        });
        let mut packets = Vec::new();
        OVERLAP_COMPARISONS.set(0);
        for frame in 1..=5 {
            let packet = PacketId {
                capture: [0; 32],
                frame,
                record_offset: frame * 32,
            };
            let data = if frame == 1 { b"abcdefgh" } else { b"abcdefgH" };
            let d = Datagram {
                scope: Scope {
                    section: 0,
                    interface: 0,
                    link_interface: None,
                    vlans: vec![],
                    tunnel: Default::default(),
                },
                source: [192, 0, 2, 1].into(),
                destination: [192, 0, 2, 2].into(),
                protocol: 17,
                ipv6: false,
                network_header_len: 20,
                fragment: Some(FragmentInfo {
                    id: 1,
                    offset: 0,
                    more: true,
                }),
                payload: EvidenceBytes::from_packet(data, packet, 0),
                declared_payload_len: data.len(),
                ip_checksum: Checksum::Valid,
                checksum_context: ChecksumContext::BaseAddresses,
            };
            let result = sets.push(d, frame);
            if frame == 5 {
                assert!(matches!(result, Err(e) if e.field == "fragments_per_set"));
            } else {
                packets.push(packet);
                if frame == 1 {
                    assert!(matches!(result.unwrap(), FragmentOutcome::Pending));
                } else {
                    let FragmentOutcome::Rejected(notice) = result.unwrap() else {
                        panic!("expected quarantine notice");
                    };
                    assert_eq!(
                        notice.code,
                        if frame == 2 {
                            "conflicting_fragment_bytes"
                        } else {
                            "fragment_set_quarantined"
                        }
                    );
                    assert_eq!(notice.packets, packets);
                }
            }
            assert_eq!(
                OVERLAP_COMPARISONS.get(),
                usize::from(frame >= 2),
                "frame {frame}"
            );
        }
        let notices = sets.finish();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].code, "fragment_quarantine_at_eof");
        assert_eq!(notices[0].packets, packets);
    }
}
