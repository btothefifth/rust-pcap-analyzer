//! Bounded IP fragment reconstruction. Missing bytes are never synthesized.
mod prefix;
mod quarantine;
mod set;

pub use prefix::{NoInspection, PrefixInspector};
pub use set::{
    Disputed, FragmentNotice, FragmentOutcome, FragmentReassembler, Pushed, ReassemblyStats,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provenance::{EvidenceBytes, PacketId};
    use crate::wire::{Checksum, ChecksumContext, Datagram, FragmentInfo, Scope};
    use crate::Limits;

    fn fragment(id: u32, offset: usize, data: &[u8], frame: u64) -> Datagram {
        let packet = PacketId {
            capture: [0; 32],
            frame,
            record_offset: frame * 32,
        };
        Datagram {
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
                id,
                offset,
                more: true,
            }),
            payload: EvidenceBytes::from_packet(data, packet, 0),
            declared_payload_len: data.len(),
            ip_checksum: Checksum::Valid,
            checksum_context: ChecksumContext::BaseAddresses,
        }
    }

    /// Without a prefix inspector nothing is scheduled, so a quarantined set
    /// whose offset zero never arrived retains no further bytes: they cannot
    /// exhaust the budget of an unrelated set.
    #[test]
    fn uninspected_quarantine_retains_no_further_bytes() {
        let mut sets = FragmentReassembler::new(Limits {
            max_retained_payload: 24,
            ..Limits::default()
        })
        .unwrap();
        let pending = |result: crate::Result<FragmentOutcome>| {
            assert!(matches!(result.unwrap(), FragmentOutcome::Pending));
        };
        let rejected = |result: crate::Result<FragmentOutcome>, code: &str| {
            let FragmentOutcome::Rejected(notice) = result.unwrap() else {
                panic!("expected a quarantine notice");
            };
            assert_eq!(notice.code, code);
        };
        pending(sets.push(fragment(2, 16, b"BBBBBBBB", 1), 1));
        rejected(
            sets.push(fragment(2, 16, b"bbbbbbbb", 2), 2),
            "conflicting_fragment_bytes",
        );
        rejected(
            sets.push(fragment(2, 8, b"xxxxxxxx", 3), 3),
            "fragment_set_quarantined",
        );
        // 8 retained bytes from set 2 plus 16 here fill the budget exactly.
        pending(sets.push(fragment(1, 0, &[0x41; 16], 4), 4));
    }

    #[test]
    fn plain_quarantine_keeps_notices_without_comparing_payload_again() {
        let mut sets = FragmentReassembler::new(Limits {
            max_fragments_per_set: 4,
            max_retained_payload: 16,
            ..Limits::default()
        })
        .unwrap();
        let mut packets = Vec::new();
        assert_eq!(sets.stats().overlap_comparisons, 0);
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
                sets.stats().overlap_comparisons,
                u64::from(frame >= 2),
                "frame {frame}"
            );
        }
        let notices = sets.finish();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].code, "fragment_quarantine_at_eof");
        assert_eq!(notices[0].packets, packets);
    }
}
