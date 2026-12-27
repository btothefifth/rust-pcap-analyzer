//! Replay admission. The manifest chooses which packets may share state.
//! Scope separation happens before any fragments or TCP headers are admitted.
use pcap_evidence_core::{
    provenance::PacketId,
    tcp::{Cut, FlowResult},
    Error, ErrorCode, Result,
};
pub use pcap_evidence_protocols::continuity::Start;
use pcap_evidence_protocols::ProtocolId;
use std::collections::{BTreeMap, BTreeSet};

/// A packet's logical observation scope and reconstruction epoch. Packets
/// separated by a reconstruction-limiting boundary must have different
/// epochs within their packet scope. Other traffic can retain its epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayFrame {
    pub section: u32,
    pub interface: u32,
    pub epoch: u32,
    /// A cut that permits continued byte reconstruction but separates
    /// completed requests and responses for transaction purposes.
    pub pairing_epoch: u32,
    /// On the first packet: the caller left out earlier packets of its connection.
    /// A message cut off there is not a lost one.
    pub resumes: bool,
    /// On the last packet: the caller left out later packets of its connection.
    pub continues: bool,
    /// After this packet the caller lacks some of the scope, or could not tell whose they are.
    /// Those after them have another epoch.
    pub cut: bool,
    /// What the start of the connection carries, if the caller left that out. It counts
    /// like a configured port.
    pub protocol: Option<ProtocolId>,
}

/// The packets of a replay, one scope for each.
#[derive(Clone, Copy, Debug)]
pub struct Replay<'a> {
    pub frames: &'a [ReplayFrame],
    /// What the caller knows from the packets it left out before the first one.
    pub start: Option<&'a Start>,
}

impl<'a> Replay<'a> {
    /// The protocol that the caller names for this flow.
    pub(super) fn protocol(&self, flow: &FlowResult) -> Option<ProtocolId> {
        let first = flow.packets.first()?;
        self.frames.get(first.frame as usize - 1)?.protocol
    }

    /// What the caller left out of a flow, given by its first and last packet. A cut inside
    /// the replay starts a new epoch, and the flows on either side of it lost something there.
    pub(super) fn cut(&self, first: &PacketId, last: &PacketId) -> Cut {
        let frames = self.frames;
        let epoch = |f: &ReplayFrame| (f.section, f.interface, f.epoch);
        let holds = |end: &ReplayFrame, packet: &PacketId| {
            let frame = frames.get(packet.frame as usize - 1);
            frame.map(epoch) == Some(epoch(end))
        };
        let resumes = frames.first().is_some_and(|f| f.resumes && holds(f, first));
        Cut {
            resumes,
            continues: frames.last().is_some_and(|f| f.continues && holds(f, last)),
            starts: self.start.filter(|_| resumes).map(|start| start.sequences),
        }
    }

    /// Whether a packet belongs to the connection whose first packets the caller left out.
    pub(super) fn resumed(&self, frame: u64) -> bool {
        let this = self.frames.get(frame as usize - 1);
        let first = self.frames.first().filter(|first| first.resumes);
        let epoch = |f: &ReplayFrame| (f.section, f.interface, f.epoch);
        first.is_some_and(|first| this.map(epoch) == Some(epoch(first)))
    }

    /// Whether packets of the connection can be missing before and after those of a flow, so that
    /// it can have the other side of a transaction there. A flow with the handshake has no packets
    /// before it, and a closed one has none after it.
    pub(super) fn goes_on(&self, flow: &FlowResult) -> [bool; 2] {
        let frame = |packet: Option<&PacketId>| self.frames.get(packet?.frame as usize - 1);
        [
            flow.midstream && frame(flow.packets.first()).is_some_and(|f| f.epoch != 0),
            !flow.closed && frame(flow.packets.last()).is_some_and(|f| f.cut),
        ]
    }

    /// The start of a flow with this cut, if the caller knows it.
    pub(super) fn start(&self, cut: &Cut) -> Option<&'a Start> {
        self.start.filter(|_| cut.starts.is_some())
    }
}

pub(super) struct Scopes<'a> {
    frames: &'a [ReplayFrame],
    /// Assign each nonzero (section, epoch) a distinct unused section.
    /// The interface remains logical and epoch zero is unchanged.
    sections: BTreeMap<(u32, u32), u32>,
}

impl<'a> Scopes<'a> {
    pub(super) fn new(frames: &'a [ReplayFrame], max_records: usize) -> Result<Self> {
        if frames.len() > max_records {
            return Err(Error::limit("replay_frames"));
        }
        let mut sections = BTreeMap::new();
        if frames.iter().any(|f| f.epoch != 0) {
            // Reserve even logical sections appearing later in the capture.
            let reserved: BTreeSet<_> = frames.iter().map(|f| f.section).collect();
            let mut free = (0..=u32::MAX).rev().filter(|s| !reserved.contains(s));
            for f in frames.iter().filter(|f| f.epoch != 0) {
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    sections.entry((f.section, f.epoch))
                {
                    entry.insert(free.next().ok_or_else(|| Error::limit("replay_sections"))?);
                }
            }
        }
        Ok(Self { frames, sections })
    }

    pub(super) fn next(&mut self, frame: u64) -> Result<(u32, u32)> {
        let (f, rest) = self.frames.split_first().ok_or_else(|| {
            Error::new(
                ErrorCode::SourceMismatch,
                frame,
                "replay_frames",
                "packet has no replay scope",
            )
        })?;
        self.frames = rest;
        let section = if f.epoch == 0 {
            f.section
        } else {
            self.sections[&(f.section, f.epoch)]
        };
        Ok((section, f.interface))
    }

    pub(super) fn finish(self) -> Result<()> {
        if !self.frames.is_empty() {
            return Err(Error::new(
                ErrorCode::SourceMismatch,
                0,
                "replay_frames",
                "replay scopes remain after the last packet",
            ));
        }
        Ok(())
    }
}

/// A message belongs to the region where its last contributing packet
/// arrived. A pairing-only cut may fall inside a message. Retain that
/// message, but never finalize a pair across the cut.
pub(super) fn finish_pairs(result: &mut super::Analysis, frames: &[ReplayFrame]) {
    use crate::correlate::{ConfirmationVerdict, MessageRef, Verdict};
    if frames.iter().all(|p| p.pairing_epoch == 0) {
        return;
    }
    let region = |packets: &[super::PacketId]| {
        packets
            .iter()
            .map(|p| p.frame)
            .max()
            .and_then(|n| frames.get(n as usize - 1))
            .map(|f| f.pairing_epoch)
    };
    let messages: Vec<Vec<_>> = result
        .applications
        .iter()
        .map(|a| {
            a.data
                .message_packets()
                .iter()
                .map(|ids| region(ids))
                .collect()
        })
        .collect();
    let completed = |r: &MessageRef| messages[r.application][r.message];
    let mut orphans = Vec::new();
    for t in &mut result.transactions {
        if !t.verdict.is_pair() && t.verdict != Verdict::Inconsistent {
            continue;
        }
        let ([request], [response]) = (t.requests.as_slice(), t.responses.as_slice()) else {
            continue;
        };
        if completed(request) != completed(response) {
            t.modbus_pair = None;
            t.verdict = Verdict::Unanswered;
            let mut orphan = t.clone();
            t.responses.clear();
            orphan.requests.clear();
            orphan.verdict = Verdict::Orphan;
            orphans.push(orphan);
        }
    }
    result.transactions.extend(orphans);
    for c in &mut result.dnp3_confirmation_candidates {
        if c.verdict == ConfirmationVerdict::Candidate {
            if let ([confirm], [target]) = (c.confirms.as_slice(), c.targets.as_slice()) {
                if region(confirm.witness.packets()) != region(target.witness.packets()) {
                    c.targets.clear();
                    c.verdict = ConfirmationVerdict::Unmatched;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::correlate::Verdict;
    use crate::engine::{analyze, analyze_replay, Config};
    use pcap_evidence_protocols::transaction::Side;
    use pcap_evidence_testkit::capture::PcapNg;
    use pcap_evidence_testkit::packet::{Ethernet, Ipv4, Tcp, ETHERTYPE_IPV4};

    const LOGICAL: ReplayFrame = ReplayFrame {
        section: 7,
        interface: 12,
        epoch: 0,
        pairing_epoch: 0,
        resumes: false,
        continues: false,
        cut: false,
        protocol: None,
    };

    fn fragments() -> Vec<u8> {
        let (a, b) = ([10, 0, 0, 1], [10, 0, 0, 2]);
        let mut tcp = Tcp::new(40000, 502);
        tcp.flags = 0x18;
        tcp.sequence = 1;
        let segment = tcp.segment_ipv4(a, b, b"abcdefgh");
        let ethernet = Ethernet::new(ETHERTYPE_IPV4).vlan(23);
        let head = Ipv4::new(a, b, 6).fragment(0, true).packet(&segment[..24]);
        let tail = Ipv4::new(a, b, 6)
            .fragment(24, false)
            .packet(&segment[24..]);
        PcapNg::new()
            .interface(1, 0)
            .interface_with_resolution(1, 0, 9)
            .packet(0, 1, &ethernet.frame(&head))
            .packet(1, 1_001, &ethernet.frame(&tail))
            .bytes()
    }

    #[test]
    fn scope_precedes_reassembly_but_packet_ids_clocks_and_spans_are_physical() {
        let capture = fragments();
        for tunnels in [None, Config::default().tunnels] {
            let config = Config {
                tunnels,
                ..Config::default()
            };
            let original = analyze(&capture, config.clone()).unwrap();
            assert!(original.flows().is_empty());
            let joined = analyze_replay(&capture, config.clone(), &[LOGICAL; 2]).unwrap();
            assert_eq!(joined.flows().len(), 1);
            assert!(joined.fragment_notices.is_empty());
            let flow = &joined.flows()[0];
            let scope = &flow.key.scope;
            assert_eq!((scope.section, scope.interface), (7, 12));
            assert_eq!(scope.vlans, [23]);
            let bytes = &flow.streams[0].as_ref().unwrap().chunks[0].bytes;
            assert_eq!(bytes.data(), b"abcdefgh");
            assert_eq!(bytes.spans().len(), 2);
            for (i, span) in bytes.spans().iter().enumerate() {
                let input = &original.packets[i];
                assert_eq!(joined.packets[i].metadata, input.metadata);
                assert_eq!(input.id.frame, (i + 1) as u64);
                assert_eq!(span.packet, input.id);
                let start = span.packet.record_offset as usize
                    + input.metadata.data_offset
                    + span.packet_start;
                assert_eq!(
                    &capture[start..start + span.end - span.start],
                    &bytes.data()[span.start..span.end]
                );
            }
            for other in [
                ReplayFrame {
                    interface: 13,
                    ..LOGICAL
                },
                ReplayFrame {
                    section: 8,
                    ..LOGICAL
                },
                ReplayFrame {
                    epoch: 1,
                    ..LOGICAL
                },
            ] {
                let separate = analyze_replay(&capture, config.clone(), &[LOGICAL, other]).unwrap();
                assert!(separate.flows().is_empty());
                assert_eq!(separate.fragment_notices.len(), 2);
            }
        }
    }

    #[test]
    fn a_snapped_loss_witness_follows_its_logical_scope_and_keeps_its_packet_id() {
        let (a, b) = ([10, 0, 0, 1], [10, 0, 0, 2]);
        let frame = |seq, flags, data: &[u8]| {
            let mut tcp = Tcp::new(40000, 502);
            tcp.flags = flags;
            tcp.sequence = seq;
            let ip = Ipv4::new(a, b, 6).packet(&tcp.segment_ipv4(a, b, data));
            Ethernet::new(ETHERTYPE_IPV4).frame(&ip)
        };
        let syn = frame(10, 2, &[]);
        let capture = PcapNg::new()
            .interface(1, 0)
            .interface(1, syn.len() as u32)
            .packet(0, 1, &syn)
            .packet(1, 2, &frame(11, 0x18, b"snapped"))
            .bytes();
        for tunnels in [None, Config::default().tunnels] {
            let config = Config {
                tunnels,
                ..Config::default()
            };
            let same = analyze_replay(&capture, config.clone(), &[LOGICAL; 2]).unwrap();
            assert_eq!(same.flows()[0].uncertain_payload, Some(same.packets[1].id));
            let other = ReplayFrame {
                epoch: 1,
                ..LOGICAL
            };
            let split = analyze_replay(&capture, config, &[LOGICAL, other]).unwrap();
            assert_eq!(split.flows()[0].uncertain_payload, None);
        }
    }

    #[test]
    fn replay_requires_one_mapping_per_packet_and_none_for_metadata() {
        let capture = fragments();
        for count in [0, 1, 3] {
            let e = analyze_replay(&capture, Config::default(), &vec![LOGICAL; count]).unwrap_err();
            assert_eq!(
                (e.code, e.field),
                (ErrorCode::SourceMismatch, "replay_frames")
            );
        }
        let empty = PcapNg::new().interface(1, 0).bytes();
        let a = analyze_replay(&empty, Config::default(), &[]).unwrap();
        assert_eq!(a.metadata_records, 2);
    }

    #[test]
    fn pairing_cut_preserves_the_stream_and_uses_message_completion_order() {
        let capture = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");
        for cut in [4, 5] {
            let mut frames = [LOGICAL; 7];
            for frame in &mut frames[cut..] {
                frame.pairing_epoch = 1;
            }
            let a = analyze_replay(capture, Config::default(), &frames).unwrap();
            assert_eq!(a.flows().len(), 1);
            let verdicts: Vec<_> = a.transactions.iter().map(|t| t.verdict).collect();
            if cut == 4 {
                assert_eq!(verdicts, [Verdict::Pair]);
            } else {
                assert_eq!(verdicts, [Verdict::Unanswered, Verdict::Orphan]);
            }
        }
    }

    #[test]
    fn a_boundary_splits_the_tcp_flow_and_prevents_cross_epoch_pairing() {
        let capture = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");
        let mut frames = [LOGICAL; 7];
        let whole = analyze_replay(capture, Config::default(), &frames).unwrap();
        assert_eq!(whole.flows().len(), 1);
        assert!(whole
            .transactions
            .iter()
            .any(|t| t.verdict == Verdict::Pair));
        for frame in &mut frames[5..] {
            frame.epoch = 1;
        }
        let split = analyze_replay(capture, Config::default(), &frames).unwrap();
        assert_eq!(split.flows().len(), 2);
        assert!(split.flows()[1].midstream);
        assert!(split
            .transactions
            .iter()
            .all(|t| t.verdict != Verdict::Pair));
        for (i, flow) in split.flows().iter().enumerate() {
            assert!(flow.packets.iter().all(|p| (p.frame > 5) == (i == 1)));
        }
    }

    #[test]
    fn a_message_beside_a_cut_can_have_its_partner_there() {
        let capture = include_bytes!("../../../../fixtures/semantics/modbus_fc23_split.pcap");
        let elsewhere = [Side::Response, Side::Request].map(Verdict::MissingInOtherFlow);
        let here = [Verdict::Unanswered, Verdict::Orphan];
        // Packets can be missing there, or nobody could tell which connection they belong to.
        for (cut, expected) in [(true, elsewhere), (false, [here[0], elsewhere[1]])] {
            let mut frames = [LOGICAL; 7];
            for frame in &mut frames[5..] {
                frame.epoch = 1;
            }
            frames[..5].iter_mut().for_each(|frame| frame.cut = cut);
            let analysis = analyze_replay(capture, Config::default(), &frames).unwrap();
            let verdicts: Vec<_> = analysis.transactions.iter().map(|t| t.verdict).collect();
            assert_eq!(verdicts, expected);
        }
        // The capture can end after a cut too. Only what still waits then can be there.
        let mut frames = [ReplayFrame {
            cut: true,
            ..LOGICAL
        }; 7];
        let analysis = analyze_replay(capture, Config::default(), &frames).unwrap();
        assert!(analysis
            .transactions
            .iter()
            .any(|t| t.verdict == Verdict::Pair));
        frames[6].pairing_epoch = 1;
        let analysis = analyze_replay(capture, Config::default(), &frames).unwrap();
        assert!(analysis
            .transactions
            .iter()
            .all(|t| t.verdict != Verdict::Pair));
    }

    /// The network can deliver a packet of the handshake once more, at any time.
    #[test]
    fn a_copy_of_the_handshake_in_a_later_part_begins_no_connection() {
        let ends = [([10, 0, 0, 1], 40000), ([10, 0, 0, 2], 502)];
        let mut capture = PcapNg::new().interface(1, 0);
        let mut packets = 0;
        let mut next = [9001, 5001];
        let mut send = |side: usize, flags: u8, sequence: Option<u32>, data: &[u8]| {
            let [(from, port), (to, to_port)] = [ends[side], ends[1 - side]];
            let mut tcp = Tcp::new(port, to_port);
            tcp.flags = flags;
            tcp.sequence = sequence.unwrap_or(next[side]);
            tcp.acknowledgment = next[1 - side];
            let segment = tcp.segment_ipv4(from, to, data);
            let frame =
                Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(from, to, 6).packet(&segment));
            packets += 1;
            capture = std::mem::take(&mut capture).packet(0, packets, &frame);
            next[side] += data.len() as u32;
        };
        for id in 0..4u8 {
            if id == 2 {
                send(0, 0x02, Some(0), &[]);
                send(1, 0x12, Some(0), &[]);
            }
            send(0, 0x18, None, &[0, id, 0, 0, 0, 6, 1, 3, 0, 9, 0, 1]);
            send(1, 0x18, None, &[0, id, 0, 0, 0, 5, 1, 3, 2, 0, id]);
        }
        let capture = capture.bytes();
        // An opening packet that nothing goes on from takes nothing from the connection.
        for (resumes, flows, pairs) in [(true, 1, 4), (false, 2, 4)] {
            let mut frames = vec![LOGICAL; packets as usize];
            frames[0].resumes = resumes;
            let analysis = analyze_replay(&capture, Config::default(), &frames).unwrap();
            assert_eq!(analysis.flows().len(), flows);
            let paired = analysis
                .transactions
                .iter()
                .filter(|t| t.requests.len() == 1 && t.responses.len() == 1);
            assert_eq!(paired.count(), pairs, "{resumes}");
        }
    }

    #[test]
    fn section_aliases_do_not_collide_with_later_declarations_or_other_epochs() {
        let frames = [
            ReplayFrame {
                epoch: 1,
                ..LOGICAL
            },
            ReplayFrame {
                epoch: 2,
                ..LOGICAL
            },
            ReplayFrame {
                section: u32::MAX,
                ..LOGICAL
            },
            ReplayFrame {
                section: 0,
                ..LOGICAL
            },
            ReplayFrame {
                section: 0,
                epoch: 1,
                ..LOGICAL
            },
            LOGICAL,
            ReplayFrame {
                epoch: 1,
                ..LOGICAL
            },
        ];
        let mut scopes = Scopes::new(&frames, frames.len()).unwrap();
        let ids: Vec<_> = (1..=7).map(|n| scopes.next(n).unwrap()).collect();
        assert_eq!(ids[0], ids[6]);
        assert_eq!(ids[2..4], [(u32::MAX, 12), (0, 12)]);
        assert_eq!(ids[5], (7, 12));
        assert_eq!(ids.into_iter().collect::<BTreeSet<_>>().len(), 6);
    }
}
