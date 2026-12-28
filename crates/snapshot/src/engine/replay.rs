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
    /// The side of a declared line, if the packet comes from one.
    pub line: Option<OnLine>,
}

/// A packet of a line whose two directions come in on two interfaces.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OnLine {
    /// Whether it is the second one.
    pub second: bool,
    /// The VLAN stack that the line has in the place of the one in the packet.
    pub vlans: Option<Vlans>,
    /// How far apart the clocks of the two sides can be.
    pub tolerance_ns: u64,
}

/// A VLAN stack, from the outside in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vlans {
    tags: [u16; 8],
    len: u8,
}

impl Vlans {
    pub fn new(stack: &[u16]) -> Option<Self> {
        let mut tags = [0; 8];
        tags.get_mut(..stack.len())?.copy_from_slice(stack);
        Some(Self {
            tags,
            len: stack.len() as u8,
        })
    }

    pub fn stack(&self) -> &[u16] {
        &self.tags[..usize::from(self.len)]
    }
}

/// Both directions of a connection came in on one side, or one direction on both.
const SIDES: &str = "line_sides_disagree";
/// One side acknowledged what the other one cannot have sent by then.
const NUMBERS: &str = "line_numbers_disagree";
/// One side acknowledged something before it was sent, by more than the clocks may differ.
const CLOCKS: &str = "line_clocks_disagree";
/// Nothing contradicts the line, but the packets do not show either that a request and its
/// response belong together.
const UNPROVEN: &str = "line_sides_unproven";

/// Whether a connection contradicts the line that somebody declared. Then nobody knows which of
/// its packets belong together.
pub(crate) fn contradicts(flow: &FlowResult) -> bool {
    [SIDES, NUMBERS, CLOCKS]
        .iter()
        .any(|name| flow.anomalies.contains(name))
}

/// Whether the packets do not show that the two halves of a connection belong together.
pub(crate) fn unproven(flow: &FlowResult) -> bool {
    flow.apart.as_ref().is_some_and(|apart| !apart.shown)
}

/// Mark the connections that contradict their line.
pub(super) fn check_lines(
    flows: &mut [FlowResult],
    packets: &[super::PacketObservation],
    frames: &[ReplayFrame],
) {
    // Which sides each direction of a flow came in on.
    let mut seen: BTreeMap<usize, [[bool; 2]; 2]> = BTreeMap::new();
    for (packet, frame) in packets.iter().zip(frames) {
        if let (super::Disposition::Tcp { flow, direction }, Some(line)) =
            (&packet.disposition, frame.line)
        {
            seen.entry(*flow).or_default()[*direction][usize::from(line.second)] = true;
        }
    }
    for flow in flows {
        let Some(apart) = &flow.apart else {
            continue;
        };
        let [a, b] = seen.get(&flow.id).copied().unwrap_or_default();
        let sides = (0..2).any(|side| a[side] && b[side]) || [a, b].contains(&[true; 2]);
        let found = [
            (SIDES, sides),
            (NUMBERS, apart.numbers_disagree),
            (CLOCKS, apart.clocks_disagree),
        ];
        let found = found.into_iter().filter(|(_, found)| *found);
        flow.anomalies.extend(found.map(|(name, _)| name));
    }
}

/// On a line a pair is only possible unless the packets around it show that its two halves belong
/// together. Mark the connections where that is so.
pub(super) fn prove_pairs(
    flows: &mut [FlowResult],
    applications: &[super::ApplicationAnalysis],
    transactions: &mut [super::Transaction],
) {
    if flows.iter().all(|flow| flow.apart.is_none()) {
        return;
    }
    let messages: Vec<_> = applications
        .iter()
        .map(|a| a.data.message_packets())
        .collect();
    let packets = |refs: &[crate::correlate::MessageRef]| -> Vec<PacketId> {
        let ids = refs
            .iter()
            .flat_map(|r| &messages[r.application][r.message]);
        ids.copied().collect()
    };
    let mut unproven = BTreeSet::new();
    for t in transactions {
        let Some(apart) = flows.get(t.flow).and_then(|flow| flow.apart.as_ref()) else {
            continue;
        };
        if !apart.shown {
            unproven.insert(t.flow);
        }
        let possible = t.verdict.possible();
        if possible != t.verdict && !apart.pair(&packets(&t.requests), &packets(&t.responses)) {
            t.verdict = possible;
            if let Some((verdict, _)) = &mut t.modbus_pair {
                *verdict = possible;
            }
            unproven.insert(t.flow);
        }
    }
    for flow in flows {
        if unproven.contains(&flow.id) && !contradicts(flow) {
            flow.anomalies.push(UNPROVEN);
        }
    }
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
            line_ns: frames
                .get(first.frame as usize - 1)
                .and_then(|frame| Some(frame.line?.tolerance_ns)),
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
    /// before it, and a closed one has none after it. On a line the other half can be of another
    /// connection, and then the right one is elsewhere.
    pub(super) fn goes_on(&self, flow: &FlowResult) -> [bool; 2] {
        if unproven(flow) {
            return [true; 2];
        }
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

    /// The section and interface of the next packet, and what a declared line says of it.
    pub(super) fn next(&mut self, frame: u64) -> Result<(u32, u32, Option<OnLine>)> {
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
        Ok((section, f.interface, f.line))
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
    use crate::engine::{analyze, analyze_replay, Analysis, Config};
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
        line: None,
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
        assert_eq!(ids[2..4], [(u32::MAX, 12, None), (0, 12, None)]);
        assert_eq!(ids[5], (7, 12, None));
        let places = ids
            .into_iter()
            .map(|(section, interface, _)| (section, interface));
        assert_eq!(places.collect::<BTreeSet<_>>().len(), 6);
    }

    /// A device that a computer polls. Each packet has a direction, its numbers and its time.
    #[derive(Clone)]
    struct Sent {
        way: usize,
        flags: u8,
        numbers: [u32; 2],
        data: Vec<u8>,
        micros: i64,
    }

    /// How a connection goes: from where each side counts, how many registers the replies have,
    /// how many requests wait at a time, and whether its start is there.
    #[derive(Clone)]
    struct Talk {
        first: [u32; 2],
        registers: Vec<u8>,
        waiting: usize,
        opens: bool,
        acknowledges: bool,
    }

    impl Talk {
        fn new(first: [u32; 2], registers: &[u8]) -> Self {
            Self {
                first,
                registers: registers.to_vec(),
                waiting: 1,
                opens: true,
                acknowledges: true,
            }
        }

        fn packets(&self) -> Vec<Sent> {
            let mut next = self.first;
            let mut all: Vec<Sent> = Vec::new();
            let mut send = |way: usize, flags: u8, data: Vec<u8>| {
                let mine = next[way];
                let theirs = if flags == 0x02 { 0 } else { next[1 - way] };
                next[way] = mine
                    .wrapping_add(data.len() as u32)
                    .wrapping_add(u32::from(flags & 0x02 != 0));
                all.push(Sent {
                    way,
                    flags,
                    numbers: [mine, theirs],
                    data,
                    micros: 1_000 * all.len() as i64,
                });
            };
            if self.opens {
                for (way, flags) in [(0, 0x02), (1, 0x12), (0, 0x10)] {
                    send(way, flags, vec![]);
                }
            }
            let mut id = 0u8;
            for some in self.registers.chunks(self.waiting) {
                for (n, count) in some.iter().enumerate() {
                    let id = id + n as u8;
                    send(0, 0x18, vec![0, id, 0, 0, 0, 6, 1, 3, 0, 9, 0, *count]);
                }
                for count in some {
                    let bytes = 2 * *count;
                    let mut data = vec![0, id, 0, 0, 0, 3 + bytes, 1, 3, bytes];
                    data.resize(data.len() + usize::from(bytes), id);
                    send(1, 0x18, data);
                    if self.acknowledges {
                        send(0, 0x10, vec![]);
                    }
                    id += 1;
                }
            }
            all
        }
    }

    /// Record packets on a line. `side` says for each one on which side, or that it was lost.
    fn on_a_line(packets: &[Sent], side: impl Fn(usize, &Sent) -> Option<usize>) -> Analysis {
        recorded(packets, side, true)
    }

    fn recorded(
        packets: &[Sent],
        side: impl Fn(usize, &Sent) -> Option<usize>,
        line: bool,
    ) -> Analysis {
        let ends = [([10, 0, 0, 1], 40000), ([10, 0, 0, 2], 502)];
        let mut capture = PcapNg::new().interface(1, 0).interface(1, 0);
        let mut frames = Vec::new();
        for (n, sent) in packets.iter().enumerate() {
            let Some(side) = side(n, sent) else {
                continue;
            };
            let [(from, port), (to, to_port)] = [ends[sent.way], ends[1 - sent.way]];
            let mut tcp = Tcp::new(port, to_port);
            tcp.flags = sent.flags;
            [tcp.sequence, tcp.acknowledgment] = sent.numbers;
            let segment = tcp.segment_ipv4(from, to, &sent.data);
            let frame =
                Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(from, to, 6).packet(&segment));
            let time = 1_000_000_000 + sent.micros;
            capture = capture.packet(side as u32, time as u64, &frame);
            frames.push(ReplayFrame {
                line: line.then_some(OnLine {
                    second: side == 1,
                    vlans: Vlans::new(&[7]),
                    tolerance_ns: 1_000_000_000,
                }),
                ..LOGICAL
            });
        }
        analyze_replay(&capture.bytes(), Config::default(), &frames).unwrap()
    }

    fn sure(analysis: &Analysis) -> usize {
        let sure = |t: &&crate::engine::Transaction| {
            matches!(t.verdict, Verdict::Pair | Verdict::PairByOrder)
        };
        analysis.transactions.iter().filter(sure).count()
    }

    fn told(analysis: &Analysis) -> Vec<&'static str> {
        let all = [SIDES, NUMBERS, CLOCKS, UNPROVEN].into_iter();
        all.filter(|name| {
            let mut flows = analysis.flows().iter();
            flows.any(|flow| flow.anomalies.contains(name))
        })
        .collect()
    }

    #[test]
    fn a_line_joins_its_sides_unless_the_packets_contradict_it() {
        let talk = Talk::new([9000, 5000], &[1; 4]);
        // The clocks may be a second apart, and each packet takes a millisecond.
        for (sides, stray, apart, anomaly) in [
            ([0, 1], None, 0, None),
            ([1, 0], None, 0, None),
            ([0, 1], None, 999_000, None),
            ([0, 1], None, -999_000, None),
            ([0, 1], None, 5_000_000, Some(CLOCKS)),
            ([0, 1], None, -5_000_000, Some(CLOCKS)),
            ([1, 0], None, 5_000_000, Some(CLOCKS)),
            ([0, 0], None, 0, Some(SIDES)),
            ([0, 1], Some(6), 0, Some(SIDES)),
        ] {
            let mut packets = talk.packets();
            for sent in &mut packets {
                sent.micros += apart * sent.way as i64;
            }
            let analysis = on_a_line(&packets, |n, sent| {
                Some(if stray == Some(n) {
                    1 - sides[sent.way]
                } else {
                    sides[sent.way]
                })
            });
            let [flow] = analysis.flows() else { panic!() };
            assert_eq!(flow.key.scope.vlans, [7]);
            assert_eq!(
                told(&analysis),
                Vec::from_iter(anomaly),
                "{sides:?} {stray:?} {apart}"
            );
            assert_eq!(sure(&analysis), if anomaly.is_some() { 0 } else { 4 });
        }
        // One direction on both sides, and the other one on none.
        let requests = |n: usize, sent: &Sent| (sent.way == 0).then_some(n % 2);
        assert!(told(&on_a_line(&talk.packets(), requests)).contains(&SIDES));
    }

    /// Requests of one connection and replies of another one with the same addresses.
    fn halves(ours: &Talk, theirs: &Talk) -> Vec<Sent> {
        let of = |talk: &Talk, way: usize| {
            let all = talk.packets().into_iter();
            all.filter(move |sent| sent.way == way)
        };
        let mut packets: Vec<_> = of(ours, 0).chain(of(theirs, 1)).collect();
        packets.sort_by_key(|sent| sent.micros);
        packets
    }

    const CASES: usize = 2_000;

    /// The numbers from which a generator of small random numbers goes on.
    fn random(state: &mut u64, below: u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state % below
    }

    #[test]
    fn halves_of_two_connections_give_no_certain_pair() {
        const HALF: u32 = 1 << 31;
        let near = [
            0, 1, 2, 5, 11, 12, 22, 24, 36, 100, 1_000, 20_000, 5_000_000,
        ];
        let far = [
            900_000_000,
            2_000_000_000,
            3_000_000_000,
            HALF - 1,
            HALF,
            HALF + 1,
        ];
        let mut apart: Vec<u32> = near.iter().chain(&far).copied().collect();
        apart.extend(near.iter().map(|n: &u32| n.wrapping_neg()));
        let mut state = 20_261_227;
        let (mut cases, mut marked, mut port) = (0, 0, 0);
        // Near zero and near half the numbers, so that some of them go over the end.
        for first in [
            [9_000, 5_000],
            [u32::MAX - 50, HALF - 40],
            [HALF - 60, u32::MAX - 30],
        ] {
            for (client, server) in apart
                .iter()
                .flat_map(|a| apart.iter().map(move |b| (*a, *b)))
            {
                if (client, server) == (0, 0) {
                    continue;
                }
                // Most of these fit only if the clients count alike.
                for kind in 0..if client == 0 { 8 } else { 1 } {
                    let mut random = |below| random(&mut state, below);
                    let kind = if client == 0 { kind } else { random(8) };
                    let mut sizes = |same: bool| {
                        (0..12)
                            .map(|_| if same { 1 } else { 1 + random(3) as u8 })
                            .collect::<Vec<_>>()
                    };
                    let ours = Talk {
                        opens: kind & 1 != 0,
                        acknowledges: kind & 2 != 0,
                        ..Talk::new(first, &sizes(kind & 4 == 0))
                    };
                    let theirs = Talk {
                        first: [first[0].wrapping_add(client), first[1].wrapping_add(server)],
                        registers: sizes(kind & 4 == 0),
                        ..ours.clone()
                    };
                    let packets = halves(&ours, &theirs);
                    let lossy = random(2) == 1;
                    let lost: Vec<_> = packets.iter().map(|_| lossy && random(8) == 0).collect();
                    let here = |n: usize, sent: &Sent| (!lost[n]).then_some(sent.way);
                    let analysis = on_a_line(&packets, here);
                    port += usize::from(sure(&recorded(&packets, here, false)) > 0);
                    assert_eq!(
                        sure(&analysis),
                        0,
                        "{first:?} {client} {server} {kind} {lossy}"
                    );
                    cases += 1;
                    marked += usize::from(!told(&analysis).is_empty());
                }
            }
        }
        assert!(
            marked > cases * 9 / 10 && port > 0,
            "{marked} {port} of {cases}"
        );
    }

    /// The clients count alike, as those do that always begin with the same number. The replies
    /// then answer the requests of both. Only a reply that has the numbers of the right one can
    /// be taken for it, because nobody could tell those two apart.
    #[test]
    fn a_reply_of_another_device_is_certain_only_with_all_numbers_of_the_right_one() {
        let mut state = 4_711;
        let (mut wrong, mut alike, mut unseen) = (0, 0, 0);
        for case in 0..CASES {
            let mut random = |below| random(&mut state, below);
            let mut sizes = || (0..12).map(|_| 1 + random(3) as u8).collect::<Vec<_>>();
            let (ours, theirs) = (sizes(), sizes());
            let ours = Talk {
                waiting: 1 + random(3) as usize,
                opens: random(2) == 0,
                acknowledges: random(2) == 0,
                ..Talk::new([9_000, u32::MAX - 60], &ours)
            };
            let theirs = Talk {
                first: [
                    9_000,
                    (u32::MAX - 60)
                        .wrapping_add(random(81) as u32)
                        .wrapping_sub(40),
                ],
                registers: if random(4) == 0 {
                    ours.registers.clone()
                } else {
                    theirs
                },
                ..ours.clone()
            };
            let packets = halves(&ours, &theirs);
            let right: Vec<_> = ours.packets().into_iter().filter(|s| s.way == 1).collect();
            let lossy = random(2) == 1;
            let kept: Vec<_> = (packets
                .iter()
                .filter(|_| !(lossy && random(8) == 0))
                .cloned())
            .collect();
            wrong += sure(&recorded(&kept, |_, sent| Some(sent.way), false));
            let analysis = on_a_line(&kept, |_, sent| Some(sent.way));
            for t in analysis
                .transactions
                .iter()
                .filter(|t| t.verdict == Verdict::Pair)
            {
                let reply = t.responses[0];
                let packets = analysis.applications()[reply.application]
                    .data
                    .message_packets();
                let reply = &kept[packets[reply.message][0].frame as usize - 1];
                // The second byte is the number of the exchange.
                let same = right
                    .iter()
                    .find(|sent| sent.data.get(1) == reply.data.get(1));
                // Several replies can take as many bytes as the right ones together. Only what the
                // client acknowledges between them shows that.
                let hidden = ours.waiting > 1 && (lossy || !ours.acknowledges);
                let equal = same.unwrap().numbers == reply.numbers;
                assert!(equal || hidden, "{case}");
                alike += 1;
                unseen += usize::from(!equal);
            }
        }
        assert!(wrong > 50 * alike && unseen < 5, "{wrong} {alike} {unseen}");
    }

    #[test]
    fn two_halves_of_one_connection_have_the_pairs_of_one_port() {
        let mut state = 7;
        let (mut all, mut fewer) = (0, 0);
        for case in 0..400 {
            let mut random = |below| random(&mut state, below);
            let first = [random(1 << 32) as u32, random(1 << 32) as u32];
            let registers: Vec<_> = (0..20).map(|_| 1 + random(3) as u8).collect();
            let talk = Talk {
                waiting: 1 + case % 4,
                opens: case % 3 != 0,
                acknowledges: case % 5 != 0,
                ..Talk::new(first, &registers)
            };
            let mut packets = talk.packets();
            let apart = random(1_990_000) as i64 - 995_000;
            for sent in &mut packets {
                sent.micros += apart * sent.way as i64;
            }
            let lossy = random(2) == 1;
            let lost: Vec<_> = packets.iter().map(|_| lossy && random(8) == 0).collect();
            let here = |n: usize, sent: &Sent| (!lost[n]).then_some(sent.way);
            let line = on_a_line(&packets, here);
            let port = recorded(&packets, here, false);
            assert!(
                told(&line).iter().all(|name| *name == UNPROVEN),
                "{case}: {:?}",
                told(&line)
            );
            assert!(sure(&line) <= sure(&port));
            all += sure(&port);
            fewer += sure(&port) - sure(&line);
            if !lossy {
                assert_eq!(sure(&line), sure(&port), "{case}");
            }
        }
        assert!(all > 1_000 && fewer <= all / 100, "{fewer} of {all}");
    }
}
