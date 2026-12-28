//! A plan that goes on from a state is the same as one that read every packet itself, wherever
//! the earlier one stopped and whatever the connection did.
use super::*;
use pcap_evidence_core::time::{Resolution, Timestamp};
use pcap_evidence_index::range::{MetadataEntry, MetadataKind, PacketEntry};
use pcap_evidence_testkit::{
    dnp3::link_frame,
    modbus::adu,
    packet::{Ethernet, Ipv4, Tcp, ETHERTYPE_IPV4},
};

const MODBUS: u16 = 502;
const DNP3: u16 = 20000;
const SESSION: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A small deterministic generator (xorshift).
struct Random(u64);
impl Random {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// A request to read something, or its response. The identifiers of some of them are the same.
fn message(port: u16, side: usize, id: u16) -> Vec<u8> {
    match port {
        MODBUS => adu(id, 1, [&[3, 0, 9, 0, 1][..], &[3, 2, 0, 7]][side]),
        DNP3 => {
            // Another station for every 16 numbers.
            let (station, control) = (10 + id / 16, 0xc0 | (id % 16) as u8);
            let answer = [control, 129, 0, 0, 30, 2, 0, 0, 0, 1, 7, 0];
            if side == 0 {
                let read = [0xc0, control, 1, 60, 2, 6];
                return link_frame(0xc4, station, 1, &read);
            }
            // Some are too long for one frame.
            let frame =
                |head: u8, part: &[u8]| link_frame(0x44, 1, station, &[&[head][..], part].concat());
            match id % 5 {
                0 => [frame(0x40, &answer[..7]), frame(0x81, &answer[7..])].concat(),
                _ => frame(0xc0, &answer),
            }
        }
        _ => {
            let cause = [6, 7][side];
            // Some are of a type that nobody knows.
            let kind = if id % 11 == 7 { 200 } else { 45 };
            let [low, high] = id.to_le_bytes();
            vec![
                0x68, 14, 0, 0, 0, 0, kind, 1, cause, 0, 1, 0, low, high, 0, 1,
            ]
        }
    }
}

/// Packets of a client with port 41000 and a server with the port of its protocol.
struct Line {
    port: u16,
    /// The last byte of the address of each.
    hosts: [u8; 2],
    random: Random,
    sequence: [u32; 2],
    asked: Vec<u16>,
    sent: Vec<(usize, u32, Vec<u8>)>,
    packets: Vec<Packet>,
    /// Which kinds of trouble it has.
    kinds: [u64; 3],
}

impl Line {
    fn frame(&mut self, data: Vec<u8>) {
        let frame = self.packets.len() as u64 + 1;
        let entry = PacketEntry {
            frame,
            record_offset: 0,
            record_length: 0,
            data_offset: 0,
            block: 0,
            timestamp: true,
            record_sha256: [0; 32],
        };
        let interface = MetadataEntry {
            kind: MetadataKind::Interface,
            record_offset: 0,
            record_length: 0,
            record_sha256: [0; 32],
            section: 0,
            interface: 0,
            link_type: 1,
            snaplen: 0,
            resolution: None,
            offset_seconds: 0,
        };
        // Sometimes the clock steps back, and some packets have no time.
        let time = (self.random.below(40) > 0).then(|| Timestamp {
            ticks: 1000 * frame - self.random.below(1500).min(frame),
            resolution: Resolution::Decimal(9),
            offset_seconds: 0,
        });
        self.packets.push(Packet {
            member: 1,
            entry,
            interface,
            time,
            original_len: data.len() as u32,
            data,
        });
    }

    fn ip(&self, side: usize, sequence: u32, flags: u8, payload: &[u8]) -> (Ipv4, Vec<u8>) {
        let [client, server] = self.hosts.map(|host| [192, 0, 2, host]);
        let ends = [(client, 41000), (server, self.port)];
        let ((from, from_port), (to, to_port)) = (ends[side], ends[1 - side]);
        let segment = Tcp {
            sequence,
            acknowledgment: self.sequence[1 - side],
            flags,
            ..Tcp::new(from_port, to_port)
        }
        .segment_ipv4(from, to, payload);
        (Ipv4::new(from, to, 6), segment)
    }

    fn packet(&mut self, side: usize, sequence: u32, flags: u8, payload: &[u8]) {
        let (ip, segment) = self.ip(side, sequence, flags, payload);
        self.frame(Ethernet::new(ETHERTYPE_IPV4).frame(&ip.packet(&segment)));
    }

    fn send(&mut self, side: usize, bytes: &[u8]) {
        let sequence = self.sequence[side];
        self.sent.push((side, sequence, bytes.to_vec()));
        self.packet(side, sequence, 0x18, bytes);
        self.sequence[side] = sequence.wrapping_add(bytes.len() as u32);
    }

    fn message(&mut self, side: usize, id: u16) {
        let bytes = message(self.port, side, id);
        let cut = 1 + self.random.below(bytes.len() as u64 - 1) as usize;
        match self.random.below(12) {
            0 => {
                self.send(side, &bytes[..cut]);
                self.send(side, &bytes[cut..]);
            }
            1 => {
                let next = message(self.port, side, id + 1000);
                self.send(side, &[bytes, next].concat());
            }
            _ => self.send(side, &bytes),
        }
    }

    fn syn(&mut self) {
        self.sequence = [self.random.below(1 << 32) as u32, u32::MAX - 40];
        self.packet(0, self.sequence[0], 2, &[]);
        self.sequence[0] = self.sequence[0].wrapping_add(1);
        self.packet(1, self.sequence[1], 0x12, &[]);
        self.sequence[1] = self.sequence[1].wrapping_add(1);
        self.asked.clear();
    }

    /// Something that disturbs whoever reads along.
    fn trouble(&mut self) {
        let side = self.random.below(2) as usize;
        let old = self.random.below(self.sent.len().clamp(1, 12) as u64) as usize;
        let old = self.sent.iter().rev().nth(old).cloned();
        let kind = self.kinds[self.random.below(3) as usize];
        match (kind, old) {
            // Lost by the capture, or by the network.
            (0, _) => self.sequence[side] = self.sequence[side].wrapping_add(12),
            (1, _) => drop(self.packets.pop()),
            // Sent again, whole or with other bytes.
            (2 | 3, Some((side, sequence, bytes))) => self.packet(side, sequence, 0x18, &bytes),
            (4, Some((side, sequence, mut bytes))) => {
                bytes[0] ^= 1;
                self.packet(side, sequence, 0x18, &bytes);
            }
            (5 | 6, _) if self.packets.len() > 1 => {
                let last = self.packets.len() - 1;
                self.packets.swap(last - 1, last);
            }
            (7, _) => self.syn(),
            (8, _) => self.packet(side, self.sequence[side], 0x11, &[]),
            (9, _) => self.packet(side, self.sequence[side], 0x14, b"x"),
            (10, _) => self.send(side, b"\x00\x01\x00\x07garbage"),
            (11, _) => self.frame(vec![0xff; 30]),
            (12, _) => {
                let (mut ip, segment) = self.ip(side, self.sequence[side], 0x18, &[0; 40]);
                ip.identification = self.random.below(3) as u16;
                let at = 24 * self.random.below(2) as usize;
                let ip = ip.fragment(at, at == 0).packet(&segment[at..][..24]);
                self.frame(Ethernet::new(ETHERTYPE_IPV4).frame(&ip));
            }
            (13, _) => {
                self.message(side, 77);
                let packet = self.packets.last_mut().unwrap();
                packet.data.truncate(packet.data.len() - 3);
            }
            // The server answers what nobody asked, or acknowledges what nobody sent.
            (14, _) => self.message(1, 99),
            (15, _) => {
                let sequence = self.sequence[1 - side];
                self.sequence[1 - side] = sequence.wrapping_add(500);
                self.packet(side, self.sequence[side], 0x10, &[]);
                self.sequence[1 - side] = sequence;
            }
            _ => {}
        }
    }

    /// `quiet` out of a hundred steps are polls.
    fn new(seed: u64, steps: u64, quiet: u64) -> Self {
        Self::between([1, 2], seed, steps, quiet)
    }

    fn between(hosts: [u8; 2], seed: u64, steps: u64, quiet: u64) -> Self {
        let mut line = Self {
            port: [MODBUS, DNP3, 2404][seed as usize % 3],
            hosts,
            random: Random::new(seed),
            sequence: [5, 6],
            asked: Vec::new(),
            sent: Vec::new(),
            packets: Vec::new(),
            kinds: [0; 3],
        };
        line.kinds = [0; 3].map(|_| line.random.below(16));
        if line.random.below(8) > 0 {
            line.syn();
        }
        let depth = 1 + line.random.below(9);
        let identifiers = 1 + line.random.below(40) as u16;
        for step in 0..steps {
            if line.random.below(100) >= quiet {
                line.trouble();
            }
            line.asked.push(step as u16 % identifiers);
            line.message(0, step as u16 % identifiers);
            // Some never get an answer, and some much later.
            while line.asked.len() as u64 >= depth {
                let next = line.random.below(3).min(line.asked.len() as u64 - 1) as usize;
                let id = line.asked.remove(next);
                if line.random.below(30) > 0 {
                    line.message(1, id);
                }
            }
            if line.random.below(3) == 0 {
                line.packet(0, line.sequence[0], 0x10, &[]);
            }
        }
        line
    }
}

fn size(random: &mut Random) -> Size {
    Size {
        packets: 1 + random.below(50),
        payload_bytes: 1 + random.below(500),
    }
}

fn reload(divider: &Divider) -> Divider {
    let state = divider.save(SESSION, 7).unwrap();
    let (again, through) = Divider::new(divider.size).load(&state, SESSION).unwrap();
    assert_eq!(through, 7);
    assert_eq!(again.save(SESSION, 7).unwrap(), state);
    again
}

#[test]
fn a_plan_that_goes_on_is_the_one_that_read_everything() {
    let mut seen = BTreeMap::new();
    for seed in 1..=60 {
        for quiet in [99, 80] {
            let line = Line::new(seed, 80, quiet);
            let random = &mut Random::new(seed);
            let size = size(random);
            let (mut whole, mut often) = (Divider::new(size), Divider::new(size));
            for packet in &line.packets {
                if random.below(150) == 0 {
                    whole.reader.cut();
                    often.reader.cut();
                }
                whole.push(packet);
                often.push(packet);
                often = reload(&often);
            }
            (whole.severed, often.severed) = (seed % 2 == 0, seed % 2 == 0);
            often = reload(&often);
            assert_eq!(
                often.save(SESSION, 7).unwrap(),
                whole.save(SESSION, 7).unwrap()
            );
            for row in &whole.parts {
                let start = match &row.start {
                    None => "beginning",
                    Some(Ok(_)) => "certain",
                    Some(Err(reason)) => reason,
                };
                *seen.entry(start).or_insert(0) += 1;
            }
            assert_eq!(
                often.document(SESSION).encode(),
                whole.document(SESSION).encode()
            );
        }
    }
    // The connections above have nearly everything that a plan can say.
    assert!(seen.len() > 10, "{seen:?}");
}

/// The second request never gets a response. The capture can lack something long after it, or after
/// the last packet. Later packets show that it lacks nothing, and the part that begins far enough
/// from the cut is certain again.
#[test]
fn only_the_parts_near_a_cut_are_uncertain_and_what_waited_can_be_answered_there() {
    let plan = |cut: Option<usize>, severed| {
        let mut line = Line::new(3, 0, 100);
        for id in 0..200 {
            line.send(0, &message(MODBUS, 0, id));
            if id != 1 {
                line.send(1, &message(MODBUS, 1, id));
            }
        }
        let mut divider = Divider::new(Size {
            packets: 20,
            payload_bytes: 10_000,
        });
        for (n, packet) in line.packets.iter().enumerate() {
            if cut == Some(n) {
                divider.reader.cut();
            }
            divider.push(packet);
        }
        divider.severed = severed;
        let text = divider.document(SESSION).encode();
        let parts: Vec<_> = text.split(r#""first":""#).map(str::to_owned).collect();
        parts
    };
    let count = |parts: &[String], what: &str| {
        let has = |part: &&String| part.contains(what);
        parts.iter().filter(has).count()
    };
    let (none, some) = (r#""later":"none""#, r#""later":"?"#);
    let whole = plan(None, false);
    assert_eq!(count(&whole, some), 0);
    let severed = plan(None, true);
    assert_eq!(count(&severed, none), count(&whole, none) - 1);
    assert_eq!(count(&severed, some), 1);
    let cut = plan(Some(199), false);
    assert_eq!(count(&cut, some), 1);
    let differ = whole.iter().zip(&cut).skip(2);
    let differ: Vec<_> = differ
        .filter(|(whole, cut)| whole != cut)
        .map(|(_, cut)| cut.split('"').next().unwrap())
        .collect();
    // Those that show it. Their start counts whatever waits there.
    assert_eq!(differ, ["160", "180", "200", "220"]);
    // It is where they begin, because the replay sees the cut itself.
    let start = |part: &String| -> Vec<String> {
        let text = part.split(r#""start":"#).nth(1).unwrap();
        let numbers = text.split([',', '"']).filter(|text| !text.is_empty());
        numbers.take(2).map(str::to_owned).collect()
    };
    let starts = |parts: &[String]| parts.iter().skip(1).map(start).collect::<Vec<_>>();
    assert_eq!(starts(&whole), starts(&cut));
    assert_eq!(whole.len(), cut.len());
}

/// Every request has the same number. Nobody waits any longer for the missing packet once 64 others
/// wait for it: the responses for their request, or the later packets of its side.
#[test]
fn a_part_begins_where_everything_is_certain_again_after_a_loss() {
    for (lost, first) in [(100, "230"), (101, "232")] {
        let mut line = Line::new(3, 0, 100);
        for n in 0..300 {
            line.send(n % 2, &message(MODBUS, n % 2, 1));
        }
        line.packets.remove(lost);
        let mut divider = Divider::new(Size::default());
        for packet in &line.packets {
            divider.push(packet);
            divider = reload(&divider);
        }
        let text = divider.document(SESSION).encode();
        let firsts = text.split(r#""first":""#).skip(1);
        let firsts: Vec<_> = firsts.map(|part| part.split('"').next().unwrap()).collect();
        assert_eq!(firsts, ["1", first]);
        // Only the start of the session has none.
        assert_eq!(text.matches(r#""start":null"#).count(), 1);
        assert_eq!(text.matches(r#""start_unverified":null"#).count(), 2);
    }
}

/// The capture lacks the first response, and shows that very early. A part that begins right after
/// that would show the start of the session, and everything after the loss would be uncertain in it.
#[test]
fn no_part_begins_so_early_that_it_shows_the_start_of_the_session() {
    let mut line = Line::new(3, 0, 100);
    let requests = (0..70).flat_map(|id| message(MODBUS, 0, id));
    line.send(0, &requests.collect::<Vec<_>>());
    let first = line.packets.len();
    (0..70).for_each(|id| line.send(1, &message(MODBUS, 1, id)));
    for id in 70..200 {
        line.send(0, &message(MODBUS, 0, id));
        line.send(1, &message(MODBUS, 1, id));
    }
    line.packets.remove(first);
    let mut divider = Divider::new(Size::default());
    line.packets.iter().for_each(|packet| divider.push(packet));
    let again = |step: &Step| step.before.is_ok();
    let lost = divider.reader.steps.iter().position(|step| !again(step));
    let after = &divider.reader.steps[lost.unwrap()..];
    assert!(lost.unwrap() + after.iter().position(again).unwrap() < 96);
    let text = divider.document(SESSION).encode();
    let firsts = text.split(r#""first":""#).skip(1);
    let firsts: Vec<_> = firsts.map(|part| part.split('"').next().unwrap()).collect();
    assert_eq!(firsts, ["1", "98"]);
}

/// A response comes long after its request. If a packet is missing after it, another response with
/// the same number can be to a request that nobody saw.
#[test]
fn a_start_says_what_a_late_response_reads_only_if_nothing_is_missing() {
    for (lost, says) in [(None, true), (Some(130), false)] {
        let mut line = Line::new(3, 0, 100);
        line.send(0, &message(MODBUS, 0, 500));
        for id in 0..200 {
            line.send(0, &message(MODBUS, 0, id));
            line.send(1, &message(MODBUS, 1, id));
            if id == 60 {
                line.send(1, &message(MODBUS, 1, 500));
            }
        }
        lost.map(|at| line.packets.remove(at));
        let mut divider = Divider::new(Size {
            packets: 100,
            payload_bytes: 10_000,
        });
        line.packets.iter().for_each(|packet| divider.push(packet));
        let text = divider.document(SESSION).encode();
        assert!(text.contains(",500:1:3"));
        assert_eq!(text.contains(",500:1:3:"), says);
    }
}

#[test]
fn a_damaged_state_is_refused_or_harmless() {
    let mut refused = 0;
    for seed in 1..=100 {
        let line = Line::new(seed, 80, [99, 70][seed as usize % 2]);
        let random = &mut Random::new(seed);
        let size = size(random);
        let mut divider = Divider::new(size);
        let (before, after) = line.packets.split_at(line.packets.len() / 2);
        before.iter().for_each(|packet| divider.push(packet));
        let state = divider.save(SESSION, 7).unwrap();
        for _ in 0..40 {
            let mut state = state.clone();
            let at = random.below(state.len() as u64) as usize;
            match random.below(5) {
                0 => state.truncate(at),
                1 => state.push(0),
                // The largest number, for example of packets, to which one more is added.
                2 => state
                    .iter_mut()
                    .skip(at)
                    .take(8)
                    .for_each(|byte| *byte = 255),
                _ => state[at] ^= 1 << random.below(8),
            }
            match Divider::new(size).load(&state, SESSION) {
                Err(_) => refused += 1,
                Ok((mut divider, _)) => {
                    after.iter().for_each(|packet| divider.push(packet));
                    divider.document(SESSION);
                }
            }
        }
    }
    assert!(refused > 1000, "{refused}");
}

/// One more must not end the program, wherever the largest number stands.
#[test]
fn the_largest_numbers_are_refused_or_harmless() {
    let line = Line::new(5, 24, 100);
    let size = Size {
        packets: 4,
        payload_bytes: 14_000,
    };
    let mut divider = Divider::new(size);
    let (before, after) = line.packets.split_at(line.packets.len() / 2);
    before.iter().for_each(|packet| divider.push(packet));
    let whole = divider.save(SESSION, 7).unwrap();
    for at in 0..whole.len() - 8 {
        let mut state = whole.clone();
        state[at..at + 8].fill(255);
        if let Ok((mut divider, _)) = Divider::new(size).load(&state, SESSION) {
            after.iter().for_each(|packet| divider.push(packet));
            divider.document(SESSION);
        }
    }
}

#[test]
fn a_state_belongs_to_one_plan() {
    let line = Line::new(3, 40, 100);
    let mut divider = Divider::new(Size::default());
    line.packets.iter().for_each(|packet| divider.push(packet));
    let state = divider.save(SESSION, 7).unwrap();
    assert!(Divider::new(Size::default()).load(&state, SESSION).is_ok());
    let other = SESSION.replace('0', "1");
    assert!(Divider::new(Size::default()).load(&state, &other).is_err());
    for (packets, payload_bytes) in [(4095, 14_000), (4096, 14_001)] {
        let size = Size {
            packets,
            payload_bytes,
        };
        assert!(Divider::new(size).load(&state, SESSION).is_err());
    }
    let mut other = Divider::new(Size::default());
    assert!(other.ports.option("--modbus-port", "5020", true).unwrap());
    assert!(other.load(&state, SESSION).is_err());
}

/// The side with the port of the protocol answers, whichever address is the lower one.
#[test]
fn the_port_says_who_answers() {
    let plan = |hosts, seed| {
        let mut divider = Divider::new(Size {
            packets: 5,
            payload_bytes: 10_000,
        });
        let line = Line::between(hosts, seed, 80, 100);
        line.packets.iter().for_each(|packet| divider.push(packet));
        divider.parts.into_iter().filter_map(|row| row.start)
    };
    let mut open = 0;
    // Only these seeds are for Modbus, where a message does not say itself which side it is from.
    for seed in (3..60).step_by(3) {
        let turned = plan([2, 1], seed).map(|start| {
            start.map(|start| {
                open += start.open.len();
                let [first, second] = start.sequences;
                let sequences = [second, first];
                Start { sequences, ..start }
            })
        });
        assert!(turned.eq(plan([1, 2], seed)), "{seed}");
    }
    assert!(open > 20, "{open}");
}

/// These bytes can begin a Modbus message, or lie within one of IEC 104.
#[test]
fn the_port_says_what_a_packet_can_begin_with() {
    for (seed, inside) in [(0, false), (2, true)] {
        let mut line = Line::new(seed, 0, 100);
        line.send(1, &[0, 1, 0, 0, 0, 6, 1, 3]);
        let packet = line.packets.last().unwrap();
        let datagram = edges::datagram(packet);
        let seen = Seen::new(packet, datagram.as_ref(), &Default::default());
        assert_eq!(seen.inside, inside, "{}", line.port);
    }
}
