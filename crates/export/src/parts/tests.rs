//! A plan that goes on from a state is the same as one that read every packet itself, wherever
//! the earlier one stopped and whatever the connection did.
use super::*;
use pcap_evidence_core::time::{Resolution, Timestamp};
use pcap_evidence_index::range::{MetadataEntry, MetadataKind, PacketEntry};
use pcap_evidence_testkit::{
    modbus::adu,
    packet::{Ethernet, Ipv4, Tcp, ETHERTYPE_IPV4},
};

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

/// Packets of a client with port 41000 and a server with port 502.
struct Line {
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
        let ends = [([192, 0, 2, 1], 41000), ([192, 0, 2, 2], 502)];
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
        let pdu: &[u8] = [&[3, 0, 9, 0, 1][..], &[3, 2, 0, 7]][side];
        let bytes = adu(id, 1, pdu);
        let cut = 1 + self.random.below(bytes.len() as u64 - 1) as usize;
        match self.random.below(12) {
            0 => {
                self.send(side, &bytes[..cut]);
                self.send(side, &bytes[cut..]);
            }
            1 => self.send(side, &[&bytes[..], &adu(id + 1000, 1, pdu)].concat()),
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
        let mut line = Self {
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
    let (again, through) = Divider::load(&state, SESSION, divider.size).unwrap();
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
                whole.push(packet);
                often.push(packet);
                often = reload(&often);
            }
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
            match Divider::load(&state, SESSION, size) {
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
        if let Ok((mut divider, _)) = Divider::load(&state, SESSION, size) {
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
    assert!(Divider::load(&state, SESSION, Size::default()).is_ok());
    let other = SESSION.replace('0', "1");
    assert!(Divider::load(&state, &other, Size::default()).is_err());
    for (packets, payload_bytes) in [(4095, 14_000), (4096, 14_001)] {
        let size = Size {
            packets,
            payload_bytes,
        };
        assert!(Divider::load(&state, SESSION, size).is_err());
    }
}
