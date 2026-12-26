//! One TCP connection between two sides, and a capture of it with everything that disturbs a
//! decoder. What was said stays known, so a test can compare it with what an engine reads.
use crate::capture::PcapNg;
use crate::packet::{Ethernet, Ipv4, Tcp, ETHERTYPE_IPV4};

/// A small deterministic generator (xorshift).
pub struct Random(pub u64);
impl Random {
    pub fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
    /// `n` times in a thousand.
    pub fn chance(&mut self, n: u64) -> bool {
        self.below(1000) < n
    }
}

/// How often the network or the capture does something, in a thousand times.
#[derive(Clone, Copy, Debug, Default)]
pub struct Network {
    /// A message of the first or the second side comes in two segments.
    pub split: [u64; 2],
    /// It comes in one segment with the message before.
    pub joined: u64,
    /// A segment is sent again later.
    pub again: u64,
    /// The capture has two packets in the wrong order, or lacks one.
    pub swapped: u64,
    pub lost: u64,
}

/// One packet: its direction, its place in the stream, the acknowledgment and its bytes.
#[derive(Clone)]
struct Packet {
    side: usize,
    sequence: u32,
    acknowledged: u32,
    bytes: Vec<u8>,
    /// Whether the capture lacks it.
    lost: bool,
}

/// What both sides sent, in its order.
#[derive(Default)]
pub struct Wire {
    /// How many bytes each side has sent.
    pub next: [u32; 2],
    packets: Vec<Packet>,
}

/// The sequence number of the first byte of each side.
pub const START: [u32; 2] = [101, 501];

/// A capture of a [`Wire`].
pub struct Captured {
    pub bytes: Vec<u8>,
    /// Of each byte of a side, whether the capture has it.
    pub held: [Vec<bool>; 2],
    /// Of each packet of the capture, its side and the place of its first byte in the stream.
    pub packets: Vec<(usize, u32)>,
    /// How many bytes each side had sent when the capture began.
    pub before: [u32; 2],
    /// How many bytes of each side must have been sent, by the packets of the capture.
    pub shown: [u32; 2],
}

impl Wire {
    /// One packet, also without data.
    pub fn send(&mut self, side: usize, bytes: &[u8]) {
        self.packets.push(Packet {
            side,
            sequence: self.next[side],
            acknowledged: self.next[1 - side],
            bytes: bytes.to_vec(),
            lost: false,
        });
        self.next[side] += bytes.len() as u32;
    }

    /// The capture lacks the last packet.
    pub fn lose(&mut self) {
        self.packets.last_mut().expect("a packet").lost = true;
    }

    /// One message, in one or two packets or with the message before.
    pub fn message(&mut self, side: usize, bytes: &[u8], network: Network, random: &mut Random) {
        let last = self.packets.last_mut().filter(|p| p.side == side);
        if let Some(last) = last.filter(|p| !p.bytes.is_empty() && random.chance(network.joined)) {
            last.bytes.extend_from_slice(bytes);
            self.next[side] += bytes.len() as u32;
        } else if random.chance(network.split[side]) {
            let cut = 1 + random.below(bytes.len() as u64 - 1) as usize;
            self.send(side, &bytes[..cut]);
            self.send(side, &bytes[cut..]);
        } else {
            self.send(side, bytes);
        }
    }

    /// A side that has nothing to say sends its last byte again, with anything in its place, to
    /// see whether the other one is still there.
    pub fn keep_alive(&mut self, side: usize, byte: u8) {
        self.send(1 - side, &[]);
        self.next[side] -= 1;
        self.send(side, &[byte]);
        self.send(1 - side, &[]);
    }

    /// The capture of the connection to `port`. It lacks the first `skipped` packets.
    pub fn capture(
        self,
        port: u16,
        skipped: usize,
        network: Network,
        random: &mut Random,
    ) -> Captured {
        let mut packets: Vec<Packet> = Vec::new();
        for (at, packet) in self.packets.iter().enumerate() {
            packets.push(packet.clone());
            if random.chance(network.again) {
                // The sender has got more since it sent this one first.
                let old = &self.packets[at - random.below(12).min(at as u64) as usize];
                let mut later = self.packets[..=at].iter().rev();
                let later = later.find(|p| p.side == old.side).unwrap_or(old);
                packets.push(Packet {
                    acknowledged: later.acknowledged,
                    ..old.clone()
                });
            }
        }
        for at in 1..packets.len() {
            if random.chance(network.swapped) {
                packets.swap(at - 1, at);
            }
        }
        let mut link = Link {
            source: PcapNg::new().interface_with_resolution(1, 65535, 9),
            port,
            sent: 0,
            skipped,
            packets: Vec::new(),
        };
        link.packet(0, 2, [START[0] - 1, 0], &[]);
        link.packet(1, 0x12, [START[1] - 1, START[0]], &[]);
        link.packet(0, 0x10, START, &[]);
        let mut held = self.next.map(|end| vec![false; end as usize]);
        let (mut before, mut shown) = ([0; 2], [0; 2]);
        for Packet {
            side,
            sequence,
            acknowledged,
            bytes,
            lost,
        } in packets
        {
            let numbers = [START[side] + sequence, START[1 - side] + acknowledged];
            let lost = random.chance(network.lost) || lost;
            let end = sequence + bytes.len() as u32;
            if !lost && link.packet(side, 0x18, numbers, &bytes) {
                held[side][sequence as usize..end as usize].fill(true);
                shown[side] = end.max(shown[side]);
                shown[1 - side] = acknowledged.max(shown[1 - side]);
            } else if link.packets.is_empty() {
                before[side] = end.max(before[side]);
            }
        }
        Captured {
            bytes: link.source.bytes(),
            packets: link.packets,
            held,
            before,
            shown,
        }
    }
}

struct Link {
    source: PcapNg,
    port: u16,
    sent: u64,
    skipped: usize,
    packets: Vec<(usize, u32)>,
}
impl Link {
    /// Whether the capture has it.
    fn packet(&mut self, side: usize, flags: u8, numbers: [u32; 2], payload: &[u8]) -> bool {
        self.sent += 1;
        if self.sent <= self.skipped as u64 {
            return false;
        }
        let ends = [([192, 0, 2, 1], 41000), ([192, 0, 2, 2], self.port)];
        let ((from, from_port), (to, to_port)) = (ends[side], ends[1 - side]);
        let segment = Tcp {
            sequence: numbers[0],
            acknowledgment: numbers[1],
            flags,
            ..Tcp::new(from_port, to_port)
        }
        .segment_ipv4(from, to, payload);
        let packet = Ipv4::new(from, to, 6).packet(&segment);
        let frame = Ethernet::new(ETHERTYPE_IPV4).frame(&packet);
        self.source = std::mem::take(&mut self.source).packet(0, self.sent, &frame);
        self.packets
            .push((side, numbers[0].saturating_sub(START[side])));
        true
    }
}
