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
    flags: u8,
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

const FIN: u8 = 0x01;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;
const DATA: u8 = 0x18;

/// A capture of a [`Wire`].
pub struct Captured {
    pub bytes: Vec<u8>,
    /// Whether it shows the end of the connection: both sides closed it, or one broke it off.
    pub ended: bool,
    /// Of each byte of a side, whether the capture has it.
    pub held: [Vec<bool>; 2],
    /// Of each packet of the capture, its side and the place of its first byte in the stream.
    pub packets: Vec<(usize, u32)>,
    /// How many bytes each side had sent when the capture began.
    pub before: [u32; 2],
    /// How many bytes of each side must have been sent, by the packets of the capture.
    pub shown: [u32; 2],
    port: u16,
    seen: Vec<(u64, Packet)>,
}
impl Captured {
    /// The packets that a recorder got, each with its time.
    fn new(port: u16, seen: Vec<(u64, Packet)>, sizes: [usize; 2], before: [u32; 2]) -> Self {
        let mut source = PcapNg::new().interface_with_resolution(1, 65535, 9);
        let mut held = sizes.map(|size| vec![false; size]);
        let mut shown = [0; 2];
        let mut closed = [false; 2];
        let mut broken = false;
        for (time, packet) in &seen {
            let (side, from) = (packet.side, packet.place());
            source = source.packet(0, *time, &packet.frame(port));
            if broken {
                // What comes after that belongs to no connection.
                continue;
            }
            broken = packet.flags & RST != 0;
            closed[side] |= packet.flags & FIN != 0;
            let end = from + packet.bytes.len() as u32;
            if !packet.bytes.is_empty() {
                held[side][from as usize..end as usize].fill(true);
            }
            // The number of a FIN is not one of a byte.
            let mut show = |side: usize, end: u32| {
                shown[side] = end.min(sizes[side] as u32).max(shown[side]);
            };
            show(side, end);
            if packet.flags & ACK != 0 {
                show(1 - side, packet.acknowledged);
            }
        }
        Self {
            bytes: source.bytes(),
            ended: closed == [true; 2] || broken,
            packets: seen.iter().map(|(_, p)| (p.side, p.place())).collect(),
            held,
            before,
            shown,
            port,
            seen,
        }
    }

    /// What a recorder has that stopped after so many packets.
    pub fn first(&self, packets: usize) -> Self {
        let sizes = [0, 1].map(|side| self.held[side].len());
        Self::new(self.port, self.seen[..packets].to_vec(), sizes, self.before)
    }
}

/// The number before the first byte of a side, which only its SYN has.
const NOTHING: u32 = u32::MAX;

impl Packet {
    /// One without data or anything that a side has to say.
    fn handshake(side: usize, flags: u8) -> Self {
        Self {
            side,
            flags,
            sequence: if flags & 2 != 0 { NOTHING } else { 0 },
            acknowledged: 0,
            bytes: Vec::new(),
            lost: false,
        }
    }

    fn place(&self) -> u32 {
        if self.sequence == NOTHING {
            0
        } else {
            self.sequence
        }
    }

    fn frame(&self, port: u16) -> Vec<u8> {
        let ends = [([192, 0, 2, 1], 41000), ([192, 0, 2, 2], port)];
        let ((from, from_port), (to, to_port)) = (ends[self.side], ends[1 - self.side]);
        let segment = Tcp {
            sequence: START[self.side].wrapping_add(self.sequence),
            acknowledgment: match self.flags & ACK {
                0 => 0,
                _ => START[1 - self.side].wrapping_add(self.acknowledged),
            },
            flags: self.flags,
            ..Tcp::new(from_port, to_port)
        }
        .segment_ipv4(from, to, &self.bytes);
        Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(from, to, 6).packet(&segment))
    }
}

impl Wire {
    /// One packet, also without data.
    pub fn send(&mut self, side: usize, bytes: &[u8]) {
        self.packet(side, DATA, bytes);
        self.next[side] += bytes.len() as u32;
    }

    fn packet(&mut self, side: usize, flags: u8, bytes: &[u8]) {
        self.packets.push(Packet {
            side,
            flags,
            sequence: self.next[side],
            acknowledged: self.next[1 - side],
            bytes: bytes.to_vec(),
            lost: false,
        });
    }

    /// Both sides say that nothing more comes from them, `first` before the other one.
    pub fn close(&mut self, first: usize) {
        self.packet(first, FIN | ACK, &[]);
        let end = self.next[first] + 1;
        self.packet(1 - first, FIN | ACK, &[]);
        self.packets.last_mut().expect("a packet").acknowledged = end;
        let end = self.next[1 - first] + 1;
        self.packet(first, ACK, &[]);
        let last = self.packets.last_mut().expect("a packet");
        (last.sequence, last.acknowledged) = (last.sequence + 1, end);
    }

    /// A side breaks the connection off. Only some say what they had got.
    pub fn reset(&mut self, side: usize, acknowledges: bool) {
        let ack = if acknowledges { ACK } else { 0 };
        self.packet(side, RST | ack, &[]);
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
        let open =
            [(0, 2), (1, 2 | ACK), (0, ACK)].map(|(side, flags)| Packet::handshake(side, flags));
        packets.splice(0..0, open);
        let (mut before, mut seen) = ([0; 2], Vec::new());
        for (at, packet) in packets.into_iter().enumerate() {
            let lost = at >= 3 && random.chance(network.lost) || packet.lost;
            if at >= skipped && !lost {
                seen.push((at as u64 + 1, packet));
            } else if seen.is_empty() {
                let end = packet.place() + packet.bytes.len() as u32;
                before[packet.side] = end.max(before[packet.side]);
            }
        }
        Captured::new(port, seen, self.next.map(|end| end as usize), before)
    }
}
