//! The stream engine looks at a part of a connection at once. What it says at the edge of such a
//! window depends on whether the connection can go on in another one.
use super::cases::dnp3;
use super::engines::events;
use pcap_evidence_stream::{events::Payload, StreamConfig};
use pcap_evidence_testkit::capture::PcapNg;
use pcap_evidence_testkit::packet::{Ethernet, Ipv4, Tcp, ETHERTYPE_IPV4};

const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 0x10;

/// The packets of several clients of one station.
#[derive(Default)]
struct Packets {
    source: Vec<(u64, Vec<u8>)>,
    second: u64,
}
impl Packets {
    /// One packet of the client at `port`, or of the station to it.
    fn send(&mut self, port: u16, side: usize, flags: u8, numbers: [u32; 2], data: &[u8]) {
        let ends = [([192, 0, 2, 1], port), ([192, 0, 2, 2], 20000)];
        let ((from, from_port), (to, to_port)) = (ends[side], ends[1 - side]);
        let segment = Tcp {
            sequence: numbers[0],
            acknowledgment: numbers[1],
            flags,
            ..Tcp::new(from_port, to_port)
        };
        let packet = Ipv4::new(from, to, 6).packet(&segment.segment_ipv4(from, to, data));
        let frame = Ethernet::new(ETHERTYPE_IPV4).frame(&packet);
        self.source.push((self.second, frame));
    }

    fn open(&mut self, port: u16) {
        self.send(port, 0, SYN, [100, 0], &[]);
        self.send(port, 1, SYN | ACK, [500, 101], &[]);
    }

    fn request(&mut self, port: u16) {
        self.send(port, 0, ACK, [101, 501], &dnp3(0, 1));
    }

    /// Why each message of the capture has no partner.
    fn reasons(self, change: impl FnOnce(&mut StreamConfig)) -> Vec<String> {
        let source = PcapNg::new().interface_with_resolution(1, 65535, 0);
        let source = self.source.iter().fold(source, |source, (second, frame)| {
            source.packet(0, *second, frame)
        });
        let events = events(&source.bytes(), change);
        let reasons = events.iter().filter_map(|event| match &event.data {
            Payload::Transaction(t) => Some(t.reason.to_owned()),
            _ => None,
        });
        reasons.collect()
    }
}

const NO_ANSWER: &str = "response_not_observed";
const NO_REQUEST: &str = "request_not_observed";
const ELSEWHERE: &str = "response_may_lie_in_another_flow";
const FROM_ELSEWHERE: &str = "request_may_lie_in_another_flow";

/// After the end of a connection comes no answer, also if the window ends before the capture.
#[test]
fn nothing_follows_a_connection_that_has_ended() {
    for (last, reason) in [(RST | ACK, NO_ANSWER), (ACK, ELSEWHERE)] {
        let mut packets = Packets::default();
        packets.open(1);
        packets.request(1);
        packets.send(1, 1, last, [501, 118], &[]);
        packets.send(1, 0, ACK, [118, 501], &[]);
        assert_eq!(packets.reasons(|c| c.window_packets = 4), [reason]);
    }
}

/// The window of one connection has ended before the other one begins.
#[test]
fn nothing_comes_before_a_connection_that_has_a_start() {
    for (start, reason) in [(true, NO_REQUEST), (false, FROM_ELSEWHERE)] {
        let mut packets = Packets::default();
        packets.open(1);
        for _ in 0..3 {
            packets.send(1, 0, ACK, [101, 501], &[]);
        }
        if start {
            packets.open(2);
        }
        packets.send(2, 1, ACK, [501, 101], &dnp3(1, 1));
        assert_eq!(packets.reasons(|c| c.window_packets = 4), [reason]);
    }
}

/// A pause ends no connection, but one that was closed or got no further than its first packet.
#[test]
fn an_answer_can_come_after_a_long_pause() {
    for (seconds, closed, reason) in [
        (1, false, ELSEWHERE),
        (100_000, false, ELSEWHERE),
        (100_000, true, NO_ANSWER),
    ] {
        let mut packets = Packets::default();
        packets.open(1);
        packets.request(1);
        if closed {
            packets.send(1, 1, RST | ACK, [501, 118], &[]);
        }
        packets.second += seconds;
        packets.open(2);
        packets.open(3);
        assert_eq!(packets.reasons(|c| c.idle_frames = 1), [reason]);
    }
    for (number, reasons) in [
        (501, vec!["matching_identifiers_not_causality"]),
        (90_000_000, vec![NO_ANSWER, NO_REQUEST]),
    ] {
        let mut packets = Packets::default();
        packets.open(1);
        packets.request(1);
        packets.second += 100_000;
        packets.send(1, 1, ACK, [number, 119], &dnp3(1, 1));
        assert_eq!(packets.reasons(|_| ()), reasons);
    }
}

/// The first request of a later window can have been sent once more after its answer. It is a new
/// one if the station had not got it by then.
#[test]
fn a_request_can_have_its_answer_in_an_earlier_window() {
    for (heard, reason) in [(false, ELSEWHERE), (true, NO_ANSWER)] {
        let mut packets = Packets::default();
        packets.open(1);
        packets.send(1, 0, ACK, [101, 501], &[]);
        packets.send(1, 0, ACK, [101, 501], &[]);
        if heard {
            packets.send(1, 1, ACK, [501, 101], &[]);
        }
        packets.request(1);
        assert_eq!(packets.reasons(|c| c.window_packets = 4), [reason]);
    }
}
