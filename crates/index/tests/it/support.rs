//! Frames, captures and a run of the index with its outputs read back.
use pcap_evidence_index::build::{RECEIPT, SESSIONS, SESSION_FRAMES, UNASSIGNED};
use pcap_evidence_index::{build, Built, Error, IndexConfig, ObjectIdentity};
use pcap_evidence_testkit::capture::Pcap;
use pcap_evidence_testkit::json::{self, Value};
use pcap_evidence_testkit::packet::{Ethernet, Ipv4, Tcp, Udp, ETHERTYPE_IPV4};
use std::path::Path;

pub(crate) const A: [u8; 4] = [10, 0, 0, 1];
pub(crate) const B: [u8; 4] = [10, 0, 0, 2];
pub(crate) const SYN: u8 = 0x02;
pub(crate) const ACK: u8 = 0x10;
pub(crate) const FIN_ACK: u8 = 0x11;
pub(crate) const SYN_ACK: u8 = 0x12;
pub(crate) const RST: u8 = 0x04;
pub(crate) const PSH_ACK: u8 = 0x18;

pub(crate) type End = ([u8; 4], u16);

pub(crate) fn ip_frame(vlans: &[u16], ip: &[u8]) -> Vec<u8> {
    let mut ethernet = Ethernet::new(ETHERTYPE_IPV4);
    for vlan in vlans {
        ethernet = ethernet.vlan(*vlan);
    }
    ethernet.frame(ip)
}

pub(crate) fn tcp_on(
    vlans: &[u16],
    from: End,
    to: End,
    seq: u32,
    ack: u32,
    flags: u8,
    data: &[u8],
) -> Vec<u8> {
    let mut tcp = Tcp::new(from.1, to.1);
    tcp.sequence = seq;
    tcp.acknowledgment = ack;
    tcp.flags = flags;
    let segment = tcp.segment_ipv4(from.0, to.0, data);
    ip_frame(vlans, &Ipv4::new(from.0, to.0, 6).packet(&segment))
}

pub(crate) fn tcp(from: End, to: End, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    tcp_on(&[], from, to, seq, ack, flags, data)
}

pub(crate) fn udp(from: End, to: End, data: &[u8]) -> Vec<u8> {
    let datagram = Udp::new(from.1, to.1).datagram_ipv4(from.0, to.0, data);
    ip_frame(&[], &Ipv4::new(from.0, to.0, 17).packet(&datagram))
}

pub(crate) fn icmp(from: [u8; 4], to: [u8; 4], kind: u8, code: u8) -> Vec<u8> {
    let mut message = vec![kind, code, 0, 0, 0, 1, 0, 1];
    let checksum = pcap_evidence_testkit::packet::internet_checksum(&message);
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    ip_frame(&[], &Ipv4::new(from, to, 1).packet(&message))
}

/// A classic capture, one second between frames.
pub(crate) fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    Pcap::new(1)
        .packets(frames, |i| (1_000 + i as u32, 0))
        .bytes()
}

/// A connection from `client` to `server`: handshake, `data` segments of one
/// byte from the client, and a FIN exchange.
pub(crate) fn connection(client: End, server: End, isn: u32, data: usize) -> Vec<Vec<u8>> {
    let (c, s) = (isn, isn.wrapping_add(10_000));
    let mut frames = vec![
        tcp(client, server, c, 0, SYN, b""),
        tcp(server, client, s, c + 1, SYN_ACK, b""),
        tcp(client, server, c + 1, s + 1, ACK, b""),
    ];
    for i in 0..data as u32 {
        frames.push(tcp(client, server, c + 1 + i, s + 1, PSH_ACK, b"x"));
    }
    let end = c + 1 + data as u32;
    frames.push(tcp(client, server, end, s + 1, FIN_ACK, b""));
    frames.push(tcp(server, client, s + 1, end + 1, FIN_ACK, b""));
    frames.push(tcp(client, server, end + 1, s + 2, ACK, b""));
    frames
}

/// A connection of three bytes and after it one of two on the same ports, whose numbers start
/// where the others ended. A copy of frame 3 arrives late as frame 15. Its numbers lie in the
/// old connection, and the new one can have sent it as well.
pub(crate) fn reused(client: End, server: End) -> Vec<Vec<u8>> {
    let mut frames = connection(client, server, 1_000, 3);
    let late = frames[2].clone();
    frames.extend(connection(client, server, 1_005, 2));
    frames.insert(14, late);
    frames
}

pub(crate) fn config(version: &str) -> IndexConfig {
    IndexConfig::new(ObjectIdentity {
        store: "local".into(),
        key: "captures/one.pcap".into(),
        version: version.into(),
    })
}

/// A finished run with its outputs parsed.
pub(crate) struct Indexed {
    pub(crate) built: Built,
    pub(crate) receipt: Value,
    pub(crate) sessions: Vec<Value>,
    pub(crate) frames: Vec<u64>,
    pub(crate) unassigned: Vec<Value>,
}

impl Indexed {
    pub(crate) fn frames_of(&self, session: &Value) -> Vec<u64> {
        let offset = session.dec_at("frames.offset") as usize;
        let count = session.dec_at("frames.count") as usize;
        self.frames[offset..offset + count].to_vec()
    }
    /// Every session's frames, in birth order.
    pub(crate) fn partition(&self) -> Vec<Vec<u64>> {
        self.sessions.iter().map(|s| self.frames_of(s)).collect()
    }
    pub(crate) fn reasons(&self) -> Vec<(u64, String)> {
        self.unassigned
            .iter()
            .map(|u| (u.dec_at("frame"), u.str_at("reason").to_owned()))
            .collect()
    }
}

pub(crate) fn read(built: Built) -> Indexed {
    let dir = built.directory.clone();
    let frames = std::fs::read(dir.join(SESSION_FRAMES)).unwrap();
    assert_eq!(frames.len() % 8, 0);
    let receipt = json::document(std::fs::read(dir.join(RECEIPT)).unwrap());
    assert_eq!(
        receipt.to_string(),
        json::document(&built.receipt).to_string()
    );
    Indexed {
        receipt,
        sessions: json::lines(std::fs::read(dir.join(SESSIONS)).unwrap()),
        frames: frames
            .chunks(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect(),
        unassigned: json::lines(std::fs::read(dir.join(UNASSIGNED)).unwrap()),
        built,
    }
}

/// Index `capture` under `root/<label>`.
pub(crate) fn run(
    root: &Path,
    label: &str,
    capture: &[u8],
    config: &IndexConfig,
) -> Result<Indexed, Error> {
    let source = root.join(format!("{label}.pcap"));
    std::fs::write(&source, capture).unwrap();
    build(&source, &root.join(label), config).map(read)
}

/// Nothing was published and no scratch space is left under `root`.
pub(crate) fn assert_nothing_published(root: &Path) {
    for dir in ["runs", "work"] {
        let path = root.join(dir);
        if path.exists() {
            assert_eq!(
                std::fs::read_dir(&path).unwrap().count(),
                0,
                "{} is not empty",
                path.display()
            );
        }
    }
}
