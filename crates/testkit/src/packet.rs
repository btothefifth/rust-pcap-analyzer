//! Ethernet, VLAN, IPv4, IPv6, TCP and UDP byte builders with an independent checksum.
//!
//! Each builder is a plain struct with public fields: start from `new`, overwrite any field,
//! then render. Lengths and checksums are computed from the bytes given unless a field
//! overrides them, so both valid packets and precisely malformed ones can be written.

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
pub const ETHERTYPE_VLAN: u16 = 0x8100;
pub const PROTOCOL_TCP: u8 = 6;
pub const PROTOCOL_UDP: u8 = 17;

/// RFC 1071 Internet checksum. Written independently of the production implementation:
/// one wide sum of big-endian 16-bit words, an odd final byte padded with zero, carries
/// folded at the end, result complemented.
pub fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u64;
    for pair in bytes.chunks(2) {
        sum += (u64::from(pair[0]) << 8) + u64::from(pair.get(1).copied().unwrap_or(0));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// TCP or UDP checksum over the IPv4 pseudo-header and `segment`. The checksum field inside
/// `segment` must be zero when this is called.
pub fn transport_checksum_ipv4(
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    segment: &[u8],
) -> u16 {
    let length = u16::try_from(segment.len()).expect("IPv4 transport segment over 65535 bytes");
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&source);
    pseudo.extend_from_slice(&destination);
    pseudo.extend_from_slice(&[0, protocol]);
    pseudo.extend_from_slice(&length.to_be_bytes());
    pseudo.extend_from_slice(segment);
    internet_checksum(&pseudo)
}

/// TCP, UDP or ICMPv6 checksum over the IPv6 pseudo-header and `segment`.
pub fn transport_checksum_ipv6(
    source: [u8; 16],
    destination: [u8; 16],
    next_header: u8,
    segment: &[u8],
) -> u16 {
    let length = u32::try_from(segment.len()).expect("IPv6 upper-layer packet over 4 GiB");
    let mut pseudo = Vec::with_capacity(40 + segment.len());
    pseudo.extend_from_slice(&source);
    pseudo.extend_from_slice(&destination);
    pseudo.extend_from_slice(&length.to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, next_header]);
    pseudo.extend_from_slice(segment);
    internet_checksum(&pseudo)
}

/// An Ethernet II header with optional 802.1Q tags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ethernet {
    pub destination: [u8; 6],
    pub source: [u8; 6],
    /// Tag control information of each 802.1Q tag, outermost first. Every tag is written
    /// with TPID 0x8100.
    pub vlans: Vec<u16>,
    pub ether_type: u16,
}

impl Ethernet {
    /// All-zero addresses and no tags.
    pub fn new(ether_type: u16) -> Self {
        Self {
            destination: [0; 6],
            source: [0; 6],
            vlans: Vec::new(),
            ether_type,
        }
    }

    /// Adds one 802.1Q tag inside the tags already present.
    pub fn vlan(mut self, tag_control: u16) -> Self {
        self.vlans.push(tag_control);
        self
    }

    pub fn frame(&self, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(14 + 4 * self.vlans.len() + payload.len());
        frame.extend_from_slice(&self.destination);
        frame.extend_from_slice(&self.source);
        for tag_control in &self.vlans {
            frame.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
            frame.extend_from_slice(&tag_control.to_be_bytes());
        }
        frame.extend_from_slice(&self.ether_type.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }
}

/// An IPv4 header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv4 {
    pub source: [u8; 4],
    pub destination: [u8; 4],
    pub protocol: u8,
    pub type_of_service: u8,
    pub identification: u16,
    /// The 16-bit flags and fragment-offset field as it appears on the wire.
    pub flags_and_offset: u16,
    pub time_to_live: u8,
    /// Raw option bytes; a multiple of four, at most forty.
    pub options: Vec<u8>,
    /// Total Length to write instead of header plus payload.
    pub total_length: Option<u16>,
    /// Header checksum to write instead of the computed one.
    pub checksum: Option<u16>,
}

impl Ipv4 {
    /// TTL 64, identification 0, not fragmented, no options.
    pub fn new(source: [u8; 4], destination: [u8; 4], protocol: u8) -> Self {
        Self {
            source,
            destination,
            protocol,
            type_of_service: 0,
            identification: 0,
            flags_and_offset: 0,
            time_to_live: 64,
            options: Vec::new(),
            total_length: None,
            checksum: None,
        }
    }

    /// Marks this packet as the fragment that starts `offset` bytes into the original
    /// payload. `offset` must be a multiple of eight.
    pub fn fragment(mut self, offset: usize, more_fragments: bool) -> Self {
        assert_eq!(offset % 8, 0, "fragment offsets are in units of 8 bytes");
        let units = u16::try_from(offset / 8).expect("fragment offset out of range");
        assert!(units < 0x2000, "fragment offset out of range");
        self.flags_and_offset = (u16::from(more_fragments) << 13) | units;
        self
    }

    pub fn header(&self, payload_length: usize) -> Vec<u8> {
        assert!(
            self.options.len() <= 40 && self.options.len() % 4 == 0,
            "IPv4 options must be a multiple of 4 bytes and at most 40"
        );
        let header_length = 20 + self.options.len();
        let total = self.total_length.unwrap_or_else(|| {
            u16::try_from(header_length + payload_length).expect("IPv4 packet over 65535 bytes")
        });
        let mut header = vec![0x40 | (header_length / 4) as u8, self.type_of_service];
        header.extend_from_slice(&total.to_be_bytes());
        header.extend_from_slice(&self.identification.to_be_bytes());
        header.extend_from_slice(&self.flags_and_offset.to_be_bytes());
        header.extend_from_slice(&[self.time_to_live, self.protocol, 0, 0]);
        header.extend_from_slice(&self.source);
        header.extend_from_slice(&self.destination);
        header.extend_from_slice(&self.options);
        let checksum = self.checksum.unwrap_or_else(|| internet_checksum(&header));
        header[10..12].copy_from_slice(&checksum.to_be_bytes());
        header
    }

    pub fn packet(&self, payload: &[u8]) -> Vec<u8> {
        let mut packet = self.header(payload.len());
        packet.extend_from_slice(payload);
        packet
    }
}

/// An IPv6 fixed header. Extension headers are part of the payload the caller passes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv6 {
    pub source: [u8; 16],
    pub destination: [u8; 16],
    pub next_header: u8,
    pub hop_limit: u8,
    pub traffic_class: u8,
    pub flow_label: u32,
    /// Payload Length to write instead of the payload's length.
    pub payload_length: Option<u16>,
}

impl Ipv6 {
    /// Hop limit 64, traffic class and flow label 0.
    pub fn new(source: [u8; 16], destination: [u8; 16], next_header: u8) -> Self {
        Self {
            source,
            destination,
            next_header,
            hop_limit: 64,
            traffic_class: 0,
            flow_label: 0,
            payload_length: None,
        }
    }

    pub fn packet(&self, payload: &[u8]) -> Vec<u8> {
        assert!(self.flow_label < 1 << 20, "flow label is 20 bits");
        let length = self.payload_length.unwrap_or_else(|| {
            u16::try_from(payload.len()).expect("IPv6 payload over 65535 bytes")
        });
        let first = (6u32 << 28) | (u32::from(self.traffic_class) << 20) | self.flow_label;
        let mut packet = Vec::with_capacity(40 + payload.len());
        packet.extend_from_slice(&first.to_be_bytes());
        packet.extend_from_slice(&length.to_be_bytes());
        packet.extend_from_slice(&[self.next_header, self.hop_limit]);
        packet.extend_from_slice(&self.source);
        packet.extend_from_slice(&self.destination);
        packet.extend_from_slice(payload);
        packet
    }
}

/// The sixteen bytes of an IPv6 address written in text form.
#[track_caller]
pub fn ipv6_address(text: &str) -> [u8; 16] {
    text.parse::<std::net::Ipv6Addr>()
        .unwrap_or_else(|error| panic!("{text:?} is not an IPv6 address: {error}"))
        .octets()
}

/// A TCP header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tcp {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
    pub acknowledgment: u32,
    /// The low eight flag bits: FIN 0x01, SYN 0x02, RST 0x04, PSH 0x08, ACK 0x10.
    pub flags: u8,
    pub window: u16,
    pub urgent: u16,
    /// Raw option bytes; a multiple of four, at most forty.
    pub options: Vec<u8>,
}

impl Tcp {
    /// Sequence and acknowledgment 0, no flags, window 8192.
    pub fn new(source_port: u16, destination_port: u16) -> Self {
        Self {
            source_port,
            destination_port,
            sequence: 0,
            acknowledgment: 0,
            flags: 0,
            window: 8192,
            urgent: 0,
            options: Vec::new(),
        }
    }

    /// Header and payload with a zero checksum field.
    pub fn segment(&self, payload: &[u8]) -> Vec<u8> {
        assert!(
            self.options.len() <= 40 && self.options.len() % 4 == 0,
            "TCP options must be a multiple of 4 bytes and at most 40"
        );
        let data_offset = ((20 + self.options.len()) / 4) as u8;
        let mut segment = Vec::with_capacity(20 + self.options.len() + payload.len());
        segment.extend_from_slice(&self.source_port.to_be_bytes());
        segment.extend_from_slice(&self.destination_port.to_be_bytes());
        segment.extend_from_slice(&self.sequence.to_be_bytes());
        segment.extend_from_slice(&self.acknowledgment.to_be_bytes());
        segment.extend_from_slice(&[data_offset << 4, self.flags]);
        segment.extend_from_slice(&self.window.to_be_bytes());
        segment.extend_from_slice(&[0, 0]);
        segment.extend_from_slice(&self.urgent.to_be_bytes());
        segment.extend_from_slice(&self.options);
        segment.extend_from_slice(payload);
        segment
    }

    /// Header and payload with the checksum valid for the given IPv4 addresses.
    pub fn segment_ipv4(&self, source: [u8; 4], destination: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut segment = self.segment(payload);
        let checksum = transport_checksum_ipv4(source, destination, PROTOCOL_TCP, &segment);
        segment[16..18].copy_from_slice(&checksum.to_be_bytes());
        segment
    }

    /// Header and payload with the checksum valid for the given IPv6 addresses.
    pub fn segment_ipv6(&self, source: [u8; 16], destination: [u8; 16], payload: &[u8]) -> Vec<u8> {
        let mut segment = self.segment(payload);
        let checksum = transport_checksum_ipv6(source, destination, PROTOCOL_TCP, &segment);
        segment[16..18].copy_from_slice(&checksum.to_be_bytes());
        segment
    }
}

/// A UDP header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Udp {
    pub source_port: u16,
    pub destination_port: u16,
}

impl Udp {
    pub fn new(source_port: u16, destination_port: u16) -> Self {
        Self {
            source_port,
            destination_port,
        }
    }

    /// Header and payload with a zero checksum field, which over IPv4 means "not computed".
    pub fn datagram(&self, payload: &[u8]) -> Vec<u8> {
        let length = u16::try_from(8 + payload.len()).expect("UDP datagram over 65535 bytes");
        let mut datagram = Vec::with_capacity(8 + payload.len());
        datagram.extend_from_slice(&self.source_port.to_be_bytes());
        datagram.extend_from_slice(&self.destination_port.to_be_bytes());
        datagram.extend_from_slice(&length.to_be_bytes());
        datagram.extend_from_slice(&[0, 0]);
        datagram.extend_from_slice(payload);
        datagram
    }

    /// Header and payload with the checksum valid for the given IPv4 addresses.
    pub fn datagram_ipv4(&self, source: [u8; 4], destination: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut datagram = self.datagram(payload);
        let checksum = transport_checksum_ipv4(source, destination, PROTOCOL_UDP, &datagram);
        datagram[6..8].copy_from_slice(&transmitted_udp_checksum(checksum).to_be_bytes());
        datagram
    }

    /// Header and payload with the checksum valid for the given IPv6 addresses.
    pub fn datagram_ipv6(
        &self,
        source: [u8; 16],
        destination: [u8; 16],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut datagram = self.datagram(payload);
        let checksum = transport_checksum_ipv6(source, destination, PROTOCOL_UDP, &datagram);
        datagram[6..8].copy_from_slice(&transmitted_udp_checksum(checksum).to_be_bytes());
        datagram
    }
}

/// A computed UDP checksum of zero is sent as all ones (RFC 768).
fn transmitted_udp_checksum(computed: u16) -> u16 {
    if computed == 0 {
        0xffff
    } else {
        computed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn internet_checksum_matches_published_vectors() {
        // RFC 1071 section 3 example: the sum is 0xddf2, so the checksum is its complement.
        let words = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet_checksum(&words), 0x220d);
        assert_eq!(internet_checksum(&[]), 0xffff);
        assert_eq!(internet_checksum(&[0xab]), 0x54ff);
        assert_eq!(internet_checksum(&[0xff; 4]), 0);
        // The widely reproduced IPv4 header example whose checksum field is 0xb861.
        let mut header = hex::decode("4500 0073 0000 4000 4011 0000 c0a8 0001 c0a8 00c7");
        assert_eq!(internet_checksum(&header), 0xb861);
        header[10..12].copy_from_slice(&[0xb8, 0x61]);
        assert_eq!(internet_checksum(&header), 0);
    }

    #[test]
    fn checksum_carries_fold_for_long_inputs() {
        // 40,000 words of 0xffff overflow sixteen bits many times; the folded sum is 0xffff.
        assert_eq!(internet_checksum(&vec![0xff; 80_000]), 0);
        assert_eq!(internet_checksum(&[0xff, 0xff, 0x00, 0x01]), 0xfffe);
    }

    #[test]
    fn ethernet_and_vlan_tags_have_fixed_layout() {
        let plain = Ethernet::new(ETHERTYPE_IPV4).frame(&[0xaa]);
        assert_eq!(hex::encode(&plain), "0000000000000000000000000800aa");
        let tagged = Ethernet {
            destination: [1, 2, 3, 4, 5, 6],
            source: [7, 8, 9, 10, 11, 12],
            ..Ethernet::new(ETHERTYPE_IPV6)
        }
        .vlan(7)
        .vlan(0x2042)
        .frame(&[0xbb]);
        assert_eq!(
            hex::encode(&tagged),
            "0102030405060708090a0b0c810000078100204286ddbb"
        );
    }

    #[test]
    fn ipv4_header_is_the_published_example_and_verifies() {
        let ip = Ipv4 {
            flags_and_offset: 0x4000,
            ..Ipv4::new([192, 168, 0, 1], [192, 168, 0, 199], PROTOCOL_UDP)
        };
        let packet = ip.packet(&[0; 95]);
        assert_eq!(
            hex::encode(&packet[..20]),
            "45000073000040004011b861c0a80001c0a800c7"
        );
        let with_options = Ipv4 {
            options: vec![1, 1, 1, 0],
            ..ip.clone()
        }
        .packet(b"xy");
        assert_eq!(with_options[0], 0x46);
        assert_eq!(&with_options[2..4], &[0, 26]);
        assert_eq!(internet_checksum(&with_options[..24]), 0);
        assert_eq!(&with_options[24..], b"xy");
        let forced = Ipv4 {
            total_length: Some(9),
            checksum: Some(0x1234),
            ..ip
        }
        .fragment(16, true)
        .packet(&[]);
        assert_eq!(&forced[2..4], &[0, 9]);
        assert_eq!(&forced[6..8], &[0x20, 2]);
        assert_eq!(&forced[10..12], &[0x12, 0x34]);
    }

    #[test]
    fn ipv6_header_has_fixed_layout() {
        let ip = Ipv6 {
            traffic_class: 0xab,
            flow_label: 0xcdef1,
            hop_limit: 9,
            ..Ipv6::new(ipv6_address("2001:db8::1"), ipv6_address("2001:db8::2"), 17)
        };
        let packet = ip.packet(b"abc");
        assert_eq!(packet.len(), 43);
        assert_eq!(hex::encode(&packet[..8]), "6abcdef100031109");
        assert_eq!(
            hex::encode(&packet[8..40]),
            "20010db800000000000000000000000120010db8000000000000000000000002"
        );
        assert_eq!(&packet[40..], b"abc");
    }

    #[test]
    fn tcp_and_udp_checksums_verify_over_their_pseudo_headers() {
        let (a, b) = ([10, 0, 0, 1], [10, 0, 0, 2]);
        let tcp = Tcp {
            sequence: 0x01020304,
            acknowledgment: 0x05060708,
            flags: 0x18,
            options: vec![1, 1, 1, 1],
            ..Tcp::new(1000, 2000)
        };
        assert_eq!(
            hex::encode(&tcp.segment(b"hi")),
            "03e807d0010203040506070860182000000000000101010168 69".replace(' ', "")
        );
        for payload in [&b""[..], b"odd", b"even"] {
            let segment = tcp.segment_ipv4(a, b, payload);
            assert_eq!(transport_checksum_ipv4(a, b, 6, &segment), 0);
            let datagram = Udp::new(53, 5353).datagram_ipv4(a, b, payload);
            assert_eq!(transport_checksum_ipv4(a, b, 17, &datagram), 0);
            assert_eq!(usize::from(datagram[5]), 8 + payload.len());
            let (c, d) = (ipv6_address("fe80::1"), ipv6_address("fe80::2"));
            assert_eq!(
                transport_checksum_ipv6(c, d, 6, &tcp.segment_ipv6(c, d, payload)),
                0
            );
            let datagram = Udp::new(53, 5353).datagram_ipv6(c, d, payload);
            assert_eq!(transport_checksum_ipv6(c, d, 17, &datagram), 0);
        }
        assert_eq!(
            hex::encode(&Udp::new(1, 2).datagram(b"\xff")),
            "0001000200090000ff"
        );
        assert_eq!(transmitted_udp_checksum(0), 0xffff);
        assert_eq!(transmitted_udp_checksum(7), 7);
    }

    #[test]
    fn udp_checksum_matches_a_hand_computed_datagram() {
        // 10.0.0.1 -> 10.0.0.2, ports 1 -> 2, payload "A". Pseudo-header words:
        // 0a00 0001 0a00 0002 0011 0009; UDP words: 0001 0002 0009 0000 4100.
        // Sum = 0x1400 + 0x0003 + 0x001a + 0x000c + 0x4100 = 0x5529; complement 0xaad6.
        let datagram = Udp::new(1, 2).datagram_ipv4([10, 0, 0, 1], [10, 0, 0, 2], b"A");
        assert_eq!(hex::encode(&datagram), "000100020009aad641");
    }
}
