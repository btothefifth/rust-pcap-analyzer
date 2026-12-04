//! Small generated packet witnesses for streaming and history regression tests.
//!
//! Everything here describes one TCP flow, 10.0.0.1:1000 to 10.0.0.2:2000 over Ethernet,
//! plus ways to fragment, reroute and tunnel its frames. The byte layouts are pinned by
//! this module's tests because callers patch frames at fixed offsets.

use crate::capture::{Pcap, LINKTYPE_ETHERNET};
use crate::packet::{internet_checksum, Ethernet, Ipv4, Tcp, ETHERTYPE_IPV4};

/// A little-endian microsecond pcap of Ethernet frames, stamped one second apart from 1.
pub fn capture(packets: &[Vec<u8>]) -> Vec<u8> {
    Pcap::new(LINKTYPE_ETHERNET)
        .packets(packets, |index| (index as u32 + 1, 0))
        .bytes()
}

/// Replaces the Ethernet header of `ethernet_packet` with a Linux SLL2 header.
pub fn sll2(interface: u32, ethernet_packet: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x08, 0, 0, 0];
    bytes.extend_from_slice(&interface.to_be_bytes());
    bytes.extend_from_slice(&[0, 1, 0, 6]);
    bytes.extend_from_slice(&[0; 8]);
    bytes.extend_from_slice(&ethernet_packet[14..]);
    bytes
}

/// Adds a loose source route option to the IPv4 header of `ethernet_packet`.
pub fn routed_ipv4(ethernet_packet: &[u8]) -> Vec<u8> {
    let original = &ethernet_packet[14..];
    let mut ip = original[..20].to_vec();
    ip[0] = 0x47;
    ip[2..4].copy_from_slice(&u16::try_from(original.len() + 8).unwrap().to_be_bytes());
    ip[10..12].fill(0);
    // LSRR changes the pseudo-header destination; no final-operand inference.
    ip.extend_from_slice(&[131, 7, 4, 198, 51, 100, 9, 0]);
    let sum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    ip.extend_from_slice(&original[20..]);
    ethernet(&ip)
}

fn ethernet(payload: &[u8]) -> Vec<u8> {
    Ethernet::new(ETHERTYPE_IPV4).frame(payload)
}

/// One segment of the flow; `reverse` sends it from 10.0.0.2:2000 to 10.0.0.1:1000.
pub fn tcp(
    reverse: bool,
    sequence: u32,
    acknowledgment: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    tcp_with_options(reverse, sequence, acknowledgment, flags, &[], payload)
}

pub fn tcp_with_options(
    reverse: bool,
    sequence: u32,
    acknowledgment: u32,
    flags: u8,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let (source, destination, source_port, destination_port) = if reverse {
        ([10, 0, 0, 2], [10, 0, 0, 1], 2000u16, 1000u16)
    } else {
        ([10, 0, 0, 1], [10, 0, 0, 2], 1000u16, 2000u16)
    };
    let segment = Tcp {
        sequence,
        acknowledgment,
        flags,
        options: options.to_vec(),
        ..Tcp::new(source_port, destination_port)
    }
    .segment_ipv4(source, destination, payload);
    ethernet(&Ipv4::new(source, destination, 6).packet(&segment))
}

/// The IPv4 fragment of `frame` that carries `range` of its IP payload.
pub fn ipv4_fragment(frame: &[u8], range: std::ops::Range<usize>, more: bool) -> Vec<u8> {
    assert_eq!(range.start % 8, 0);
    let mut header = frame[..34].to_vec();
    let length = u16::try_from(20 + range.len()).unwrap();
    header[16..18].copy_from_slice(&length.to_be_bytes());
    let flags_offset = (u16::from(more) << 13) | (range.start / 8) as u16;
    header[20..22].copy_from_slice(&flags_offset.to_be_bytes());
    header[24..26].fill(0);
    let sum = internet_checksum(&header[14..34]);
    header[24..26].copy_from_slice(&sum.to_be_bytes());
    header.extend_from_slice(&frame[34 + range.start..34 + range.end]);
    header
}

/// Wraps `inner` in a tunnel between 192.0.2.1 and 192.0.2.2. `kind` is `"gre"` (keyed,
/// carrying the inner IP packet), `"vxlan"` or anything else for Geneve (both carrying the
/// inner Ethernet frame over UDP port 4789 or 6081).
pub fn tunneled(kind: &str, identity: u32, reverse: bool, inner: &[u8]) -> Vec<u8> {
    let (source, destination) = if reverse {
        ([192, 0, 2, 2], [192, 0, 2, 1])
    } else {
        ([192, 0, 2, 1], [192, 0, 2, 2])
    };
    if kind == "gre" {
        let mut payload = Vec::from([0x20, 0, 0x08, 0]);
        payload.extend_from_slice(&identity.to_be_bytes());
        payload.extend_from_slice(&inner[14..]);
        return ethernet(&Ipv4::new(source, destination, 47).packet(&payload));
    }
    let port = if kind == "vxlan" { 4789u16 } else { 6081u16 };
    let mut payload = Vec::new();
    for p in if reverse {
        [port, 40000]
    } else {
        [40000, port]
    } {
        payload.extend_from_slice(&p.to_be_bytes());
    }
    payload.extend_from_slice(&(16u16 + inner.len() as u16).to_be_bytes());
    payload.extend_from_slice(&[0, 0]); // IPv4 UDP checksum absent, not invented.
    payload.extend_from_slice(if kind == "vxlan" {
        &[8, 0, 0, 0]
    } else {
        &[0, 0, 0x65, 0x58]
    });
    payload.extend_from_slice(&identity.to_be_bytes()[1..]);
    payload.push(0);
    payload.extend_from_slice(inner);
    ethernet(&Ipv4::new(source, destination, 17).packet(&payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use crate::packet::transport_checksum_ipv4;

    // The expected bytes below were produced by the helper file this module replaces
    // (`crates/snapshot/tests/support/tiny_capture.rs`), before any change to it.

    #[test]
    fn tcp_frames_keep_their_layout_and_verify() {
        let frame = tcp(false, 101, 7, 0x18, b"abc");
        assert_eq!(
            hex::encode(&frame),
            concat!(
                "0000000000000000000000000800",
                "4500002b00000000400666cb0a0000010a000002",
                "03e807d0000000650000000750182000ab400000",
                "616263"
            )
        );
        let reverse = tcp_with_options(true, 200, 104, 0x12, &[1; 4], &[]);
        assert_eq!(
            hex::encode(&reverse),
            concat!(
                "0000000000000000000000000800",
                "4500002c00000000400666ca0a0000020a000001",
                "07d003e8000000c800000068601220005ce20000",
                "01010101"
            )
        );
        for frame in [&frame, &reverse] {
            assert_eq!(internet_checksum(&frame[14..34]), 0);
            let (source, destination) = (
                frame[26..30].try_into().unwrap(),
                frame[30..34].try_into().unwrap(),
            );
            assert_eq!(
                transport_checksum_ipv4(source, destination, 6, &frame[34..]),
                0
            );
        }
    }

    #[test]
    fn capture_stamps_frames_one_second_apart() {
        let bytes = capture(&[vec![0xaa; 3], vec![0xbb]]);
        assert_eq!(
            hex::encode(&bytes),
            concat!(
                "d4c3b2a1020004000000000000000000ffff000001000000",
                "01000000000000000300000003000000aaaaaa",
                "02000000000000000100000001000000bb"
            )
        );
    }

    #[test]
    fn fragments_routes_and_link_rewrites_keep_their_layout() {
        let frame = tcp(false, 101, 0, 0x18, &[0x5a; 20]);
        let first = ipv4_fragment(&frame, 0..24, true);
        assert_eq!(first.len(), 34 + 24);
        assert_eq!(
            hex::encode(&first[14..34]),
            "4500002c00002000400646ca0a0000010a000002"
        );
        assert_eq!(&first[34..], &frame[34..58]);
        let last = ipv4_fragment(&frame, 24..40, false);
        assert_eq!(
            hex::encode(&last[14..34]),
            "4500002400000003400666cf0a0000010a000002"
        );
        assert_eq!(&last[34..], &frame[58..]);

        let routed = routed_ipv4(&tcp(false, 100, 0, 2, &[]));
        assert_eq!(
            hex::encode(&routed[14..42]),
            "47000030000000004006a0940a0000010a000002830704c633640900"
        );
        assert_eq!(internet_checksum(&routed[14..42]), 0);
        assert_eq!(routed.len(), 14 + 28 + 20);

        let linux = sll2(7, &tcp(false, 100, 0, 2, &[]));
        assert_eq!(
            hex::encode(&linux[..20]),
            "0800000000000007000100060000000000000000"
        );
        assert_eq!(linux.len(), 20 + 40);
    }

    #[test]
    fn tunnels_keep_their_layout() {
        let inner = tcp(false, 100, 0, 2, &[]);
        let gre = tunneled("gre", 7, false, &inner);
        assert_eq!(
            hex::encode(&gre[..42]),
            concat!(
                "0000000000000000000000000800",
                "4500004400000000402ff687c0000201c0000202",
                "2000080000000007"
            )
        );
        assert_eq!(&gre[42..], &inner[14..]);
        let vxlan = tunneled("vxlan", 0x0a0b0c, true, &inner);
        assert_eq!(
            hex::encode(&vxlan[..50]),
            concat!(
                "0000000000000000000000000800",
                "4500005a000000004011f68fc0000202c0000201",
                "12b59c4000460000",
                "080000000a0b0c00"
            )
        );
        assert_eq!(&vxlan[50..], &inner[..]);
        let geneve = tunneled("geneve", 1, false, &inner);
        assert_eq!(
            hex::encode(&geneve[34..50]),
            "9c4017c1004600000000655800000100"
        );
        assert_eq!(&geneve[50..], &inner[..]);
    }
}
