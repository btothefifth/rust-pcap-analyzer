//! Community ID version 1 flow hashes, as the published specification
//! (corelight/community-id-spec) defines them.
//!
//! The hash leaves out interfaces, VLANs and tunnels and repeats whenever a
//! tuple is reused, so a session record carries it for correlation only and
//! never as part of an identity.
use std::net::IpAddr;

/// ICMP message types and their counterparts; the pair hashes as two ports.
const ICMP_PAIRS: [(u8, u8); 10] = [
    (8, 0),
    (0, 8),
    (13, 14),
    (14, 13),
    (15, 16),
    (16, 15),
    (10, 9),
    (9, 10),
    (17, 18),
    (18, 17),
];
const ICMPV6_PAIRS: [(u8, u8); 12] = [
    (128, 129),
    (129, 128),
    (130, 131),
    (131, 130),
    (133, 134),
    (134, 133),
    (135, 136),
    (136, 135),
    (139, 140),
    (140, 139),
    (144, 145),
    (145, 144),
];

/// What a flow carries in place of ports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ports {
    /// TCP, UDP or SCTP source and destination ports.
    Transport(u16, u16),
    /// An ICMP or ICMPv6 message type and code.
    Icmp { kind: u8, code: u8 },
    /// A protocol without ports.
    None,
}

/// The ports an ICMP (`protocol` 1) or ICMPv6 (58) message hashes as: its
/// type and its counterpart's type for a request/reply pair, else its type and
/// code. The flag is true for a message without a counterpart, which the
/// specification hashes one way. A request and its reply give the same pair
/// with the ends swapped, so they key one session.
pub fn icmp_ports(protocol: u8, kind: u8, code: u8) -> (u16, u16, bool) {
    let pairs: &[(u8, u8)] = if protocol == 58 {
        &ICMPV6_PAIRS
    } else {
        &ICMP_PAIRS
    };
    match pairs.iter().find(|(t, _)| *t == kind) {
        Some(&(t, peer)) => (u16::from(t), u16::from(peer), false),
        None => (u16::from(kind), u16::from(code), true),
    }
}

/// The `1:`-prefixed Community ID of a flow seen from `source` to `destination`.
pub fn community_id(
    seed: u16,
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    ports: Ports,
) -> String {
    let (ports, one_way) = match ports {
        Ports::Transport(s, d) => (Some((s, d)), false),
        Ports::Icmp { kind, code } => {
            let (s, d, one_way) = icmp_ports(protocol, kind, code);
            (Some((s, d)), one_way)
        }
        Ports::None => (None, false),
    };
    let (mut s, mut d) = (octets(source), octets(destination));
    let mut ports = ports;
    let ordered = one_way || s < d || (s == d && ports.is_none_or(|(sp, dp)| sp < dp));
    if !ordered {
        std::mem::swap(&mut s, &mut d);
        ports = ports.map(|(sp, dp)| (dp, sp));
    }
    let mut input = Vec::with_capacity(40);
    input.extend_from_slice(&seed.to_be_bytes());
    input.extend_from_slice(&s);
    input.extend_from_slice(&d);
    input.extend_from_slice(&[protocol, 0]);
    if let Some((sp, dp)) = ports {
        input.extend_from_slice(&sp.to_be_bytes());
        input.extend_from_slice(&dp.to_be_bytes());
    }
    format!("1:{}", base64(&sha1(&input)))
}

fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// SHA-1 (FIPS 180-4). Community ID needs it; nothing here relies on its
/// collision resistance, since the hash only correlates records.
fn sha1(message: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let mut padded = message.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&((message.len() as u64) * 8).to_be_bytes());
    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (state, value) in h.iter_mut().zip([a, b, c, d, e]) {
            *state = state.wrapping_add(value);
        }
    }
    let mut out = [0u8; 20];
    for (chunk, word) in out.chunks_exact_mut(4).zip(h) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Standard base64 with padding (RFC 4648, section 4).
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> shift) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_and_base64_match_their_standard_vectors() {
        // FIPS 180-4 example "abc" and the empty message; RFC 4648 section 10.
        let hex = |b: [u8; 20]| pcap_evidence_core::hex::encode(&b);
        assert_eq!(
            hex(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(hex(sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        let million = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(sha1(&million)),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), expected);
        }
    }
}
