//! Classic pcap and pcapng file builders.
//!
//! Both builders write the container exactly as described by the format, with explicit
//! byte order, snap length and timestamps. Neither uses the production writer.

pub const LINKTYPE_NULL: u32 = 0;
pub const LINKTYPE_ETHERNET: u32 = 1;
pub const LINKTYPE_RAW: u32 = 101;
pub const LINKTYPE_LINUX_SLL: u32 = 113;
pub const LINKTYPE_IPV4: u32 = 228;
pub const LINKTYPE_IPV6: u32 = 229;
pub const LINKTYPE_LINUX_SLL2: u32 = 276;

fn put_u16(out: &mut Vec<u8>, big_endian: bool, value: u16) {
    out.extend_from_slice(&if big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    });
}

fn put_u32(out: &mut Vec<u8>, big_endian: bool, value: u32) {
    out.extend_from_slice(&if big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    });
}

fn length_u32(length: usize) -> u32 {
    u32::try_from(length).expect("length does not fit the 32-bit container field")
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PcapRecord {
    seconds: u32,
    fraction: u32,
    original_length: u32,
    captured: Vec<u8>,
}

/// A classic pcap file: one global header and a list of records.
///
/// ```
/// use pcap_evidence_testkit::capture::{Pcap, LINKTYPE_ETHERNET};
/// let file = Pcap::new(LINKTYPE_ETHERNET).packet(1, 0, &[0u8; 60]).bytes();
/// assert_eq!(file.len(), 24 + 16 + 60);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pcap {
    pub big_endian: bool,
    /// Nanosecond-resolution magic (0xa1b23c4d) instead of microsecond (0xa1b2c3d4).
    pub nanosecond: bool,
    pub version: (u16, u16),
    pub snap_length: u32,
    pub link_type: u32,
    records: Vec<PcapRecord>,
}

impl Pcap {
    /// Little-endian, microsecond timestamps, version 2.4, snap length 65535, no records.
    pub fn new(link_type: u32) -> Self {
        Self {
            big_endian: false,
            nanosecond: false,
            version: (2, 4),
            snap_length: 65535,
            link_type,
            records: Vec::new(),
        }
    }

    pub fn big_endian(mut self) -> Self {
        self.big_endian = true;
        self
    }

    pub fn nanosecond(mut self) -> Self {
        self.nanosecond = true;
        self
    }

    /// Sets the snap length used by the header and by later [`packet`](Self::packet) calls.
    pub fn snap_length(mut self, snap_length: u32) -> Self {
        self.snap_length = snap_length;
        self
    }

    /// Adds one packet as a capture with this snap length would record it: the original
    /// length is the frame's length and bytes beyond the snap length are not stored.
    /// `fraction` is in microseconds or nanoseconds according to the file's resolution.
    pub fn packet(self, seconds: u32, fraction: u32, frame: &[u8]) -> Self {
        let kept = frame.len().min(self.snap_length as usize);
        self.record(seconds, fraction, length_u32(frame.len()), &frame[..kept])
    }

    /// Adds one record with every field given, valid or not.
    pub fn record(
        mut self,
        seconds: u32,
        fraction: u32,
        original_length: u32,
        captured: &[u8],
    ) -> Self {
        self.records.push(PcapRecord {
            seconds,
            fraction,
            original_length,
            captured: captured.to_vec(),
        });
        self
    }

    /// Adds every frame with [`packet`](Self::packet); `timestamp` maps the frame's index
    /// in `frames` to `(seconds, fraction)`.
    pub fn packets<F: AsRef<[u8]>>(
        mut self,
        frames: &[F],
        timestamp: impl Fn(usize) -> (u32, u32),
    ) -> Self {
        for (index, frame) in frames.iter().enumerate() {
            let (seconds, fraction) = timestamp(index);
            self = self.packet(seconds, fraction, frame.as_ref());
        }
        self
    }

    pub fn bytes(&self) -> Vec<u8> {
        let big = self.big_endian;
        let mut out = Vec::new();
        let magic = if self.nanosecond {
            0xa1b2_3c4d
        } else {
            0xa1b2_c3d4
        };
        put_u32(&mut out, big, magic);
        put_u16(&mut out, big, self.version.0);
        put_u16(&mut out, big, self.version.1);
        put_u32(&mut out, big, 0); // thiszone
        put_u32(&mut out, big, 0); // sigfigs
        put_u32(&mut out, big, self.snap_length);
        put_u32(&mut out, big, self.link_type);
        for record in &self.records {
            put_u32(&mut out, big, record.seconds);
            put_u32(&mut out, big, record.fraction);
            put_u32(&mut out, big, length_u32(record.captured.len()));
            put_u32(&mut out, big, record.original_length);
            out.extend_from_slice(&record.captured);
        }
        out
    }
}

pub const BLOCK_SECTION_HEADER: u32 = 0x0a0d_0d0a;
pub const BLOCK_INTERFACE_DESCRIPTION: u32 = 1;
pub const BLOCK_SIMPLE_PACKET: u32 = 3;
pub const BLOCK_ENHANCED_PACKET: u32 = 6;

/// A pcapng file: a sequence of blocks, starting with a Section Header Block.
///
/// ```
/// use pcap_evidence_testkit::capture::{PcapNg, LINKTYPE_ETHERNET};
/// let file = PcapNg::new()
///     .interface(LINKTYPE_ETHERNET as u16, 0)
///     .packet(0, 1_700_000_000_000_000, &[0u8; 60])
///     .bytes();
/// assert_eq!(file.len(), 28 + 20 + 32 + 60);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcapNg {
    big_endian: bool,
    out: Vec<u8>,
    /// Snap length of each interface in the current section.
    snap_lengths: Vec<u32>,
}

impl Default for PcapNg {
    fn default() -> Self {
        Self::new()
    }
}

impl PcapNg {
    /// A little-endian file holding one Section Header Block.
    pub fn new() -> Self {
        Self::with_byte_order(false)
    }

    pub fn big_endian() -> Self {
        Self::with_byte_order(true)
    }

    fn with_byte_order(big_endian: bool) -> Self {
        Self {
            big_endian,
            out: Vec::new(),
            snap_lengths: Vec::new(),
        }
        .section()
    }

    /// Starts another section (version 1.0, unspecified section length, no options).
    /// Interface numbering restarts at zero.
    pub fn section(mut self) -> Self {
        let mut body = Vec::new();
        put_u32(&mut body, self.big_endian, 0x1a2b_3c4d);
        put_u16(&mut body, self.big_endian, 1);
        put_u16(&mut body, self.big_endian, 0);
        body.extend_from_slice(&[0xff; 8]);
        self.snap_lengths.clear();
        self.block(BLOCK_SECTION_HEADER, &body)
    }

    /// Adds an Interface Description Block with no options, so timestamps are in
    /// microseconds. A snap length of zero means unlimited.
    pub fn interface(self, link_type: u16, snap_length: u32) -> Self {
        self.interface_with_options(link_type, snap_length, &[])
    }

    /// Adds an Interface Description Block with an `if_tsresol` option. Values below 128
    /// are a power of ten (9 is nanoseconds); 128 and above are a power of two.
    pub fn interface_with_resolution(
        self,
        link_type: u16,
        snap_length: u32,
        resolution: u8,
    ) -> Self {
        let mut options = Vec::new();
        put_u16(&mut options, self.big_endian, 9); // if_tsresol
        put_u16(&mut options, self.big_endian, 1);
        options.extend_from_slice(&[resolution, 0, 0, 0]);
        options.extend_from_slice(&[0; 4]); // opt_endofopt
        self.interface_with_options(link_type, snap_length, &options)
    }

    /// Adds an Interface Description Block followed by `options`, which must already be
    /// encoded in this file's byte order, padded, and terminated if non-empty.
    pub fn interface_with_options(
        mut self,
        link_type: u16,
        snap_length: u32,
        options: &[u8],
    ) -> Self {
        let mut body = Vec::new();
        put_u16(&mut body, self.big_endian, link_type);
        put_u16(&mut body, self.big_endian, 0);
        put_u32(&mut body, self.big_endian, snap_length);
        body.extend_from_slice(options);
        self.snap_lengths.push(snap_length);
        self.block(BLOCK_INTERFACE_DESCRIPTION, &body)
    }

    /// Adds an Enhanced Packet Block as a capture on `interface` would record it: bytes
    /// beyond that interface's snap length are not stored. `timestamp` is the 64-bit count
    /// of the interface's time units.
    #[track_caller]
    pub fn packet(self, interface: u32, timestamp: u64, frame: &[u8]) -> Self {
        let snap = *self
            .snap_lengths
            .get(interface as usize)
            .unwrap_or_else(|| panic!("interface {interface} is not described in this section"));
        let kept = if snap == 0 {
            frame.len()
        } else {
            frame.len().min(snap as usize)
        };
        self.enhanced_packet(
            interface,
            timestamp,
            length_u32(frame.len()),
            &frame[..kept],
        )
    }

    /// Adds an Enhanced Packet Block with every field given, valid or not.
    pub fn enhanced_packet(
        self,
        interface: u32,
        timestamp: u64,
        original_length: u32,
        captured: &[u8],
    ) -> Self {
        let big = self.big_endian;
        let mut body = Vec::new();
        put_u32(&mut body, big, interface);
        put_u32(&mut body, big, (timestamp >> 32) as u32);
        put_u32(&mut body, big, timestamp as u32);
        put_u32(&mut body, big, length_u32(captured.len()));
        put_u32(&mut body, big, original_length);
        body.extend_from_slice(captured);
        self.block(BLOCK_ENHANCED_PACKET, &body)
    }

    /// Adds a Simple Packet Block, which has no timestamp and belongs to interface 0.
    pub fn simple_packet(self, original_length: u32, captured: &[u8]) -> Self {
        let mut body = Vec::new();
        put_u32(&mut body, self.big_endian, original_length);
        body.extend_from_slice(captured);
        self.block(BLOCK_SIMPLE_PACKET, &body)
    }

    /// Adds any block: `body` is padded with zeros to a multiple of four bytes and framed
    /// by the block type and the two equal total-length fields.
    pub fn block(mut self, block_type: u32, body: &[u8]) -> Self {
        let padded = body.len().div_ceil(4) * 4;
        let total = length_u32(padded + 12);
        put_u32(&mut self.out, self.big_endian, block_type);
        put_u32(&mut self.out, self.big_endian, total);
        self.out.extend_from_slice(body);
        self.out.resize(self.out.len() + padded - body.len(), 0);
        put_u32(&mut self.out, self.big_endian, total);
        self
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.out.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn pcap_header_and_records_have_the_documented_layout() {
        let file = Pcap::new(LINKTYPE_ETHERNET)
            .packet(0x0102_0304, 5, b"abc")
            .bytes();
        assert_eq!(
            hex::encode(&file),
            concat!(
                "d4c3b2a1", "0200", "0400", "00000000", "00000000", "ffff0000", "01000000",
                "04030201", "05000000", "03000000", "03000000", "616263"
            )
        );
        let big = Pcap::new(LINKTYPE_IPV6)
            .big_endian()
            .nanosecond()
            .packet(1, 999_999_999, b"z")
            .bytes();
        assert_eq!(
            hex::encode(&big),
            concat!(
                "a1b23c4d", "0002", "0004", "00000000", "00000000", "0000ffff", "000000e5",
                "00000001", "3b9ac9ff", "00000001", "00000001", "7a"
            )
        );
        assert_eq!(Pcap::new(LINKTYPE_RAW).bytes().len(), 24);
    }

    #[test]
    fn pcap_snap_length_truncates_stored_bytes_and_keeps_the_original_length() {
        let file = Pcap::new(LINKTYPE_ETHERNET)
            .snap_length(4)
            .packets(&[b"abcdefgh".to_vec(), b"xy".to_vec()], |index| {
                (10 + index as u32, 7)
            })
            .record(9, 9, 1, b"longer-than-claimed")
            .bytes();
        assert_eq!(&file[16..20], &4u32.to_le_bytes());
        let first = &file[24..];
        assert_eq!(&first[..4], &10u32.to_le_bytes());
        assert_eq!(&first[8..12], &4u32.to_le_bytes());
        assert_eq!(&first[12..16], &8u32.to_le_bytes());
        assert_eq!(&first[16..20], b"abcd");
        let second = &first[20..];
        assert_eq!(&second[..4], &11u32.to_le_bytes());
        assert_eq!(&second[8..16], &[2, 0, 0, 0, 2, 0, 0, 0]);
        let third = &second[18..];
        assert_eq!(&third[8..16], &[19, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(third.len(), 16 + 19);
    }

    /// Walks the block framing independently of the builder's bookkeeping.
    fn blocks(file: &[u8], big_endian: bool) -> Vec<(u32, Vec<u8>)> {
        let word = |at: usize| {
            let raw = file[at..at + 4].try_into().unwrap();
            if big_endian {
                u32::from_be_bytes(raw)
            } else {
                u32::from_le_bytes(raw)
            }
        };
        let mut found = Vec::new();
        let mut at = 0;
        while at < file.len() {
            let total = word(at + 4) as usize;
            assert_eq!(total % 4, 0);
            assert_eq!(word(at + total - 4) as usize, total, "trailing length");
            found.push((word(at), file[at + 8..at + total - 4].to_vec()));
            at += total;
        }
        assert_eq!(at, file.len());
        found
    }

    #[test]
    fn pcapng_blocks_are_framed_padded_and_ordered() {
        let file = PcapNg::new()
            .interface(1, 0)
            .interface_with_resolution(276, 6, 9)
            .packet(0, 0x0000_0001_0000_0002, b"abcde")
            .packet(1, 3, b"0123456789")
            .simple_packet(2, b"hi")
            .block(0x0bad_cafe, &[1, 2, 3, 4, 5, 6])
            .bytes();
        assert_eq!(
            hex::encode(&file[..28]),
            "0a0d0d0a1c0000004d3c2b1a01000000ffffffffffffffff1c000000"
        );
        let found = blocks(&file, false);
        let kinds: Vec<u32> = found.iter().map(|(kind, _)| *kind).collect();
        assert_eq!(kinds, [BLOCK_SECTION_HEADER, 1, 1, 6, 6, 3, 0x0bad_cafe]);
        assert_eq!(hex::encode(&found[1].1), "0100000000000000");
        assert_eq!(
            hex::encode(&found[2].1),
            "140100000600000009000100090000000000 0000".replace(' ', "")
        );
        // Interface, timestamp high, timestamp low, captured, original, data, padding.
        assert_eq!(
            hex::encode(&found[3].1),
            "0000000001000000020000000500000005000000 6162636465 000000".replace(' ', "")
        );
        // The second interface snaps at six bytes.
        assert_eq!(
            hex::encode(&found[4].1),
            "010000000000000003000000060000000a000000 303132333435 0000".replace(' ', "")
        );
        assert_eq!(hex::encode(&found[5].1), "0200000068690000");
        assert_eq!(hex::encode(&found[6].1), "0102030405060000");
    }

    #[test]
    fn pcapng_big_endian_and_new_sections_restart_interfaces() {
        let file = PcapNg::big_endian()
            .interface_with_resolution(1, 0xffff, 0x80 | 10)
            .section()
            .interface(228, 0)
            .enhanced_packet(0, 7, 1500, b"\x45")
            .bytes();
        assert_eq!(
            hex::encode(&file[..28]),
            "0a0d0d0a0000001c1a2b3c4d00010000ffffffffffffffff0000001c"
        );
        let found = blocks(&file, true);
        assert_eq!(found.len(), 5);
        assert_eq!(
            hex::encode(&found[1].1),
            "000100000000ffff000900018a00000000000000"
        );
        assert_eq!(found[2].0, BLOCK_SECTION_HEADER);
        assert_eq!(hex::encode(&found[3].1), "00e4000000000000");
        assert_eq!(
            hex::encode(&found[4].1),
            "000000000000000000000007 00000001 000005dc 45000000".replace(' ', "")
        );
    }

    #[test]
    #[should_panic(expected = "interface 0 is not described in this section")]
    fn pcapng_packet_needs_an_interface_in_the_current_section() {
        let _ = PcapNg::new().interface(1, 0).section().packet(0, 0, b"x");
    }
}
