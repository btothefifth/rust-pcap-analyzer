//! BGP-4 messages (RFC 4271) and the MRT (RFC 6396, 8050) and BMP (RFC 7854) containers
//! that carry them.
//!
//! Every builder writes the wire layout directly from the RFC text and shares nothing with
//! the production decoders. Builders take the values a test wants to pin and compute only
//! lengths and counts, so a test can reproduce an exact byte layout and then patch fields
//! to make it malformed.
//!
//! ```
//! use pcap_evidence_testkit::bgp::{self, attribute, Open, ORIGIN};
//! let open = Open::new(65001, [192, 0, 2, 1]).message();
//! assert_eq!(open.len(), 29);
//! let update = bgp::update(&[], &attribute(0x40, ORIGIN, &[0]), &bgp::prefix(24, &[198, 51, 100]));
//! assert_eq!(&update[16..19], &[0, 31, bgp::UPDATE]);
//! ```

/// Message types (RFC 4271 section 4.1, RFC 2918).
pub const OPEN: u8 = 1;
pub const UPDATE: u8 = 2;
pub const NOTIFICATION: u8 = 3;
pub const KEEPALIVE: u8 = 4;
pub const ROUTE_REFRESH: u8 = 5;

/// The two-octet AS number that stands in for a four-octet one (RFC 6793).
pub const AS_TRANS: u16 = 23_456;

/// Path attribute flag bits (RFC 4271 section 4.3).
pub const FLAG_OPTIONAL: u8 = 0x80;
pub const FLAG_TRANSITIVE: u8 = 0x40;
pub const FLAG_PARTIAL: u8 = 0x20;
pub const FLAG_EXTENDED_LENGTH: u8 = 0x10;

/// Path attribute type codes.
pub const ORIGIN: u8 = 1;
pub const AS_PATH: u8 = 2;
pub const NEXT_HOP: u8 = 3;
pub const MULTI_EXIT_DISC: u8 = 4;
pub const LOCAL_PREF: u8 = 5;
pub const ATOMIC_AGGREGATE: u8 = 6;
pub const AGGREGATOR: u8 = 7;
pub const COMMUNITIES: u8 = 8;
pub const MP_REACH_NLRI: u8 = 14;
pub const MP_UNREACH_NLRI: u8 = 15;
pub const AS4_PATH: u8 = 17;
pub const AS4_AGGREGATOR: u8 = 18;
pub const LARGE_COMMUNITY: u8 = 32;

/// AS_PATH segment types.
pub const AS_SET: u8 = 1;
pub const AS_SEQUENCE: u8 = 2;

/// Capability codes used by the tests (RFC 5492 registry).
pub const CAPABILITY_MULTIPROTOCOL: u8 = 1;
pub const CAPABILITY_ROUTE_REFRESH: u8 = 2;
pub const CAPABILITY_FOUR_OCTET_AS: u8 = 65;
pub const CAPABILITY_ADD_PATH: u8 = 69;

/// One BGP message: the all-ones marker, the total length, the type and `body`.
/// Panics if the message would exceed 65535 bytes.
#[track_caller]
pub fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(19 + body.len()).expect("BGP message over 65535 bytes");
    message_with_length(kind, length, body)
}

/// Like [`message`], but writes `length` in the header whatever the body's size.
pub fn message_with_length(kind: u8, length: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(19 + body.len());
    bytes.extend_from_slice(&[0xff; 16]);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.push(kind);
    bytes.extend_from_slice(body);
    bytes
}

/// A KEEPALIVE: the 19-byte header alone.
pub fn keepalive() -> Vec<u8> {
    message(KEEPALIVE, &[])
}

/// One capability (RFC 5492): code, one-byte length, value.
#[track_caller]
pub fn capability(code: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![
        code,
        u8::try_from(value.len()).expect("capability value over 255 bytes"),
    ];
    bytes.extend_from_slice(value);
    bytes
}

/// The four-octet AS number capability (RFC 6793) announcing `asn`.
pub fn four_octet_as_capability(asn: u32) -> Vec<u8> {
    capability(CAPABILITY_FOUR_OCTET_AS, &asn.to_be_bytes())
}

/// An OPEN message (RFC 4271 section 4.2).
///
/// `parameters` holds the encoded optional parameters; their total length is computed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    pub version: u8,
    pub my_as: u16,
    pub hold_time: u16,
    pub identifier: [u8; 4],
    pub parameters: Vec<u8>,
}

impl Open {
    /// Version 4, hold time 90, no optional parameters.
    pub fn new(my_as: u16, identifier: [u8; 4]) -> Self {
        Self {
            version: 4,
            my_as,
            hold_time: 90,
            identifier,
            parameters: Vec::new(),
        }
    }

    /// Appends one optional parameter: type, one-byte length, value.
    #[track_caller]
    pub fn parameter(mut self, kind: u8, value: &[u8]) -> Self {
        self.parameters.push(kind);
        self.parameters
            .push(u8::try_from(value.len()).expect("optional parameter over 255 bytes"));
        self.parameters.extend_from_slice(value);
        self
    }

    /// Appends one Capabilities optional parameter (type 2) holding `capabilities`, the
    /// concatenated [`capability`] encodings. An empty slice still writes the parameter.
    #[track_caller]
    pub fn capabilities(self, capabilities: &[u8]) -> Self {
        self.parameter(2, capabilities)
    }

    /// The OPEN body: everything after the 19-byte header.
    #[track_caller]
    pub fn body(&self) -> Vec<u8> {
        let mut body = vec![self.version];
        body.extend_from_slice(&self.my_as.to_be_bytes());
        body.extend_from_slice(&self.hold_time.to_be_bytes());
        body.extend_from_slice(&self.identifier);
        body.push(u8::try_from(self.parameters.len()).expect("optional parameters over 255 bytes"));
        body.extend_from_slice(&self.parameters);
        body
    }

    /// The complete OPEN message.
    #[track_caller]
    pub fn message(&self) -> Vec<u8> {
        message(OPEN, &self.body())
    }
}

/// One path attribute. The length field is two bytes when `flags` has
/// [`FLAG_EXTENDED_LENGTH`] and one byte otherwise.
#[track_caller]
pub fn attribute(flags: u8, code: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![flags, code];
    if flags & FLAG_EXTENDED_LENGTH == 0 {
        bytes.push(u8::try_from(value.len()).expect("attribute value over 255 bytes"));
    } else {
        bytes.extend_from_slice(
            &u16::try_from(value.len())
                .expect("attribute value over 65535 bytes")
                .to_be_bytes(),
        );
    }
    bytes.extend_from_slice(value);
    bytes
}

/// One AS_PATH or AS4_PATH segment: type, count, then each AS number in two or four
/// octets. Panics if a number does not fit two octets when `four_octet` is false.
#[track_caller]
pub fn as_path_segment(segment_type: u8, four_octet: bool, asns: &[u32]) -> Vec<u8> {
    let mut bytes = vec![
        segment_type,
        u8::try_from(asns.len()).expect("AS path segment over 255 numbers"),
    ];
    for &asn in asns {
        if four_octet {
            bytes.extend_from_slice(&asn.to_be_bytes());
        } else {
            let asn = u16::try_from(asn).expect("AS number does not fit two octets");
            bytes.extend_from_slice(&asn.to_be_bytes());
        }
    }
    bytes
}

/// One NLRI prefix (RFC 4271 section 4.3): the length in bits, then the bytes of
/// `address` it needs. `address` must hold at least that many bytes; extra are ignored.
#[track_caller]
pub fn prefix(length: u8, address: &[u8]) -> Vec<u8> {
    let needed = usize::from(length).div_ceil(8);
    assert!(
        address.len() >= needed,
        "a /{length} prefix needs {needed} address bytes"
    );
    let mut bytes = vec![length];
    bytes.extend_from_slice(&address[..needed]);
    bytes
}

/// The UPDATE body: withdrawn routes and path attributes, each behind its two-byte
/// length, then the NLRI.
#[track_caller]
pub fn update_body(withdrawn: &[u8], attributes: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + withdrawn.len() + attributes.len() + nlri.len());
    body.extend_from_slice(
        &u16::try_from(withdrawn.len())
            .expect("withdrawn routes over 65535 bytes")
            .to_be_bytes(),
    );
    body.extend_from_slice(withdrawn);
    body.extend_from_slice(
        &u16::try_from(attributes.len())
            .expect("path attributes over 65535 bytes")
            .to_be_bytes(),
    );
    body.extend_from_slice(attributes);
    body.extend_from_slice(nlri);
    body
}

/// A complete UPDATE message; see [`update_body`].
#[track_caller]
pub fn update(withdrawn: &[u8], attributes: &[u8], nlri: &[u8]) -> Vec<u8> {
    message(UPDATE, &update_body(withdrawn, attributes, nlri))
}

/// MRT records (RFC 6396) and the TABLE_DUMP_V2 and BGP4MP bodies inside them, including
/// the ADD-PATH variants of RFC 8050.
pub mod mrt {
    /// Record types.
    pub const TABLE_DUMP_V2: u16 = 13;
    pub const BGP4MP: u16 = 16;
    pub const BGP4MP_ET: u16 = 17;

    /// TABLE_DUMP_V2 subtypes.
    pub const PEER_INDEX_TABLE: u16 = 1;
    pub const RIB_IPV4_UNICAST: u16 = 2;
    pub const RIB_IPV4_MULTICAST: u16 = 3;
    pub const RIB_IPV6_UNICAST: u16 = 4;
    pub const RIB_IPV6_MULTICAST: u16 = 5;
    pub const RIB_GENERIC: u16 = 6;
    pub const RIB_IPV4_UNICAST_ADDPATH: u16 = 8;
    pub const RIB_IPV4_MULTICAST_ADDPATH: u16 = 9;
    pub const RIB_IPV6_UNICAST_ADDPATH: u16 = 10;
    pub const RIB_IPV6_MULTICAST_ADDPATH: u16 = 11;
    pub const RIB_GENERIC_ADDPATH: u16 = 12;

    /// BGP4MP and BGP4MP_ET subtypes.
    pub const STATE_CHANGE: u16 = 0;
    pub const MESSAGE: u16 = 1;
    pub const MESSAGE_AS4: u16 = 4;
    pub const STATE_CHANGE_AS4: u16 = 5;
    pub const MESSAGE_LOCAL: u16 = 6;
    pub const MESSAGE_AS4_LOCAL: u16 = 7;
    pub const MESSAGE_ADDPATH: u16 = 8;
    pub const MESSAGE_AS4_ADDPATH: u16 = 9;
    pub const MESSAGE_LOCAL_ADDPATH: u16 = 10;
    pub const MESSAGE_AS4_LOCAL_ADDPATH: u16 = 11;

    /// One record: timestamp, type, subtype, length, then `body`.
    #[track_caller]
    pub fn record(seconds: u32, kind: u16, subtype: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(12 + body.len());
        bytes.extend_from_slice(&seconds.to_be_bytes());
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&subtype.to_be_bytes());
        bytes.extend_from_slice(
            &u32::try_from(body.len())
                .expect("MRT body over 4 GiB")
                .to_be_bytes(),
        );
        bytes.extend_from_slice(body);
        bytes
    }

    /// One extended-timestamp record (section 3): the microsecond field follows the
    /// common header and is counted in its length.
    #[track_caller]
    pub fn record_et(
        seconds: u32,
        microseconds: u32,
        kind: u16,
        subtype: u16,
        body: &[u8],
    ) -> Vec<u8> {
        let mut extended = microseconds.to_be_bytes().to_vec();
        extended.extend_from_slice(body);
        record(seconds, kind, subtype, &extended)
    }

    /// The fields that open every BGP4MP STATE_CHANGE and MESSAGE body: peer and local
    /// AS numbers, interface index, address family and both addresses.
    ///
    /// The AS numbers are written in four octets when `four_octet_as` is set (the `_AS4`
    /// subtypes) and in two otherwise. `afi` and the addresses are written as given, so
    /// they can disagree.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Bgp4mp {
        pub peer_as: u32,
        pub local_as: u32,
        pub four_octet_as: bool,
        pub interface: u16,
        pub afi: u16,
        pub peer: Vec<u8>,
        pub local: Vec<u8>,
    }

    impl Bgp4mp {
        /// Two-octet AS numbers, interface 0, AFI 1.
        pub fn ipv4(peer_as: u32, local_as: u32, peer: [u8; 4], local: [u8; 4]) -> Self {
            Self {
                peer_as,
                local_as,
                four_octet_as: false,
                interface: 0,
                afi: 1,
                peer: peer.to_vec(),
                local: local.to_vec(),
            }
        }

        /// Two-octet AS numbers, interface 0, AFI 2.
        pub fn ipv6(peer_as: u32, local_as: u32, peer: [u8; 16], local: [u8; 16]) -> Self {
            Self {
                afi: 2,
                peer: peer.to_vec(),
                local: local.to_vec(),
                ..Self::ipv4(peer_as, local_as, [0; 4], [0; 4])
            }
        }

        /// Writes the AS numbers in four octets.
        pub fn as4(mut self) -> Self {
            self.four_octet_as = true;
            self
        }

        pub fn interface(mut self, interface: u16) -> Self {
            self.interface = interface;
            self
        }

        /// The common fields alone.
        #[track_caller]
        pub fn header(&self) -> Vec<u8> {
            let mut bytes = Vec::new();
            for asn in [self.peer_as, self.local_as] {
                if self.four_octet_as {
                    bytes.extend_from_slice(&asn.to_be_bytes());
                } else {
                    let asn = u16::try_from(asn).expect("AS number does not fit two octets");
                    bytes.extend_from_slice(&asn.to_be_bytes());
                }
            }
            bytes.extend_from_slice(&self.interface.to_be_bytes());
            bytes.extend_from_slice(&self.afi.to_be_bytes());
            bytes.extend_from_slice(&self.peer);
            bytes.extend_from_slice(&self.local);
            bytes
        }

        /// A STATE_CHANGE body: the common fields, then the old and new FSM states.
        #[track_caller]
        pub fn state_change(&self, old: u16, new: u16) -> Vec<u8> {
            let mut body = self.header();
            body.extend_from_slice(&old.to_be_bytes());
            body.extend_from_slice(&new.to_be_bytes());
            body
        }

        /// A MESSAGE body: the common fields, then `bgp_message` as given.
        #[track_caller]
        pub fn message(&self, bgp_message: &[u8]) -> Vec<u8> {
            let mut body = self.header();
            body.extend_from_slice(bgp_message);
            body
        }
    }

    /// Peer type bits of a PEER_INDEX_TABLE entry.
    pub const PEER_IPV6: u8 = 0x01;
    pub const PEER_AS4: u8 = 0x02;

    /// One PEER_INDEX_TABLE entry. The address is 4 or 16 bytes and the AS number 2 or 4
    /// as `peer_type`'s bits say; `address` must have that length.
    #[track_caller]
    pub fn peer_entry(peer_type: u8, bgp_id: [u8; 4], address: &[u8], asn: u32) -> Vec<u8> {
        let address_length = if peer_type & PEER_IPV6 == 0 { 4 } else { 16 };
        assert_eq!(
            address.len(),
            address_length,
            "peer type {peer_type:#04x} needs a {address_length}-byte address"
        );
        let mut bytes = vec![peer_type];
        bytes.extend_from_slice(&bgp_id);
        bytes.extend_from_slice(address);
        if peer_type & PEER_AS4 == 0 {
            let asn = u16::try_from(asn).expect("AS number does not fit two octets");
            bytes.extend_from_slice(&asn.to_be_bytes());
        } else {
            bytes.extend_from_slice(&asn.to_be_bytes());
        }
        bytes
    }

    /// A PEER_INDEX_TABLE body: collector BGP ID, view name, then `entries` (each a
    /// [`peer_entry`]) behind their count.
    #[track_caller]
    pub fn peer_index_table(collector: [u8; 4], view_name: &[u8], entries: &[Vec<u8>]) -> Vec<u8> {
        let mut body = collector.to_vec();
        body.extend_from_slice(
            &u16::try_from(view_name.len())
                .expect("view name over 65535 bytes")
                .to_be_bytes(),
        );
        body.extend_from_slice(view_name);
        body.extend_from_slice(
            &u16::try_from(entries.len())
                .expect("over 65535 peers")
                .to_be_bytes(),
        );
        for entry in entries {
            body.extend_from_slice(entry);
        }
        body
    }

    /// One RIB entry: peer index, originated time, then `attributes` behind their length.
    #[track_caller]
    pub fn rib_entry(peer_index: u16, originated: u32, attributes: &[u8]) -> Vec<u8> {
        rib_entry_with(peer_index, originated, None, attributes)
    }

    /// One RIB entry of an ADD-PATH RIB subtype (RFC 8050 section 4.1): the path
    /// identifier sits between the originated time and the attribute length.
    #[track_caller]
    pub fn rib_entry_addpath(
        peer_index: u16,
        originated: u32,
        path_id: u32,
        attributes: &[u8],
    ) -> Vec<u8> {
        rib_entry_with(peer_index, originated, Some(path_id), attributes)
    }

    #[track_caller]
    fn rib_entry_with(
        peer_index: u16,
        originated: u32,
        path_id: Option<u32>,
        attributes: &[u8],
    ) -> Vec<u8> {
        let mut bytes = peer_index.to_be_bytes().to_vec();
        bytes.extend_from_slice(&originated.to_be_bytes());
        if let Some(path_id) = path_id {
            bytes.extend_from_slice(&path_id.to_be_bytes());
        }
        bytes.extend_from_slice(
            &u16::try_from(attributes.len())
                .expect("attributes over 65535 bytes")
                .to_be_bytes(),
        );
        bytes.extend_from_slice(attributes);
        bytes
    }

    /// An AFI/SAFI-specific RIB body (subtypes 2–5 and 8–11): sequence number, `prefix`
    /// as encoded by [`super::prefix`], then `entries` behind their count.
    #[track_caller]
    pub fn rib(sequence: u32, prefix: &[u8], entries: &[Vec<u8>]) -> Vec<u8> {
        let mut body = sequence.to_be_bytes().to_vec();
        body.extend_from_slice(prefix);
        push_entries(&mut body, entries);
        body
    }

    /// A RIB_GENERIC body (subtypes 6 and 12): sequence number, AFI, SAFI, `nlri` as
    /// given, then `entries` behind their count.
    #[track_caller]
    pub fn rib_generic(
        sequence: u32,
        afi: u16,
        safi: u8,
        nlri: &[u8],
        entries: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut body = sequence.to_be_bytes().to_vec();
        body.extend_from_slice(&afi.to_be_bytes());
        body.push(safi);
        body.extend_from_slice(nlri);
        push_entries(&mut body, entries);
        body
    }

    #[track_caller]
    fn push_entries(body: &mut Vec<u8>, entries: &[Vec<u8>]) {
        body.extend_from_slice(
            &u16::try_from(entries.len())
                .expect("over 65535 RIB entries")
                .to_be_bytes(),
        );
        for entry in entries {
            body.extend_from_slice(entry);
        }
    }
}

/// BMP version 3 messages (RFC 7854).
pub mod bmp {
    pub const VERSION: u8 = 3;

    /// Message types.
    pub const ROUTE_MONITORING: u8 = 0;
    pub const STATISTICS_REPORT: u8 = 1;
    pub const PEER_DOWN: u8 = 2;
    pub const PEER_UP: u8 = 3;
    pub const INITIATION: u8 = 4;
    pub const TERMINATION: u8 = 5;
    pub const ROUTE_MIRRORING: u8 = 6;

    /// Per-peer header flag bits.
    pub const FLAG_IPV6: u8 = 0x80;
    pub const FLAG_POST_POLICY: u8 = 0x40;
    pub const FLAG_TWO_OCTET_AS: u8 = 0x20;

    /// One message: version 3, the total length in four bytes, the type, then `body`.
    #[track_caller]
    pub fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(6 + body.len()).expect("BMP message over 4 GiB");
        let mut bytes = vec![VERSION];
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.push(kind);
        bytes.extend_from_slice(body);
        bytes
    }

    /// One Information TLV of an Initiation or Termination message: two-byte type and
    /// length, then the value.
    #[track_caller]
    pub fn tlv(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = kind.to_be_bytes().to_vec();
        bytes.extend_from_slice(
            &u16::try_from(value.len())
                .expect("TLV value over 65535 bytes")
                .to_be_bytes(),
        );
        bytes.extend_from_slice(value);
        bytes
    }

    /// The 42-byte per-peer header (section 4.2).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PeerHeader {
        pub peer_type: u8,
        pub flags: u8,
        pub distinguisher: [u8; 8],
        /// The address field as written; an IPv4 peer has twelve zero bytes first.
        pub address: [u8; 16],
        pub asn: u32,
        pub bgp_id: [u8; 4],
        pub seconds: u32,
        pub microseconds: u32,
    }

    impl PeerHeader {
        /// A global-instance (type 0) IPv4 peer with no flags and a zero timestamp.
        pub fn ipv4(address: [u8; 4], asn: u32, bgp_id: [u8; 4]) -> Self {
            Self {
                peer_type: 0,
                flags: 0,
                distinguisher: [0; 8],
                address: mapped(address),
                asn,
                bgp_id,
                seconds: 0,
                microseconds: 0,
            }
        }

        pub fn flags(mut self, flags: u8) -> Self {
            self.flags = flags;
            self
        }

        pub fn time(mut self, seconds: u32, microseconds: u32) -> Self {
            self.seconds = seconds;
            self.microseconds = microseconds;
            self
        }

        pub fn bytes(&self) -> Vec<u8> {
            let mut bytes = vec![self.peer_type, self.flags];
            bytes.extend_from_slice(&self.distinguisher);
            bytes.extend_from_slice(&self.address);
            bytes.extend_from_slice(&self.asn.to_be_bytes());
            bytes.extend_from_slice(&self.bgp_id);
            bytes.extend_from_slice(&self.seconds.to_be_bytes());
            bytes.extend_from_slice(&self.microseconds.to_be_bytes());
            bytes
        }
    }

    /// The 16-byte address field holding an IPv4 address: twelve zero bytes, then it.
    pub fn mapped(address: [u8; 4]) -> [u8; 16] {
        let mut field = [0; 16];
        field[12..].copy_from_slice(&address);
        field
    }

    /// A Route Monitoring message: the per-peer header, then `bgp_message`.
    pub fn route_monitoring(peer: &PeerHeader, bgp_message: &[u8]) -> Vec<u8> {
        let mut body = peer.bytes();
        body.extend_from_slice(bgp_message);
        message(ROUTE_MONITORING, &body)
    }

    /// A Peer Down message: the per-peer header, the reason, then `data`.
    pub fn peer_down(peer: &PeerHeader, reason: u8, data: &[u8]) -> Vec<u8> {
        let mut body = peer.bytes();
        body.push(reason);
        body.extend_from_slice(data);
        message(PEER_DOWN, &body)
    }

    /// The fields a Peer Up notification adds after the per-peer header (section 4.10).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PeerUp {
        /// The local address field as written; see [`mapped`].
        pub local_address: [u8; 16],
        pub local_port: u16,
        pub remote_port: u16,
        pub sent_open: Vec<u8>,
        pub received_open: Vec<u8>,
        /// Information TLVs after the two OPENs.
        pub information: Vec<u8>,
    }

    impl PeerUp {
        /// The body after the per-peer header.
        pub fn body(&self) -> Vec<u8> {
            let mut body = self.local_address.to_vec();
            body.extend_from_slice(&self.local_port.to_be_bytes());
            body.extend_from_slice(&self.remote_port.to_be_bytes());
            body.extend_from_slice(&self.sent_open);
            body.extend_from_slice(&self.received_open);
            body.extend_from_slice(&self.information);
            body
        }

        /// The complete Peer Up message for `peer`.
        pub fn message(&self, peer: &PeerHeader) -> Vec<u8> {
            let mut body = peer.bytes();
            body.extend_from_slice(&self.body());
            message(PEER_UP, &body)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    fn origin_igp() -> Vec<u8> {
        attribute(FLAG_TRANSITIVE, ORIGIN, &[0])
    }

    #[test]
    fn message_header_and_keepalive() {
        assert_eq!(
            hex::encode(&keepalive()),
            "ffffffffffffffffffffffffffffffff001304"
        );
        assert_eq!(
            hex::encode(&message(ROUTE_REFRESH, &[0, 1, 0, 1])),
            "ffffffffffffffffffffffffffffffff00170500010001"
        );
        assert_eq!(&message_with_length(UPDATE, 4096, &[])[16..19], [16, 0, 2]);
        assert_eq!(message(UPDATE, &[0; 65516]).len(), 65535);
    }

    #[test]
    #[should_panic(expected = "BGP message over 65535 bytes")]
    fn oversized_messages_are_refused() {
        message(UPDATE, &[0; 65517]);
    }

    #[test]
    fn open_without_and_with_capabilities() {
        // No optional parameters: the 29-byte OPEN of the MRT and BMP fixtures.
        assert_eq!(
            hex::encode(&Open::new(65001, [192, 0, 2, 1]).message()),
            "ffffffffffffffffffffffffffffffff001d0104fde9005ac000020100"
        );
        // One Capabilities parameter carrying the four-octet AS capability for AS 65551,
        // with AS_TRANS in My Autonomous System.
        let as4 = Open::new(AS_TRANS, [192, 0, 2, 2])
            .capabilities(&four_octet_as_capability(65_551))
            .message();
        assert_eq!(
            hex::encode(&as4),
            "ffffffffffffffffffffffffffffffff00250104 5ba0005a c0000202 08 0206 4104 0001000f"
                .replace(' ', "")
        );
        // An empty Capabilities parameter is still written.
        let empty = Open::new(65000, [192, 0, 2, 1]).capabilities(&[]);
        assert_eq!(empty.body(), [4, 0xfd, 0xe8, 0, 90, 192, 0, 2, 1, 2, 2, 0]);
        // Several capabilities share one parameter; extra parameters follow it.
        let several = Open::new(1, [1, 2, 3, 4])
            .capabilities(
                &[
                    capability(CAPABILITY_MULTIPROTOCOL, &[0, 1, 0, 1]),
                    capability(CAPABILITY_ROUTE_REFRESH, &[]),
                ]
                .concat(),
            )
            .parameter(2, &capability(CAPABILITY_ADD_PATH, &[0, 1, 1, 3]));
        assert_eq!(
            hex::encode(&several.body()),
            "04 0001 005a 01020304 12 0208 0104 00010001 0200 0206 4504 00010103".replace(' ', "")
        );
        let mut changed = Open::new(7, [0; 4]);
        changed.version = 3;
        changed.hold_time = 0;
        assert_eq!(changed.body(), [3, 0, 7, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn attributes_choose_the_length_width_from_the_flags() {
        assert_eq!(origin_igp(), [0x40, 1, 1, 0]);
        assert_eq!(
            attribute(FLAG_OPTIONAL, MULTI_EXIT_DISC, &200u32.to_be_bytes()),
            [0x80, 4, 4, 0, 0, 0, 200]
        );
        assert_eq!(
            attribute(
                FLAG_OPTIONAL | FLAG_EXTENDED_LENGTH,
                MP_UNREACH_NLRI,
                &[0, 25, 70]
            ),
            [0x90, 15, 0, 3, 0, 25, 70]
        );
        assert_eq!(attribute(0x40, ATOMIC_AGGREGATE, &[]), [0x40, 6, 0]);
        assert_eq!(attribute(0xd0, 99, &[0; 300])[..4], [0xd0, 99, 1, 44]);
    }

    #[test]
    fn as_path_segments_and_prefixes() {
        assert_eq!(
            as_path_segment(AS_SEQUENCE, false, &[65001]),
            [2, 1, 0xfd, 0xe9]
        );
        assert_eq!(
            as_path_segment(AS_SET, true, &[65551, 1]),
            [1, 2, 0, 1, 0, 0x0f, 0, 0, 0, 1]
        );
        assert_eq!(prefix(24, &[198, 51, 100, 7]), [24, 198, 51, 100]);
        assert_eq!(
            prefix(32, &[0x20, 1, 0x0d, 0xb8]),
            [32, 0x20, 1, 0x0d, 0xb8]
        );
        assert_eq!(prefix(17, &[10, 1, 128]), [17, 10, 1, 128]);
        assert_eq!(prefix(0, &[]), [0]);
    }

    #[test]
    #[should_panic(expected = "does not fit two octets")]
    fn two_octet_paths_refuse_wide_numbers() {
        as_path_segment(AS_SEQUENCE, false, &[65_536]);
    }

    #[test]
    fn update_announcement_and_withdrawal() {
        // ORIGIN IGP, AS_SEQUENCE [65001], NEXT_HOP 192.0.2.9; announces 198.51.100.0/24.
        let attributes = [
            origin_igp(),
            attribute(
                FLAG_TRANSITIVE,
                AS_PATH,
                &as_path_segment(AS_SEQUENCE, false, &[65001]),
            ),
            attribute(FLAG_TRANSITIVE, NEXT_HOP, &[192, 0, 2, 9]),
        ]
        .concat();
        let announce = update(&[], &attributes, &prefix(24, &[198, 51, 100]));
        assert_eq!(
            hex::encode(&announce),
            "ffffffffffffffffffffffffffffffff002d02 0000 0012 40010100 40020402 01fde9 400304c0000209 18c63364"
                .replace(' ', "")
        );
        let withdraw = update(&prefix(24, &[198, 51, 100]), &[], &[]);
        assert_eq!(&withdraw[19..], [0, 4, 24, 198, 51, 100, 0, 0]);
        assert_eq!(update_body(&[], &[], &[]), [0, 0, 0, 0]);
    }

    #[test]
    fn mrt_records_and_extended_timestamps() {
        assert_eq!(
            hex::encode(&mrt::record(11, mrt::TABLE_DUMP_V2, 1, &[0xaa])),
            "0000000b000d000100000001aa"
        );
        let extended = mrt::record_et(21, 123_456, mrt::BGP4MP_ET, mrt::MESSAGE, &[0xbb]);
        assert_eq!(
            hex::encode(&extended),
            "00000015001100010000000500 01e240 bb".replace(' ', "")
        );
        assert_eq!(extended, mrt::record(21, 17, 1, &[0, 1, 0xe2, 0x40, 0xbb]));
    }

    #[test]
    fn bgp4mp_headers_in_two_and_four_octets() {
        let carrier =
            mrt::Bgp4mp::ipv4(64512, 64513, [198, 51, 100, 1], [198, 51, 100, 2]).interface(7);
        assert_eq!(
            hex::encode(&carrier.state_change(3, 4)),
            "fc00fc0100070001c6336401c633640200030004"
        );
        assert_eq!(
            carrier.message(&keepalive())[16..],
            keepalive()[..],
            "the message follows the sixteen header bytes unchanged"
        );
        let wide = mrt::Bgp4mp::ipv4(65551, 65552, [203, 0, 113, 9], [192, 0, 2, 1])
            .as4()
            .interface(2);
        assert_eq!(
            hex::encode(&wide.header()),
            "0001000f000100100002 0001 cb007109c0000201".replace(' ', "")
        );
        let v6 = mrt::Bgp4mp::ipv6(
            65001,
            65002,
            crate::packet::ipv6_address("2001:db8::1"),
            crate::packet::ipv6_address("2001:db8::2"),
        );
        let header = v6.header();
        assert_eq!(header.len(), 8 + 32);
        assert_eq!(&header[..8], [0xfd, 0xe9, 0xfd, 0xea, 0, 0, 0, 2]);
        assert_eq!(header[8 + 15], 1);
        assert_eq!(header[8 + 31], 2);
    }

    #[test]
    fn table_dump_v2_peer_index_and_ribs() {
        // Collector 192.0.2.1, view "v", one IPv4 peer with a four-octet AS.
        let table = mrt::peer_index_table(
            [192, 0, 2, 1],
            b"v",
            &[mrt::peer_entry(
                mrt::PEER_AS4,
                [192, 0, 2, 2],
                &[203, 0, 113, 9],
                65551,
            )],
        );
        assert_eq!(
            hex::encode(&table),
            "c0000201 0001 76 0001 02 c0000202 cb007109 0001000f".replace(' ', "")
        );
        let v6_peer = mrt::peer_entry(mrt::PEER_IPV6, [1, 1, 1, 1], &[0; 16], 64512);
        assert_eq!(v6_peer.len(), 1 + 4 + 16 + 2);
        let entry = mrt::rib_entry(0, 10, &origin_igp());
        assert_eq!(entry, [0, 0, 0, 0, 0, 10, 0, 4, 0x40, 1, 1, 0]);
        let rib = mrt::rib(7, &prefix(8, &[10]), &[entry.clone()]);
        assert_eq!(rib[..8], [0, 0, 0, 7, 8, 10, 0, 1]);
        assert_eq!(rib.len(), 4 + 2 + 2 + entry.len());
        assert_eq!(
            mrt::rib_entry_addpath(1, 9, 0x1020_3040, &[]),
            [0, 1, 0, 0, 0, 9, 0x10, 0x20, 0x30, 0x40, 0, 0]
        );
        let generic = mrt::rib_generic(8, 2, 1, &prefix(32, &[0x20, 1, 0x0d, 0xb8]), &[]);
        assert_eq!(
            hex::encode(&generic),
            "00000008 0002 01 2020010db8 0000".replace(' ', "")
        );
    }

    #[test]
    fn bmp_messages() {
        let peer = bmp::PeerHeader::ipv4([192, 0, 2, 1], 65001, [10, 0, 0, 1]).time(100, 7);
        let header = peer.bytes();
        assert_eq!(header.len(), 42);
        assert_eq!(
            hex::encode(&header),
            "0000 0000000000000000 000000000000000000000000c0000201 0000fde9 0a000001 00000064 00000007"
                .replace(' ', "")
        );
        assert_eq!(peer.clone().flags(0x40).bytes()[1], 0x40);
        let monitoring = bmp::route_monitoring(&peer, &keepalive());
        assert_eq!(&monitoring[..6], [3, 0, 0, 0, 67, 0]);
        assert_eq!(&monitoring[48..], keepalive());
        assert_eq!(
            bmp::peer_down(&peer, 4, &[])[..6],
            [3, 0, 0, 0, 49, bmp::PEER_DOWN]
        );
        let up = bmp::PeerUp {
            local_address: bmp::mapped([192, 0, 2, 254]),
            local_port: 179,
            remote_port: 40000,
            sent_open: Open::new(65000, [10, 0, 0, 254]).message(),
            received_open: Open::new(65001, [10, 0, 0, 1]).message(),
            information: Vec::new(),
        };
        let message = up.message(&peer);
        assert_eq!(message.len(), 6 + 42 + 20 + 29 + 29);
        assert_eq!(
            hex::encode(&message[48..68]),
            "000000000000000000000000c00002fe00b39c40"
        );
        assert_eq!(
            bmp::message(bmp::TERMINATION, &bmp::tlv(1, &[0, 1])),
            [3, 0, 0, 0, 12, 5, 0, 1, 0, 2, 0, 1]
        );
        assert_eq!(
            [bmp::tlv(1, b"d"), bmp::tlv(2, b"n")].concat(),
            [0, 1, 0, 1, b'd', 0, 2, 0, 1, b'n']
        );
    }

    /// Layouts that product tests pin by length and SHA-256. Rebuilding them here from the
    /// builders shows that the builders can reproduce each byte.
    #[test]
    fn layouts_pinned_by_product_tests() {
        // bgp_mrt_scaling_contracts: one peer table and one /32 RIB entry (85 bytes,
        // SHA-256 61c2248c...).
        let path = [
            attribute(FLAG_TRANSITIVE, ORIGIN, &[0]),
            attribute(
                FLAG_TRANSITIVE,
                AS_PATH,
                &as_path_segment(AS_SEQUENCE, true, &[65551]),
            ),
            attribute(FLAG_TRANSITIVE, NEXT_HOP, &[192, 0, 2, 9]),
        ]
        .concat();
        let table = mrt::peer_index_table(
            [192, 0, 2, 1],
            b"v",
            &[mrt::peer_entry(
                mrt::PEER_AS4,
                [192, 0, 2, 2],
                &[203, 0, 113, 9],
                65551,
            )],
        );
        let rib = mrt::rib(
            0,
            &prefix(32, &[198, 18, 0, 0]),
            &[mrt::rib_entry(0, 10, &path)],
        );
        let scaling = [
            mrt::record(11, mrt::TABLE_DUMP_V2, mrt::PEER_INDEX_TABLE, &table),
            mrt::record(12, mrt::TABLE_DUMP_V2, mrt::RIB_IPV4_UNICAST, &rib),
        ]
        .concat();
        assert_eq!(
            hex::encode(&scaling),
            "0000000b000d000100000016c0000201000176000102c0000202cb0071090001000f0000000c000d00\
             02000000270000000020c6120000000100000000000a00144001010040020602010001000f400304c0\
             000209"
        );
        // bgp_bmp: Route Monitoring of an MP_UNREACH-only End-of-RIB for AFI 25 / SAFI 70
        // (77 bytes, SHA-256 4256b53a...).
        let peer = bmp::PeerHeader::ipv4([192, 0, 2, 1], 65001, [10, 0, 0, 1]).time(1, 7);
        let eor = update(
            &[],
            &attribute(FLAG_OPTIONAL, MP_UNREACH_NLRI, &[0, 25, 70]),
            &[],
        );
        assert_eq!(
            hex::encode(&bmp::route_monitoring(&peer, &eor)),
            "030000004d0000000000000000000000000000000000000000000000c00002010000fde90a00000100\
             00000100000007ffffffffffffffffffffffffffffffff001d0200000006800f03001946"
        );
        // support/bgp_profile_campaign: the UPDATE whose truncations are counted.
        let campaign = update(
            &[],
            &[
                attribute(FLAG_TRANSITIVE, ORIGIN, &[0]),
                attribute(
                    FLAG_TRANSITIVE,
                    AS_PATH,
                    &as_path_segment(AS_SEQUENCE, true, &[65000]),
                ),
                attribute(FLAG_TRANSITIVE, NEXT_HOP, &[192, 0, 2, 9]),
            ]
            .concat(),
            &prefix(24, &[203, 0x71, 113]),
        );
        assert_eq!(
            hex::encode(&campaign),
            "ffffffffffffffffffffffffffffffff002f02000000144001010040020602010000fde8400304c0\
             00020918cb7171"
        );
    }
}
