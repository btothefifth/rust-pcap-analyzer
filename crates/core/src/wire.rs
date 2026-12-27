//! Link/network/transport parsing. Never assumes every link type is Ethernet.
use crate::codec::{Dialect, Encoder};
use crate::error::require;
use crate::provenance::{EvidenceBytes, PacketId};
use crate::tunnel::TunnelPath;
use crate::{Error, ErrorCode, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Scope {
    pub section: u32,
    pub interface: u32,
    /// Interface index supplied by the link header (currently Linux SLL2).
    /// This namespace is distinct from the capture container's interface ID.
    pub link_interface: Option<u32>,
    pub vlans: Vec<u16>,
    /// Encapsulation layers between the capture link and this datagram. It is
    /// the last field so that scopes without tunnels order as before.
    pub tunnel: TunnelPath,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Endpoint {
    pub address: IpAddr,
    pub port: u16,
}
impl Endpoint {
    /// The canonical form persisted formats share: [`encode_address`], then
    /// the port.
    pub fn encode<D: Dialect>(&self, e: &mut Encoder<D>) {
        encode_address(e, self.address);
        e.u16(self.port);
    }
}
/// An address as persisted formats share it: family 4 or 6, then its octets.
pub fn encode_address<D: Dialect>(e: &mut Encoder<D>, address: IpAddr) {
    match address {
        IpAddr::V4(a) => {
            e.u8(4);
            e.0.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            e.u8(6);
            e.0.extend_from_slice(&a.octets());
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Checksum {
    Valid,
    Invalid,
    NotPresent,
    NotChecked,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChecksumPolicy {
    Observe,
    RequireValid,
}
impl ChecksumPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::RequireValid => "require_valid",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChecksumContext {
    BaseAddresses,
    /// Network options change pseudo-header operands we do not interpret.
    Unsupported,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FragmentInfo {
    pub id: u32,
    pub offset: usize,
    pub more: bool,
}
#[derive(Clone, Debug)]
pub struct Datagram {
    pub scope: Scope,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub ipv6: bool,
    pub network_header_len: usize,
    /// IP payload length after decoded extensions, including bytes lost to snaplen.
    pub declared_payload_len: usize,
    pub fragment: Option<FragmentInfo>,
    pub payload: EvidenceBytes,
    pub ip_checksum: Checksum,
    pub checksum_context: ChecksumContext,
}
/// Fixed header fields sufficient to distinguish TCP generations. This value
/// carries no payload or checksum verdict and cannot be admitted as a segment.
#[derive(Clone, Copy, Debug)]
pub struct TcpHeader {
    pub source: Endpoint,
    pub destination: Endpoint,
    pub sequence: u32,
    pub acknowledgement: u32,
    pub flags: u8,
    /// Declared TCP payload size when the enclosing datagram extent is known.
    pub payload_len: Option<usize>,
}

impl TcpHeader {
    /// The enclosing length establishes that this FIN carries no payload bytes.
    pub fn is_empty_fin(&self) -> bool {
        self.flags & 1 != 0 && self.payload_len == Some(0)
    }
}

#[derive(Clone, Debug)]
pub struct TcpSegment {
    pub source: Endpoint,
    pub destination: Endpoint,
    pub sequence: u32,
    pub acknowledgement: u32,
    pub flags: u8,
    pub checksum: Checksum,
    pub payload: EvidenceBytes,
}
impl TcpSegment {
    pub fn header(&self) -> TcpHeader {
        TcpHeader {
            source: self.source,
            destination: self.destination,
            sequence: self.sequence,
            acknowledgement: self.acknowledgement,
            flags: self.flags,
            payload_len: Some(self.payload.len()),
        }
    }

    pub fn syn(&self) -> bool {
        self.flags & 0x02 != 0
    }
    pub fn ack(&self) -> bool {
        self.flags & 0x10 != 0
    }
    pub fn fin(&self) -> bool {
        self.flags & 0x01 != 0
    }
    pub fn rst(&self) -> bool {
        self.flags & 0x04 != 0
    }
    /// Data and FIN both contribute positions to the reconstructed stream.
    pub fn contributes_stream_extent(&self) -> bool {
        !self.payload.is_empty() || self.fin()
    }
    /// Whether the segment only asks if the other side is still there (a keep-alive), before
    /// its sender has sent any data. It then has one byte at the number of the SYN, which is no
    /// byte of the stream. `first` is the number of the first byte.
    pub fn only_asks(&self, first: u32) -> bool {
        self.payload.len() == 1
            && !self.syn()
            && !self.fin()
            && self.sequence.wrapping_add(1) == first
    }
    pub fn data_sequence(&self) -> u32 {
        self.sequence.wrapping_add(u32::from(self.syn()))
    }
}
#[derive(Clone, Debug)]
pub struct UdpDatagram {
    pub source: Endpoint,
    pub destination: Endpoint,
    pub checksum: Checksum,
    pub payload: EvidenceBytes,
}
#[derive(Clone, Debug)]
pub enum Transport {
    Tcp(TcpSegment),
    Udp(UdpDatagram),
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
fn bad(field: &'static str, detail: &str) -> Error {
    Error::new(ErrorCode::MalformedPacket, 0, field, detail)
}

pub fn decode_packet(
    link_type: u32,
    packet: &[u8],
    id: PacketId,
    scope: Scope,
) -> Result<Datagram> {
    decode_packet_extent(link_type, packet, id, scope, false)
}

/// Read only enough of a snapped packet to locate a TCP generation which
/// may be missing data, under `policy`. Its bytes never enter transport
/// reassembly.
pub fn snapped_tcp_with_policy(
    link_type: u32,
    packet: &[u8],
    id: PacketId,
    scope: Scope,
    policy: ChecksumPolicy,
) -> Option<(Scope, TcpHeader)> {
    let d = decode_packet_extent(link_type, packet, id, scope, true).ok()?;
    Some((
        d.scope.clone(),
        tcp_header_observation(&d)?.possible_loss(policy)?,
    ))
}

/// Read only the fields needed to identify potentially missing TCP data.
pub fn tcp_loss_header(d: &Datagram) -> Option<TcpHeader> {
    tcp_header_observation(d)?.possible_loss(ChecksumPolicy::Observe)
}

/// Capture evidence for TCP identity before transport admission. The ports,
/// sequence numbers, data offset and flags occupy the first 14 TCP bytes.
pub struct TcpHeaderObservation {
    /// Offset of the first TCP byte in the source packet.
    pub packet_start: usize,
    pub header: TcpHeader,
    pub packet: PacketId,
    possible_extent: bool,
    checksum_allowed: bool,
}

impl TcpHeaderObservation {
    pub fn possible_loss(&self, policy: ChecksumPolicy) -> Option<TcpHeader> {
        self.policy_allows(policy).filter(|_| self.possible_extent)
    }

    /// While a fragment set is pending, even a zero payload length can be disputed.
    pub fn pending_extent(&self, policy: ChecksumPolicy) -> Option<TcpHeader> {
        self.policy_allows(policy)
            .filter(|h| self.possible_extent || h.payload_len == Some(0))
    }

    fn policy_allows(&self, policy: ChecksumPolicy) -> Option<TcpHeader> {
        (policy == ChecksumPolicy::Observe || self.checksum_allowed).then_some(self.header)
    }
}

pub fn tcp_header_observation(d: &Datagram) -> Option<TcpHeaderObservation> {
    inspect_tcp_header(d).ok().flatten()
}

/// Inspect a transport prefix, distinguishing a short header from a different
/// protocol or an invalid header. Only a short header needs additional bytes.
pub fn inspect_tcp_header(d: &Datagram) -> Result<Option<TcpHeaderObservation>> {
    if d.fragment.as_ref().is_some_and(|f| f.offset != 0) {
        return Ok(None);
    }
    let (protocol, offset, checksum_context) = transport_offset(d)?;
    if protocol != 6 {
        return Ok(None);
    }
    let (header, header_len) = tcp_identity(d, offset)?;
    let spans = d.payload.spans();
    let span = spans
        .get(spans.partition_point(|s| s.end <= offset))
        .ok_or_else(|| {
            Error::new(
                ErrorCode::Invariant,
                offset as u64,
                "tcp_header",
                "missing source span",
            )
        })?;
    let complete = d.fragment.is_none() && d.payload.len() == d.declared_payload_len;
    let checksum_allowed = d.ip_checksum != Checksum::Invalid
        && checksum_context != ChecksumContext::Unsupported
        && (!complete
            || checked_transport_checksum(d, checksum_context, 6, &d.payload.data()[offset..])?
                == Checksum::Valid);
    Ok(Some(TcpHeaderObservation {
        header,
        packet: span.packet,
        packet_start: span
            .packet_start
            .checked_add(offset - span.start)
            .ok_or_else(|| Error::limit("tcp_header_offset"))?,
        possible_extent: d.fragment.is_some()
            || d.declared_payload_len > offset + header_len
            || header.is_empty_fin(),
        checksum_allowed,
    }))
}

/// Read captured network headers for loss attribution. In prefix mode the
/// returned datagram may have fewer bytes than the declared IP length.
pub fn decode_packet_extent(
    link_type: u32,
    packet: &[u8],
    id: PacketId,
    mut scope: Scope,
    partial: bool,
) -> Result<Datagram> {
    let (mut start, mut ether_type) = match link_type {
        1 => {
            require(packet, 14, id.record_offset, "ethernet")?;
            (14, be16(&packet[12..14]))
        }
        113 => {
            require(packet, 16, id.record_offset, "linux_sll")?;
            (16, be16(&packet[14..16]))
        }
        276 => {
            require(packet, 20, id.record_offset, "linux_sll2")?;
            scope.link_interface = Some(be32(&packet[4..8]));
            (20, be16(&packet[..2]))
        }
        101 => {
            require(packet, 1, id.record_offset, "raw_ip")?;
            (
                0,
                if packet[0] >> 4 == 4 {
                    0x0800
                } else if packet[0] >> 4 == 6 {
                    0x86dd
                } else {
                    return Err(bad("raw_ip", "unknown version"));
                },
            )
        }
        228 => (0, 0x0800),
        229 => (0, 0x86dd),
        0 | 108 => {
            require(packet, 4, id.record_offset, "loopback")?;
            let network = be32(&packet[..4]);
            let host = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]);
            // DLT_NULL records the originating host's family in native order;
            // DLT_LOOP uses network order. Recognized families are disjoint here.
            let family = if link_type == 108 || [2, 10, 24, 28, 30].contains(&network) {
                network
            } else {
                host
            };
            (
                4,
                match family {
                    2 => 0x0800,
                    10 | 24 | 28 | 30 => 0x86dd,
                    _ => return Err(bad("loopback", "unsupported address family")),
                },
            )
        }
        _ => {
            return Err(Error::new(
                ErrorCode::UnsupportedLink,
                id.record_offset,
                "link_type",
                format!("LINKTYPE {link_type} has no decoder"),
            ))
        }
    };
    while ether_type == 0x8100 || ether_type == 0x88a8 || ether_type == 0x9100 {
        if scope.vlans.len() >= 8 {
            return Err(Error::limit("vlan_depth"));
        }
        require(packet, start + 4, id.record_offset, "vlan")?;
        scope.vlans.push(be16(&packet[start..start + 2]) & 0x0fff);
        ether_type = be16(&packet[start + 2..start + 4]);
        start += 4;
    }
    match ether_type {
        0x0800 => ipv4(packet, start, id, scope, partial),
        0x86dd => ipv6(packet, start, id, scope, partial),
        _ => Err(Error::new(
            ErrorCode::UnsupportedNetwork,
            id.record_offset + start as u64,
            "ether_type",
            format!("0x{ether_type:04x}"),
        )),
    }
}

fn ipv4(
    packet: &[u8],
    start: usize,
    id: PacketId,
    scope: Scope,
    partial: bool,
) -> Result<Datagram> {
    require(packet, start + 20, id.record_offset, "ipv4")?;
    let b = &packet[start..];
    if b[0] >> 4 != 4 {
        return Err(bad("ipv4", "version mismatch"));
    }
    let header = usize::from(b[0] & 15) * 4;
    if header < 20 {
        return Err(bad("ipv4_ihl", "header shorter than 20 bytes"));
    }
    require(b, header, id.record_offset + start as u64, "ipv4_options")?;
    let total = usize::from(be16(&b[2..4]));
    if total < header {
        return Err(bad("ipv4_total_length", "length smaller than header"));
    }
    if !partial {
        require(b, total, id.record_offset + start as u64, "ipv4_payload")?;
    }
    let flags = be16(&b[6..8]);
    let off = usize::from(flags & 0x1fff) * 8;
    let more = flags & 0x2000 != 0;
    if flags & 0x8000 != 0 {
        return Err(bad("ipv4_flags", "reserved flag set"));
    }
    if more && (total - header) % 8 != 0 {
        return Err(bad(
            "ipv4_fragment",
            "non-final fragment length not a multiple of 8",
        ));
    }
    if (more || off != 0) && total == header {
        return Err(bad("ipv4_fragment", "empty fragment"));
    }
    if off.checked_add(total - header).is_none_or(|n| n > 65_535) {
        return Err(bad("ipv4_fragment", "fragment range too large"));
    }
    let declared_payload_len = total - header;
    let total = total.min(b.len());
    let source = IpAddr::V4(Ipv4Addr::new(b[12], b[13], b[14], b[15]));
    let destination = IpAddr::V4(Ipv4Addr::new(b[16], b[17], b[18], b[19]));
    let checksum_context = ipv4_checksum_context(&b[20..header])?;
    Ok(Datagram {
        scope,
        source,
        destination,
        protocol: b[9],
        ipv6: false,
        network_header_len: header,
        declared_payload_len,
        fragment: if more || off != 0 {
            Some(FragmentInfo {
                id: u32::from(be16(&b[4..6])),
                offset: off,
                more,
            })
        } else {
            None
        },
        payload: EvidenceBytes::from_packet(&b[header..total], id, start + header),
        ip_checksum: if internet_checksum(&b[..header]) == 0 {
            Checksum::Valid
        } else {
            Checksum::Invalid
        },
        checksum_context,
    })
}
fn ipv6(
    packet: &[u8],
    start: usize,
    id: PacketId,
    scope: Scope,
    partial: bool,
) -> Result<Datagram> {
    require(packet, start + 40, id.record_offset, "ipv6")?;
    let b = &packet[start..];
    if b[0] >> 4 != 6 {
        return Err(bad("ipv6", "version mismatch"));
    }
    let n = usize::from(be16(&b[4..6]));
    if n == 0 && b[6] == 0 && b.len() > 40 {
        return Err(Error::new(
            ErrorCode::UnsupportedNetwork,
            id.record_offset,
            "ipv6_jumbo",
            "jumbogram semantics are not implemented",
        ));
    }
    let declared_end = 40 + n;
    let total = declared_end;
    let total = if partial {
        total.min(b.len())
    } else {
        require(b, total, id.record_offset + start as u64, "ipv6_payload")?;
        total
    };
    let mut s = [0u8; 16];
    let mut d = [0u8; 16];
    s.copy_from_slice(&b[8..24]);
    d.copy_from_slice(&b[24..40]);
    let mut next = b[6];
    let mut p = 40;
    let mut fragment = None;
    let mut depth = 0;
    let mut checksum_context = ChecksumContext::BaseAddresses;
    while [0, 43, 44, 51, 60].contains(&next) {
        depth += 1;
        if depth > 16 {
            return Err(Error::limit("ipv6_extension_depth"));
        }
        require(
            &b[..total],
            p + 2,
            id.record_offset + start as u64,
            "ipv6_extension",
        )?;
        if next == 44 {
            require(
                &b[..total],
                p + 8,
                id.record_offset + start as u64,
                "ipv6_fragment",
            )?;
            let bits = be16(&b[p + 2..p + 4]);
            if bits & 0x0006 != 0 || b[p + 1] != 0 {
                return Err(bad("ipv6_fragment", "reserved bits set"));
            }
            let off = usize::from(bits & 0xfff8);
            let more = bits & 1 != 0;
            let frag_id = be32(&b[p + 4..p + 8]);
            next = b[p];
            p += 8;
            if more && (declared_end - p) % 8 != 0 {
                return Err(bad(
                    "ipv6_fragment",
                    "non-final fragment length not a multiple of 8",
                ));
            }
            // Atomic fragments are passed through rather than combined with other traffic.
            if more || off != 0 {
                if total == p {
                    return Err(bad("ipv6_fragment", "empty fragment"));
                }
                fragment = Some(FragmentInfo {
                    id: frag_id,
                    offset: off,
                    more,
                });
                break;
            }
            continue;
        }
        let ext = if next == 51 {
            (usize::from(b[p + 1]) + 2) * 4
        } else {
            (usize::from(b[p + 1]) + 1) * 8
        };
        require(
            &b[..total],
            p + ext,
            id.record_offset + start as u64,
            "ipv6_extension_length",
        )?;
        if ipv6_checksum_context(next, &b[p..p + ext])? == ChecksumContext::Unsupported {
            checksum_context = ChecksumContext::Unsupported;
        }
        next = b[p];
        p += ext;
    }
    Ok(Datagram {
        scope,
        source: IpAddr::V6(Ipv6Addr::from(s)),
        destination: IpAddr::V6(Ipv6Addr::from(d)),
        protocol: next,
        ipv6: true,
        network_header_len: p,
        declared_payload_len: declared_end - p,
        fragment,
        payload: EvidenceBytes::from_packet(&b[p..total], id, start + p),
        ip_checksum: Checksum::NotPresent,
        checksum_context,
    })
}

fn ipv4_checksum_context(options: &[u8]) -> Result<ChecksumContext> {
    let mut p = 0;
    let mut context = ChecksumContext::BaseAddresses;
    while p < options.len() {
        match options[p] {
            0 => break,  // End of option list; remaining bytes are padding.
            1 => p += 1, // NOP has no length byte.
            ty => {
                require(options, p + 2, 0, "ipv4_option_length")?;
                let n = usize::from(options[p + 1]);
                if n < 2 {
                    return Err(bad(
                        "ipv4_option_length",
                        "option shorter than type and length",
                    ));
                }
                require(options, p + n, 0, "ipv4_option_length")?;
                // Source routing changes the final destination (RFC 791),
                // used by transport pseudo-headers (RFC 9293 3.9.2.1).
                if ty == 131 || ty == 137 {
                    context = ChecksumContext::Unsupported;
                }
                p += n;
            }
        }
    }
    Ok(context)
}

/// Classify a length-checked IPv6 extension before a consumer removes it.
/// Streaming normalization uses the same owner as both wire extension scans.
pub fn ipv6_checksum_context(protocol: u8, header: &[u8]) -> Result<ChecksumContext> {
    // RFC 8200 8.1 requires the final destination with a Routing header.
    // Keep every routing type conservative until its operands are supported.
    if protocol == 43 {
        return Ok(ChecksumContext::Unsupported);
    }
    if protocol != 0 && protocol != 60 {
        return Ok(ChecksumContext::BaseAddresses);
    }
    let mut context = ChecksumContext::BaseAddresses;
    let mut p = 2;
    while p < header.len() {
        if header[p] == 0 {
            // Pad1
            p += 1;
            continue;
        }
        require(header, p + 2, 0, "ipv6_option_length")?;
        let n = usize::from(header[p + 1]) + 2;
        require(header, p + n, 0, "ipv6_option_length")?;
        // RFC 6275 6.3 / 11.3.1: the Home Address option changes the
        // pseudo-header source. Do not guess based on the base IP address.
        if header[p] == 0xc9 {
            context = ChecksumContext::Unsupported;
        }
        p += n;
    }
    Ok(context)
}

/// Bytes through the TCP flags, required for generation attribution.
pub const TCP_IDENTITY_BYTES: usize = 14;

fn tcp_identity(datagram: &Datagram, offset: usize) -> Result<(TcpHeader, usize)> {
    let data = &datagram.payload.data()[offset..];
    require(data, TCP_IDENTITY_BYTES, 0, "tcp_identity")?;
    let header = usize::from(data[12] >> 4) * 4;
    if header < 20 {
        return Err(bad("tcp_offset", "data offset smaller than fixed header"));
    }
    Ok((
        TcpHeader {
            source: Endpoint {
                address: datagram.source,
                port: be16(&data[..2]),
            },
            destination: Endpoint {
                address: datagram.destination,
                port: be16(&data[2..4]),
            },
            sequence: be32(&data[4..8]),
            acknowledgement: be32(&data[8..12]),
            flags: data[13],
            payload_len: if datagram.fragment.is_none() {
                datagram.declared_payload_len.checked_sub(offset + header)
            } else {
                None
            },
        },
        header,
    ))
}

fn transport_offset(datagram: &Datagram) -> Result<(u8, usize, ChecksumContext)> {
    let mut protocol = datagram.protocol;
    let mut prefix = 0;
    let all = datagram.payload.data();
    let mut depth = 0;
    let mut checksum_context = datagram.checksum_context;
    // Fragmentable IPv6 extension headers can follow the Fragment header.
    while datagram.ipv6 && [0, 43, 51, 60].contains(&protocol) {
        depth += 1;
        if depth > 16 {
            return Err(Error::limit("ipv6_extension_depth"));
        }
        require(all, prefix + 2, 0, "ipv6_post_fragment_extension")?;
        let n = if protocol == 51 {
            (usize::from(all[prefix + 1]) + 2) * 4
        } else {
            (usize::from(all[prefix + 1]) + 1) * 8
        };
        require(all, prefix + n, 0, "ipv6_post_fragment_extension")?;
        if ipv6_checksum_context(protocol, &all[prefix..prefix + n])?
            == ChecksumContext::Unsupported
        {
            checksum_context = ChecksumContext::Unsupported;
        }
        protocol = all[prefix];
        prefix += n;
    }
    Ok((protocol, prefix, checksum_context))
}

impl Datagram {
    /// Only a complete declared extent may enter reassembly or normal decoding.
    pub fn require_complete(&self) -> Result<()> {
        if self.payload.len() != self.declared_payload_len {
            return Err(Error::new(
                ErrorCode::Truncated,
                self.payload.len() as u64,
                "ip_payload_extent",
                "captured IP payload differs from declared length",
            ));
        }
        Ok(())
    }
}
pub fn decode_transport(datagram: &Datagram, policy: ChecksumPolicy) -> Result<Transport> {
    datagram.require_complete()?;
    if datagram.fragment.is_some() {
        return Err(bad(
            "fragment",
            "reassemble IP fragments before parsing transport",
        ));
    }
    if policy == ChecksumPolicy::RequireValid && datagram.ip_checksum == Checksum::Invalid {
        return Err(Error::new(
            ErrorCode::Checksum,
            0,
            "ipv4",
            "invalid IPv4 checksum",
        ));
    }
    let (protocol, prefix, checksum_context) = transport_offset(datagram)?;
    let all = datagram.payload.data();
    let data = &all[prefix..];
    match protocol {
        6 => {
            require(data, 20, 0, "tcp")?;
            let (fixed, header) = tcp_identity(datagram, prefix)?;
            require(data, header, 0, "tcp_options")?;
            let checksum = checked_transport_checksum(datagram, checksum_context, 6, data)?;
            require_supported_checksum(checksum, policy)?;
            if policy == ChecksumPolicy::RequireValid && checksum != Checksum::Valid {
                return Err(Error::new(
                    ErrorCode::Checksum,
                    0,
                    "tcp",
                    "invalid checksum; capture offload may be relevant",
                ));
            }
            Ok(Transport::Tcp(TcpSegment {
                source: fixed.source,
                destination: fixed.destination,
                sequence: fixed.sequence,
                acknowledgement: fixed.acknowledgement,
                flags: fixed.flags,
                checksum,
                payload: datagram.payload.slice(prefix + header..all.len())?,
            }))
        }
        17 => {
            require(data, 8, 0, "udp")?;
            let len = usize::from(be16(&data[4..6]));
            if len < 8 {
                return Err(bad(
                    "udp_length",
                    "UDP length smaller than header or unsupported jumbogram",
                ));
            }
            require(data, len, 0, "udp_payload")?;
            let checksum = udp_checksum_if_captured(datagram, checksum_context, data)?
                .ok_or_else(|| bad("udp_checksum", "missing complete UDP extent"))?;
            require_supported_checksum(checksum, policy)?;
            if policy == ChecksumPolicy::RequireValid && checksum == Checksum::Invalid {
                return Err(Error::new(
                    ErrorCode::Checksum,
                    0,
                    "udp",
                    "invalid UDP checksum",
                ));
            }
            Ok(Transport::Udp(UdpDatagram {
                source: Endpoint {
                    address: datagram.source,
                    port: be16(&data[..2]),
                },
                destination: Endpoint {
                    address: datagram.destination,
                    port: be16(&data[2..4]),
                },
                checksum,
                payload: datagram.payload.slice(prefix + 8..prefix + len)?,
            }))
        }
        _ => Err(Error::new(
            ErrorCode::UnsupportedTransport,
            0,
            "ip_protocol",
            format!("protocol {protocol} is not decoded"),
        )),
    }
}

/// A UDP checksum verdict determined by the header alone. The caller supplies
/// the transmitted checksum and the effective pseudo-header context.
pub fn udp_header_checksum(
    datagram: &Datagram,
    context: ChecksumContext,
    transmitted: u16,
) -> Option<Checksum> {
    if transmitted == 0 {
        Some(if datagram.ipv6 {
            Checksum::Invalid
        } else {
            Checksum::NotPresent
        })
    } else if context == ChecksumContext::Unsupported {
        Some(Checksum::NotChecked)
    } else {
        None
    }
}

/// A UDP prefix can establish a checksum verdict from the header or once
/// every byte covered by the UDP length has arrived.
pub fn udp_checksum_if_captured(
    datagram: &Datagram,
    context: ChecksumContext,
    bytes: &[u8],
) -> Result<Option<Checksum>> {
    require(bytes, 8, 0, "udp")?;
    let len = usize::from(be16(&bytes[4..6]));
    if len < 8 {
        return Err(bad("udp_length", "UDP length smaller than header"));
    }
    if let Some(verdict) = udp_header_checksum(datagram, context, be16(&bytes[6..8])) {
        return Ok(Some(verdict));
    }
    bytes
        .get(..len)
        .map(|udp| checked_transport_checksum(datagram, context, 17, udp))
        .transpose()
}

fn checked_transport_checksum(
    datagram: &Datagram,
    context: ChecksumContext,
    protocol: u8,
    bytes: &[u8],
) -> Result<Checksum> {
    match context {
        ChecksumContext::BaseAddresses => {
            transport_checksum(datagram.source, datagram.destination, protocol, bytes)
        }
        ChecksumContext::Unsupported => Ok(Checksum::NotChecked),
    }
}

fn require_supported_checksum(checksum: Checksum, policy: ChecksumPolicy) -> Result<()> {
    if policy == ChecksumPolicy::RequireValid && checksum == Checksum::NotChecked {
        return Err(Error::new(
            ErrorCode::UnsupportedNetwork,
            0,
            "transport_checksum_operands",
            "network options require unsupported pseudo-header operands",
        ));
    }
    Ok(())
}

pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut checksum = crate::checksum::InternetChecksum::new();
    checksum.update(data);
    checksum.finish()
}
fn transport_checksum(src: IpAddr, dst: IpAddr, protocol: u8, bytes: &[u8]) -> Result<Checksum> {
    let mut checksum = crate::checksum::InternetChecksum::new();
    match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let len = u16::try_from(bytes.len())
                .map_err(|_| bad("transport_length", "IPv4 transport exceeds 65535"))?;
            checksum.update(&a.octets());
            checksum.update(&b.octets());
            checksum.update(&[0, protocol]);
            checksum.update(&len.to_be_bytes());
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let len = u32::try_from(bytes.len())
                .map_err(|_| bad("transport_length", "IPv6 transport too large"))?;
            checksum.update(&a.octets());
            checksum.update(&b.octets());
            checksum.update(&len.to_be_bytes());
            checksum.update(&[0, 0, 0, protocol]);
        }
        _ => {
            return Err(bad(
                "address_family",
                "mixed source/destination address families",
            ))
        }
    }
    checksum.update(bytes);
    Ok(if checksum.finish() == 0 {
        Checksum::Valid
    } else {
        Checksum::Invalid
    })
}
