//! Journal notices: why a packet, or a part of one, has no TCP record. A
//! notice is a code with structured fields and the frames it concerns; the
//! frames themselves hold the detail. No message text is persisted.
use crate::{
    bad,
    codec::{Decoder, Encoder},
    Error, ErrorCode, Result,
};

/// The most frames one notice names.
pub const MAX_NOTICE_FRAMES: usize = 4096;

/// What a notice reports. Variants carrying an [`ErrorCode`] record the kind
/// of error the decoder returned for the named frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoticeKind {
    /// The capture link or a network layer could not be decoded.
    NetworkDecode(ErrorCode),
    /// An IPv4 header checksum does not verify; the bytes are kept as captured.
    IpChecksumInvalid,
    /// The datagram's tunnel path is longer than the profile allows.
    TunnelScopeLimit,
    /// A new tunnel path needed a reassembly context and every context was reset.
    FragmentContextsReset,
    /// A fragment admission failed and its reassembly context was reset.
    FragmentContextReset(ErrorCode),
    /// Link-layer normalization refused the packet.
    Normalization(ErrorCode),
    /// An outer UDP checksum does not verify.
    OuterUdpChecksumInvalid,
    /// An outer UDP checksum covers operands this decoder does not interpret.
    OuterUdpChecksumUnchecked,
    /// An outer UDP datagram could not be decoded.
    OuterUdpRejected(ErrorCode),
    /// Tunnels nest deeper than the profile allows.
    TunnelDepthLimit,
    /// A tunnel header could not be interpreted.
    TunnelRejected(ErrorCode),
    /// The datagram carries neither TCP nor a tunnel; it stays in the source.
    NotTcp,
    /// The transport header could not be decoded.
    TransportRejected(ErrorCode),
    /// A transport other than TCP.
    TransportNotTcp,
    /// A TCP checksum covers operands this decoder does not interpret.
    TcpChecksumUnchecked,
    /// The fragment reassembler did not deliver these fragments.
    Fragment(FragmentNotice),
    /// A link-layer frame that carries no IP datagram.
    OutsideTcpHistory(LinkFrameKind),
    /// A TCP segment the journal cannot hold, for example one with a
    /// malformed header length or option.
    TcpInputRejected(ErrorCode),
}

/// Why the fragment reassembler did not deliver a set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FragmentNotice {
    Expired,
    InvalidRange,
    ConflictingBytes,
    SetQuarantined,
    Ipv6Overlap,
    OutsideTerminalLength,
    ConflictingTerminalLength,
    ReassembledLengthOverflow,
    QuarantineAtEof,
    IncompleteAtEof,
}

const FRAGMENT_NOTICES: [(FragmentNotice, &str); 10] = [
    (FragmentNotice::Expired, "fragment_expired"),
    (FragmentNotice::InvalidRange, "invalid_fragment_range"),
    (
        FragmentNotice::ConflictingBytes,
        "conflicting_fragment_bytes",
    ),
    (FragmentNotice::SetQuarantined, "fragment_set_quarantined"),
    (FragmentNotice::Ipv6Overlap, "ipv6_overlapping_fragments"),
    (
        FragmentNotice::OutsideTerminalLength,
        "fragment_outside_terminal_length",
    ),
    (
        FragmentNotice::ConflictingTerminalLength,
        "conflicting_fragment_terminal_length",
    ),
    (
        FragmentNotice::ReassembledLengthOverflow,
        "reassembled_ip_length_overflow",
    ),
    (
        FragmentNotice::QuarantineAtEof,
        "fragment_quarantine_at_eof",
    ),
    (
        FragmentNotice::IncompleteAtEof,
        "incomplete_fragment_set_at_eof",
    ),
];

impl FragmentNotice {
    /// The reassembler's code for this notice.
    pub fn as_str(self) -> &'static str {
        FRAGMENT_NOTICES
            .iter()
            .find(|(n, _)| *n == self)
            .map_or("", |(_, s)| s)
    }
    /// The notice for a code the reassembler reports.
    pub fn of(code: &str) -> Result<Self> {
        FRAGMENT_NOTICES
            .iter()
            .find(|(_, s)| *s == code)
            .map(|(n, _)| *n)
            .ok_or_else(|| bad("history_notice", "unknown fragment notice"))
    }
    fn code(self) -> u8 {
        FRAGMENT_NOTICES
            .iter()
            .position(|(n, _)| *n == self)
            .map_or(0, |i| i as u8 + 1)
    }
    fn from_code(code: u8) -> Result<Self> {
        usize::from(code)
            .checked_sub(1)
            .and_then(|i| FRAGMENT_NOTICES.get(i))
            .map(|(n, _)| *n)
            .ok_or_else(|| bad("history_notice", "unknown fragment notice"))
    }
}

/// A link-layer frame the walk reports instead of a datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkFrameKind {
    Arp,
    Mpls,
    Ieee80211,
    Ethernet,
}

const LINK_FRAMES: [(LinkFrameKind, &str); 4] = [
    (LinkFrameKind::Arp, "arp"),
    (LinkFrameKind::Mpls, "mpls"),
    (LinkFrameKind::Ieee80211, "802.11"),
    (LinkFrameKind::Ethernet, "ethernet"),
];

impl LinkFrameKind {
    pub fn as_str(self) -> &'static str {
        LINK_FRAMES
            .iter()
            .find(|(k, _)| *k == self)
            .map_or("", |(_, s)| s)
    }
    /// The kind for a protocol name the layer decoder reports.
    pub fn of(protocol: &str) -> Result<Self> {
        LINK_FRAMES
            .iter()
            .find(|(_, s)| *s == protocol)
            .map(|(k, _)| *k)
            .ok_or_else(|| bad("history_notice", "unknown link frame"))
    }
    fn code(self) -> u8 {
        LINK_FRAMES
            .iter()
            .position(|(k, _)| *k == self)
            .map_or(0, |i| i as u8 + 1)
    }
    fn from_code(code: u8) -> Result<Self> {
        usize::from(code)
            .checked_sub(1)
            .and_then(|i| LINK_FRAMES.get(i))
            .map(|(k, _)| *k)
            .ok_or_else(|| bad("history_notice", "unknown link frame"))
    }
}

/// Every error kind a notice can carry, in code order (code = index + 1).
const ERROR_CODES: [ErrorCode; 24] = [
    ErrorCode::Io,
    ErrorCode::Usage,
    ErrorCode::BadMagic,
    ErrorCode::UnsupportedVersion,
    ErrorCode::Truncated,
    ErrorCode::InvalidLength,
    ErrorCode::LengthMismatch,
    ErrorCode::InvalidOption,
    ErrorCode::MissingInterface,
    ErrorCode::InvalidTimestamp,
    ErrorCode::InexactTimestamp,
    ErrorCode::LimitExceeded,
    ErrorCode::UnsupportedLink,
    ErrorCode::UnsupportedNetwork,
    ErrorCode::UnsupportedTransport,
    ErrorCode::MalformedPacket,
    ErrorCode::Checksum,
    ErrorCode::SequenceAmbiguous,
    ErrorCode::ProtocolFraming,
    ErrorCode::InvalidIndex,
    ErrorCode::SourceMismatch,
    ErrorCode::InvalidLabel,
    ErrorCode::OutputExists,
    ErrorCode::Invariant,
];

/// The persisted code of an error kind. The match is exhaustive, so a new
/// kind cannot be journalled without a code (and a new engine).
pub fn error_code(code: ErrorCode) -> u8 {
    use ErrorCode as E;
    match code {
        E::Io => 1,
        E::Usage => 2,
        E::BadMagic => 3,
        E::UnsupportedVersion => 4,
        E::Truncated => 5,
        E::InvalidLength => 6,
        E::LengthMismatch => 7,
        E::InvalidOption => 8,
        E::MissingInterface => 9,
        E::InvalidTimestamp => 10,
        E::InexactTimestamp => 11,
        E::LimitExceeded => 12,
        E::UnsupportedLink => 13,
        E::UnsupportedNetwork => 14,
        E::UnsupportedTransport => 15,
        E::MalformedPacket => 16,
        E::Checksum => 17,
        E::SequenceAmbiguous => 18,
        E::ProtocolFraming => 19,
        E::InvalidIndex => 20,
        E::SourceMismatch => 21,
        E::InvalidLabel => 22,
        E::OutputExists => 23,
        E::Invariant => 24,
    }
}

pub fn error_from_code(code: u8) -> Result<ErrorCode> {
    ERROR_CODES
        .iter()
        .copied()
        .find(|c| error_code(*c) == code)
        .ok_or_else(|| bad("history_notice", "unknown error kind"))
}

/// How a notice kind carries its field.
enum Field {
    None,
    Error(ErrorCode),
    Fragment(FragmentNotice),
    Link(LinkFrameKind),
}

impl NoticeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NetworkDecode(_) => "network_decode",
            Self::IpChecksumInvalid => "invalid_ip_checksum_observed_not_repaired",
            Self::TunnelScopeLimit => "tunnel_scope_limit",
            Self::FragmentContextsReset => "fragment_context_budget_reset",
            Self::FragmentContextReset(_) => "fragment_budget_or_error",
            Self::Normalization(_) => "network_normalization",
            Self::OuterUdpChecksumInvalid => "invalid_outer_udp_checksum_observed_not_repaired",
            Self::OuterUdpChecksumUnchecked => "unsupported_outer_udp_checksum_operands",
            Self::OuterUdpRejected(_) => "outer_udp_decode",
            Self::TunnelDepthLimit => "tunnel_depth_limit",
            Self::TunnelRejected(_) => "tunnel_interpretation_unavailable",
            Self::NotTcp => "non_tcp_observation_retained_in_source",
            Self::TransportRejected(_) => "tcp_decode",
            Self::TransportNotTcp => "transport_not_tcp",
            Self::TcpChecksumUnchecked => "unsupported_transport_checksum_operands",
            Self::Fragment(_) => "fragment_not_delivered",
            Self::OutsideTcpHistory(_) => "outside_tcp_history",
            Self::TcpInputRejected(_) => "tcp_input",
        }
    }

    /// The persisted code, and the field it carries.
    fn parts(self) -> (u8, Field) {
        match self {
            Self::NetworkDecode(e) => (1, Field::Error(e)),
            Self::IpChecksumInvalid => (2, Field::None),
            Self::TunnelScopeLimit => (3, Field::None),
            Self::FragmentContextsReset => (4, Field::None),
            Self::FragmentContextReset(e) => (5, Field::Error(e)),
            Self::Normalization(e) => (6, Field::Error(e)),
            Self::OuterUdpChecksumInvalid => (7, Field::None),
            Self::OuterUdpChecksumUnchecked => (8, Field::None),
            Self::OuterUdpRejected(e) => (9, Field::Error(e)),
            Self::TunnelDepthLimit => (10, Field::None),
            Self::TunnelRejected(e) => (11, Field::Error(e)),
            Self::NotTcp => (12, Field::None),
            Self::TransportRejected(e) => (13, Field::Error(e)),
            Self::TransportNotTcp => (14, Field::None),
            Self::TcpChecksumUnchecked => (15, Field::None),
            Self::Fragment(f) => (16, Field::Fragment(f)),
            Self::OutsideTcpHistory(k) => (17, Field::Link(k)),
            Self::TcpInputRejected(e) => (18, Field::Error(e)),
        }
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        let code = d.u8()?;
        let mut error = || error_from_code(d.u8()?);
        Ok(match code {
            1 => Self::NetworkDecode(error()?),
            2 => Self::IpChecksumInvalid,
            3 => Self::TunnelScopeLimit,
            4 => Self::FragmentContextsReset,
            5 => Self::FragmentContextReset(error()?),
            6 => Self::Normalization(error()?),
            7 => Self::OuterUdpChecksumInvalid,
            8 => Self::OuterUdpChecksumUnchecked,
            9 => Self::OuterUdpRejected(error()?),
            10 => Self::TunnelDepthLimit,
            11 => Self::TunnelRejected(error()?),
            12 => Self::NotTcp,
            13 => Self::TransportRejected(error()?),
            14 => Self::TransportNotTcp,
            15 => Self::TcpChecksumUnchecked,
            16 => Self::Fragment(FragmentNotice::from_code(d.u8()?)?),
            17 => Self::OutsideTcpHistory(LinkFrameKind::from_code(d.u8()?)?),
            18 => Self::TcpInputRejected(error()?),
            _ => return Err(bad("history_notice", "unknown notice kind")),
        })
    }
}

/// One NOTICE record: what happened and to which frames.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Notice {
    pub kind: NoticeKind,
    pub frames: Vec<u64>,
}

impl Notice {
    /// Body layout: kind u8, then the kind's field (an error, fragment or
    /// link code, u8) if it has one, then u32 frame count and u64 frames.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.frames.len() > MAX_NOTICE_FRAMES {
            return Err(Error::limit("history_notice"));
        }
        let (code, field) = self.kind.parts();
        let mut e = Encoder::default();
        e.u8(code);
        match field {
            Field::None => {}
            Field::Error(error) => e.u8(error_code(error)),
            Field::Fragment(f) => e.u8(f.code()),
            Field::Link(k) => e.u8(k.code()),
        }
        e.u32(self.frames.len() as u32);
        for n in &self.frames {
            e.u64(*n);
        }
        Ok(e.0)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(body);
        let kind = NoticeKind::decode(&mut d)?;
        let n = d.u32()? as usize;
        if n > MAX_NOTICE_FRAMES {
            return Err(Error::limit("history_notice"));
        }
        let frames = (0..n).map(|_| d.u64()).collect::<Result<_>>()?;
        d.finish()?;
        Ok(Self { kind, frames })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_round_trips_and_unknown_codes_are_rejected() {
        let mut kinds = vec![
            NoticeKind::IpChecksumInvalid,
            NoticeKind::TunnelScopeLimit,
            NoticeKind::FragmentContextsReset,
            NoticeKind::OuterUdpChecksumInvalid,
            NoticeKind::OuterUdpChecksumUnchecked,
            NoticeKind::TunnelDepthLimit,
            NoticeKind::NotTcp,
            NoticeKind::TransportNotTcp,
            NoticeKind::TcpChecksumUnchecked,
        ];
        for (i, e) in ERROR_CODES.into_iter().enumerate() {
            assert_eq!(usize::from(error_code(e)), i + 1);
            kinds.extend([
                NoticeKind::NetworkDecode(e),
                NoticeKind::FragmentContextReset(e),
                NoticeKind::Normalization(e),
                NoticeKind::OuterUdpRejected(e),
                NoticeKind::TunnelRejected(e),
                NoticeKind::TransportRejected(e),
                NoticeKind::TcpInputRejected(e),
            ]);
        }
        kinds.extend(FRAGMENT_NOTICES.map(|(f, _)| NoticeKind::Fragment(f)));
        kinds.extend(LINK_FRAMES.map(|(k, _)| NoticeKind::OutsideTcpHistory(k)));
        for kind in kinds {
            let notice = Notice {
                kind,
                frames: vec![1, 7],
            };
            assert_eq!(Notice::decode(&notice.encode().unwrap()).unwrap(), notice);
        }
        for (f, code) in FRAGMENT_NOTICES {
            assert_eq!(FragmentNotice::of(code).unwrap(), f);
            assert_eq!(f.as_str(), code);
        }
        for body in [
            &[0u8, 0, 0, 0, 0][..],
            &[19, 0, 0, 0, 0],
            &[1, 25, 0, 0, 0, 0],
        ] {
            assert_eq!(Notice::decode(body).unwrap_err().field, "history_notice");
        }
    }
}
