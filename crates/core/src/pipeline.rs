//! One packet walk for every driver.
//!
//! [`LayerWalk`] takes a captured packet through link, tunnel, IP, fragment and
//! transport decoding. It reports what it finds to a [`PacketObserver`] and
//! hands transport units and TCP loss witnesses to an [`EvictionPolicy`], which
//! owns the transport state below the walk and decides when it is given up.
//!
//! A driver supplies a [`WalkConfig`], an observer and a policy, and contains
//! no header parsing. Where the drivers still differ, the difference is a
//! field of [`WalkConfig`] or a choice the observer makes for a
//! [`DiagnosticKind`]; the snapshot/stream parity rows that pin each one are
//! named where the field is declared.
use crate::capture::{PacketMeta, Record, Warning};
use crate::fragment::FragmentOutcome;
use crate::json::Json;
use crate::layers::{self, Decoded, HeaderUse, TcpWitness};
use crate::provenance::{EvidenceBytes, PacketId};
use crate::reassembly::{
    DirectTcp, Push, Reassembly, ReassemblyEvent, Retired, TcpPrefixClassifier, TunnelledTcp,
};
use crate::tcp::{Assignment, Cut, FlowResult, HeaderDisposition, OverlapPolicy, TcpTracker};
use crate::tunnel::{TunnelHop, TunnelPath};
use crate::wire::{
    self, Checksum, ChecksumContext, ChecksumPolicy, Datagram, Endpoint, Scope, TcpHeader,
    TcpSegment, Transport, UdpDatagram,
};
use crate::{Error, ErrorCode, Limits, Result};
use std::collections::BTreeMap;

/// What the walk observed about a packet or datagram. [`Self::as_str`] is the
/// one diagnostic vocabulary: every driver names a kind by it (a snapshot
/// packet warning or rejection, a stream `diagnostic` event). A driver still
/// decides which kinds it reports and how (a warning, a rejection, an event
/// status); a kind that carries an [`Error`] renders it as `{"code", "field"}`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DiagnosticKind {
    /// The capture record has no timestamp.
    TimestampAbsent,
    /// The timestamp is not a whole number of nanoseconds.
    TimestampNotExact,
    /// The record holds fewer bytes than the packet's original length.
    SnaplenTruncated,
    /// The link or network layer could not be decoded (carries the error).
    LinkDecode,
    IpChecksumInvalid,
    /// The configured checksum policy refuses an invalid IPv4 checksum.
    IpChecksumRejected,
    /// The scope already crossed more encapsulation hops than configured.
    TunnelScopeLimit,
    /// A fragment set ended without a datagram (carries the fragment code).
    FragmentIncomplete,
    /// The oldest reassembly context was dropped to make room for another.
    FragmentContextEvicted,
    /// Every reassembly context was dropped to make room for another.
    FragmentContextsReset,
    /// Reassembly failed and its context was dropped (carries the error).
    FragmentContextReset,
    /// IPv6 extension headers after reassembly could not be read.
    Normalization,
    OuterUdpChecksumInvalid,
    OuterUdpChecksumUnchecked,
    /// A UDP header that may carry a tunnel is malformed.
    OuterUdpRejected,
    /// A tunnel was found deeper than the configured depth.
    TunnelDepthLimit,
    /// A tunnel candidate failed validation (carries the error).
    TunnelRejected,
    /// An ICMPv6 checksum cannot be checked; the policy accepts the message.
    MetadataChecksumUnsupported,
    /// An ICMPv6 checksum cannot be checked; the policy refuses the message.
    MetadataChecksumRejected,
    /// ICMP or SCTP metadata is malformed (carries the error).
    MetadataRejected,
    /// The datagram carries a protocol other than TCP and only TCP is walked.
    NotTcp,
    /// The transport header could not be decoded (carries the error).
    TransportRejected,
    /// A decoded transport is not TCP and only TCP is walked.
    TransportNotTcp,
    TcpChecksumInvalid,
    TcpChecksumUnchecked,
    UdpChecksumInvalid,
    UdpChecksumUnchecked,
}

impl DiagnosticKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TimestampAbsent => "timestamp_absent",
            Self::TimestampNotExact => "timestamp_not_exact_nanoseconds",
            Self::SnaplenTruncated => "snaplen_truncated_packet",
            Self::LinkDecode => "link_decode_rejected",
            Self::IpChecksumInvalid => "invalid_ipv4_checksum_observed",
            Self::IpChecksumRejected => "ipv4_checksum_rejected",
            Self::TunnelScopeLimit => "tunnel_scope_limit",
            Self::FragmentIncomplete => "fragment_incomplete",
            Self::FragmentContextEvicted => "fragment_context_evicted",
            Self::FragmentContextsReset => "fragment_contexts_reset",
            Self::FragmentContextReset => "fragment_context_reset",
            Self::Normalization => "normalization_rejected",
            Self::OuterUdpChecksumInvalid => "invalid_outer_udp_checksum_observed",
            Self::OuterUdpChecksumUnchecked => "unsupported_outer_udp_checksum_operands",
            Self::OuterUdpRejected => "outer_udp_rejected",
            Self::TunnelDepthLimit => "tunnel_depth_limit",
            Self::TunnelRejected => "tunnel_candidate_rejected",
            Self::MetadataChecksumUnsupported => "unsupported_transport_checksum_operands",
            Self::MetadataChecksumRejected => "transport_checksum_operands_rejected",
            Self::MetadataRejected => "transport_metadata_rejected",
            Self::NotTcp => "not_tcp",
            Self::TransportRejected => "transport_rejected",
            Self::TransportNotTcp => "transport_not_tcp",
            Self::TcpChecksumInvalid => "invalid_tcp_checksum_observed",
            Self::TcpChecksumUnchecked => "unsupported_tcp_checksum_operands",
            Self::UdpChecksumInvalid => "invalid_udp_checksum_observed",
            Self::UdpChecksumUnchecked => "unsupported_udp_checksum_operands",
        }
    }

    /// The error that an observer reports for a kind outside its configuration.
    pub fn unexpected(self) -> Error {
        Error::new(
            ErrorCode::Invariant,
            0,
            "diagnostic_kind",
            format!("{} is not produced by this walk", self.as_str()),
        )
    }
}

/// One diagnostic. `packets` are the walked packet or every contributor of the
/// datagram concerned; `frame` is the captured frame being walked.
#[derive(Clone, Debug)]
pub struct Diagnostic {
    pub kind: DiagnosticKind,
    pub packets: Vec<PacketId>,
    pub frame: u64,
    pub error: Option<Error>,
    /// The fragment reassembler's code for [`DiagnosticKind::FragmentIncomplete`].
    pub fragment: Option<&'static str>,
}

impl Diagnostic {
    fn new(kind: DiagnosticKind, packets: Vec<PacketId>, frame: u64) -> Self {
        Self {
            kind,
            packets,
            frame,
            error: None,
            fragment: None,
        }
    }
    fn error(kind: DiagnosticKind, error: Error, packets: Vec<PacketId>, frame: u64) -> Self {
        Self {
            error: Some(error),
            ..Self::new(kind, packets, frame)
        }
    }
}

/// A captured packet record handed to the walk.
#[derive(Clone, Copy)]
pub struct Packet<'a> {
    pub meta: &'a PacketMeta,
    pub data: &'a [u8],
    /// The whole record, container framing included.
    pub record: &'a [u8],
    pub record_offset: u64,
    pub warnings: &'a [Warning],
}

impl<'a> Packet<'a> {
    /// The packet in `record`, or None for a metadata record.
    pub fn of(record: &'a Record<'_>) -> Option<Self> {
        let (meta, data) = record.packet()?;
        Some(Self {
            meta,
            data,
            record: record.raw(),
            record_offset: record.offset(),
            warnings: record.warnings(),
        })
    }
}

/// A packet as the walk starts on it.
pub struct PacketStart<'a> {
    pub packet: &'a Packet<'a>,
    pub id: PacketId,
    /// Exact Unix nanoseconds, when the timestamp has them.
    pub time: Option<i128>,
}

impl PacketStart<'_> {
    pub fn timestamp_diagnostic(&self) -> Option<DiagnosticKind> {
        match (self.packet.meta.timestamp, self.time) {
            (None, _) => Some(DiagnosticKind::TimestampAbsent),
            (Some(_), None) => Some(DiagnosticKind::TimestampNotExact),
            (Some(_), Some(_)) => None,
        }
    }
    pub fn snaplen_truncated(&self) -> bool {
        self.packet.meta.captured_len < self.packet.meta.original_len
    }
}

/// What happened to a packet that produced no datagram yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketDisposition {
    /// The packet is held in an incomplete fragment set.
    FragmentPending,
}

/// A link frame that carries no IP datagram, with the bytes it was read from.
pub struct LinkFrame<'a> {
    pub protocol: &'static str,
    pub data: Json,
    pub supported: bool,
    pub bytes: &'a EvidenceBytes,
    pub frame: u64,
}

/// ICMP or SCTP metadata read from a datagram.
pub struct TransportMetadata<'a> {
    pub protocol: &'static str,
    pub data: Json,
    pub datagram: &'a Datagram,
    /// An ICMPv6 checksum whose pseudo-header operands are not supported.
    pub unchecked: bool,
    /// The metadata reports a checksum that does not verify.
    pub invalid: bool,
}

/// A transport unit as the walk delivers it: the complete datagram that
/// carried it and every packet that contributed.
pub struct Arrival<'a> {
    pub datagram: &'a Datagram,
    pub packets: Vec<PacketId>,
    pub frame: u64,
    pub time: Option<i128>,
}

/// A TCP segment after the policy admitted it. `assignment` is None when the
/// policy keeps no TCP state.
pub struct TcpOutcome {
    pub header: TcpHeader,
    pub checksum: Checksum,
    pub assignment: Option<Assignment>,
}

/// Receives what the walk observes. An error from any method aborts the walk.
pub trait PacketObserver {
    /// A packet arrives, after expired fragment sets were retired and before
    /// any layer is decoded.
    fn packet(&mut self, packet: &PacketStart<'_>) -> Result<()>;
    /// A cancellation point, called before each layer is interpreted.
    fn check(&mut self) -> Result<()> {
        Ok(())
    }
    fn disposition(&mut self, _packet: PacketId, _disposition: PacketDisposition) -> Result<()> {
        Ok(())
    }
    fn diagnostic(&mut self, diagnostic: Diagnostic) -> Result<()>;
    fn link_frame(&mut self, frame: LinkFrame<'_>) -> Result<()>;
    /// A datagram completed from fragments.
    fn reassembled(&mut self, _datagram: &Datagram, _packets: &[PacketId]) -> Result<()> {
        Ok(())
    }
    /// `outer` is decapsulated through `hop`; the inner layer is walked next.
    fn tunnel(&mut self, _outer: &Datagram, _hop: &TunnelHop) -> Result<()> {
        Ok(())
    }
    /// Request ICMPv6 discovery fields. Observers using only transport keys
    /// avoid walking and materializing the option list.
    fn neighbor_discovery_fields(&self) -> bool {
        false
    }
    fn transport_metadata(&mut self, _metadata: TransportMetadata<'_>) -> Result<()> {
        Ok(())
    }
    /// A UDP datagram, from a policy.
    fn datagram(&mut self, _arrival: Arrival<'_>, _datagram: UdpDatagram) -> Result<()> {
        Ok(())
    }
    /// A TCP segment, from a policy.
    fn tcp_segment(&mut self, _arrival: Arrival<'_>, _segment: TcpOutcome) -> Result<()> {
        Ok(())
    }
    /// A finished TCP generation, from a policy.
    fn flow_result(&mut self, _flow: FlowResult) -> Result<()> {
        Ok(())
    }
}

/// Owns the transport state below the walk and decides when it is evicted.
/// The walk hands it every transport unit and TCP loss witness.
pub trait EvictionPolicy<O: ?Sized> {
    fn witness(
        &mut self,
        observer: &mut O,
        event: ReassemblyEvent,
        frame: u64,
        time: Option<i128>,
    ) -> Result<()>;
    fn segment(
        &mut self,
        observer: &mut O,
        arrival: Arrival<'_>,
        segment: TcpSegment,
    ) -> Result<()>;
    fn datagram(
        &mut self,
        observer: &mut O,
        arrival: Arrival<'_>,
        datagram: UdpDatagram,
    ) -> Result<()>;
    /// Release everything still held, at the end of the capture.
    fn finish(&mut self, observer: &mut O) -> Result<()>;
}

/// One TCP tracker for the whole capture, finished once at the end.
pub struct NeverEvict {
    tracker: Option<TcpTracker>,
    overlap: OverlapPolicy,
    resumed: bool,
    /// The sides of the connection that is [resumed](Self::resume) which have sent another packet
    /// than a copy of the handshake.
    begun: Vec<Endpoint>,
}

impl NeverEvict {
    /// Finish as usual with an additional view of the original TCP payloads. `cut` and
    /// `observe` are those of [`TcpTracker::finish_observing`].
    pub fn finish_observing<O: PacketObserver + ?Sized>(
        &mut self,
        observer: &mut O,
        cut: impl Fn(&PacketId, &PacketId) -> Cut,
        observe: impl FnMut(usize, usize, u32, &EvidenceBytes) -> Result<()>,
    ) -> Result<()> {
        let tracker = self
            .tracker
            .take()
            .ok_or_else(|| Error::new(ErrorCode::Invariant, 0, "tcp_tracker", "finished"))?;
        for flow in tracker.finish_observing(self.overlap, cut, observe)? {
            observer.flow_result(flow)?;
        }
        Ok(())
    }
    pub fn new(limits: Limits, idle_timeout_ns: i128, overlap: OverlapPolicy) -> Result<Self> {
        Ok(Self {
            tracker: Some(TcpTracker::new(limits, idle_timeout_ns)?),
            overlap,
            resumed: false,
            begun: Vec::new(),
        })
    }
    /// Whether the packets to come belong to one connection, and the caller left out its first
    /// ones. A handshake among them is a copy of the one before. No generation has that, so it
    /// would seem to be the start of another connection.
    pub fn resume(&mut self, resumed: bool) {
        self.resumed = resumed;
    }
    fn tracker(&mut self) -> Result<&mut TcpTracker> {
        self.tracker
            .as_mut()
            .ok_or_else(|| Error::new(ErrorCode::Invariant, 0, "tcp_tracker", "finished"))
    }
}

impl<O: PacketObserver + ?Sized> EvictionPolicy<O> for NeverEvict {
    fn witness(
        &mut self,
        _: &mut O,
        event: ReassemblyEvent,
        _: u64,
        time: Option<i128>,
    ) -> Result<()> {
        event.apply(self.tracker()?, time)
    }
    fn segment(
        &mut self,
        observer: &mut O,
        arrival: Arrival<'_>,
        mut segment: TcpSegment,
    ) -> Result<()> {
        let header = segment.header();
        let checksum = segment.checksum;
        let copy = self.resumed && segment.syn();
        if copy {
            // What is left is an old packet that comes again. It can have data, and it shows that
            // the connection still goes on.
            segment.sequence = segment.data_sequence();
            segment.flags &= !0x02;
        }
        let begun = self.begun.contains(&segment.source);
        // The numbers of this side can be far beyond it by now.
        let assignment = if copy && !begun && segment.payload.is_empty() {
            Assignment::Unassigned {
                reason: "handshake_copy",
            }
        } else {
            if self.resumed && !begun {
                self.begun.push(segment.source);
            }
            self.tracker()?.ingest_with_packets(
                arrival.datagram.scope.clone(),
                &arrival.packets,
                arrival.time,
                segment,
            )?
        };
        observer.tcp_segment(
            arrival,
            TcpOutcome {
                header,
                checksum,
                assignment: Some(assignment),
            },
        )
    }
    fn datagram(
        &mut self,
        observer: &mut O,
        arrival: Arrival<'_>,
        datagram: UdpDatagram,
    ) -> Result<()> {
        observer.datagram(arrival, datagram)
    }
    fn finish(&mut self, observer: &mut O) -> Result<()> {
        self.finish_observing(observer, |_, _| Cut::default(), |_, _, _, _| Ok(()))
    }
}

/// No transport state: the observer receives each unit as it arrives and owns
/// whatever it keeps. Loss witnesses have nothing to update.
pub struct PassThrough;

impl<O: PacketObserver + ?Sized> EvictionPolicy<O> for PassThrough {
    fn witness(&mut self, _: &mut O, _: ReassemblyEvent, _: u64, _: Option<i128>) -> Result<()> {
        Ok(())
    }
    fn segment(
        &mut self,
        observer: &mut O,
        arrival: Arrival<'_>,
        segment: TcpSegment,
    ) -> Result<()> {
        observer.tcp_segment(
            arrival,
            TcpOutcome {
                header: segment.header(),
                checksum: segment.checksum,
                assignment: None,
            },
        )
    }
    fn datagram(
        &mut self,
        observer: &mut O,
        arrival: Arrival<'_>,
        datagram: UdpDatagram,
    ) -> Result<()> {
        observer.datagram(arrival, datagram)
    }
    fn finish(&mut self, _: &mut O) -> Result<()> {
        Ok(())
    }
}

/// How the walk reads a packet.
#[derive(Clone, Copy, Debug)]
pub enum Decoder {
    /// `wire::decode_packet`: the capture link straight to IP, then the
    /// transport header. No link metadata frames and no tunnels. This is the
    /// snapshot engine's default decoder; its `Config::tunnels` selects
    /// [`Decoder::Layered`] instead.
    Direct,
    /// `layers::decode` with link extensions, normalization and tunnels.
    Layered(Layered),
}

#[derive(Clone, Copy, Debug)]
pub struct Layered {
    /// Tunnels decapsulated below the capture link.
    pub max_tunnel_depth: usize,
    /// Refuse a datagram whose scope crossed more hops than this (history).
    pub max_scope_hops: Option<usize>,
    /// Still deliver a UDP datagram after its tunnel candidate was rejected
    /// (stream); otherwise the walk stops there (history).
    pub rejected_tunnel_udp: bool,
    pub transports: Transports,
}

/// What a layered walk does with a datagram that carries no tunnel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transports {
    /// Report ICMP and SCTP as metadata, then decode TCP and UDP (stream).
    MetadataFirst,
    /// Report anything but TCP as [`DiagnosticKind::NotTcp`] (history).
    TcpOnly,
}

/// Where a reassembly context goes when a new tunnel path needs one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Overflow {
    /// Retire the context used least recently (stream).
    EvictOldest,
    /// Retire every context (history).
    ResetAll,
}

/// What a failed admission does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OnError {
    /// The walk fails (snapshot).
    Fail,
    /// The context is retired and the walk continues (stream, history).
    Reset,
}

/// One reassembly context per tunnel path.
#[derive(Clone, Debug)]
pub struct Contexts {
    pub limits: Limits,
    /// The limits of the context with no tunnel path, when it does not share
    /// `limits` with the tunnel contexts (the snapshot: an untunnelled capture
    /// keeps its whole fragment budget).
    pub outer: Option<Limits>,
    pub max: usize,
    pub overflow: Overflow,
    /// Only fragments enter a context; whole datagrams pass by (history).
    pub fragments_only: bool,
    pub on_error: OnError,
}

#[derive(Clone, Debug)]
pub struct WalkConfig {
    /// The namespace of every packet identifier.
    pub capture: [u8; 32],
    pub checksum_policy: ChecksumPolicy,
    pub decoder: Decoder,
    /// Classify fragment prefixes and report TCP loss witnesses to the policy.
    /// Without them fragments are admitted without prefix classification
    /// (history, whose policy keeps no loss state).
    pub loss_witnesses: bool,
    pub contexts: Contexts,
}

struct Context {
    reassembly: Reassembly,
    last_frame: u64,
}

/// The packet being walked.
#[derive(Clone, Copy)]
struct At {
    id: PacketId,
    frame: u64,
    time: Option<i128>,
}

/// How deep the walk is: the tunnels decapsulated so far and the packets of
/// the datagrams that enclose this layer.
#[derive(Clone, Copy)]
struct Level<'a> {
    ancestors: &'a [PacketId],
    depth: usize,
}

const OUTERMOST: Level<'static> = Level {
    ancestors: &[],
    depth: 0,
};

/// The one walk from a captured packet to transport units.
pub struct LayerWalk {
    config: WalkConfig,
    contexts: BTreeMap<TunnelPath, Context>,
}

impl LayerWalk {
    pub fn new(config: WalkConfig) -> Self {
        Self {
            config,
            contexts: BTreeMap::new(),
        }
    }

    pub fn config(&self) -> &WalkConfig {
        &self.config
    }

    /// Walk one packet record.
    pub fn packet<O, P>(
        &mut self,
        packet: &Packet<'_>,
        observer: &mut O,
        policy: &mut P,
    ) -> Result<()>
    where
        O: PacketObserver + ?Sized,
        P: EvictionPolicy<O> + ?Sized,
    {
        self.packet_in_scope(packet, &|_| Ok(()), observer, policy)
    }

    /// Walk a packet in an observation scope that the caller decides. `place`
    /// gets the scope that the container and the link layer give, once per
    /// packet, before any fragment or inner layer joins it. The observer sees
    /// the original record, and all identifiers and byte offsets still refer
    /// to that record.
    pub fn packet_in_scope<O, P>(
        &mut self,
        packet: &Packet<'_>,
        place: &dyn Fn(&mut Scope) -> Result<()>,
        observer: &mut O,
        policy: &mut P,
    ) -> Result<()>
    where
        O: PacketObserver + ?Sized,
        P: EvictionPolicy<O> + ?Sized,
    {
        let meta = packet.meta;
        self.expire(meta.frame, observer, policy)?;
        let at = At {
            id: PacketId {
                capture: self.config.capture,
                frame: meta.frame,
                record_offset: packet.record_offset,
            },
            frame: meta.frame,
            time: meta.timestamp.and_then(|t| t.unix_nanos().ok()),
        };
        observer.packet(&PacketStart {
            packet,
            id: at.id,
            time: at.time,
        })?;
        let scope = Scope {
            section: meta.section,
            interface: meta.interface,
            link_interface: None,
            vlans: Vec::new(),
            tunnel: TunnelPath::default(),
        };
        let snapped = meta.captured_len < meta.original_len && self.config.loss_witnesses;
        let policy_cs = self.config.checksum_policy;
        match &self.config.decoder {
            Decoder::Direct => {
                match wire::decode_packet(meta.link_type, packet.data, at.id, scope.clone()) {
                    Ok(mut datagram) => {
                        observer.check()?;
                        place(&mut datagram.scope)?;
                        self.datagram(datagram, OUTERMOST, at, observer, policy)
                    }
                    Err(error) => {
                        if snapped {
                            if let Some((mut scope, header)) = wire::snapped_tcp_with_policy(
                                meta.link_type,
                                packet.data,
                                at.id,
                                scope,
                                policy_cs,
                            ) {
                                place(&mut scope)?;
                                let witness = TcpWitness {
                                    scope,
                                    header,
                                    packet: at.id,
                                };
                                omitted(witness, at, observer, policy)?;
                            }
                        }
                        observer.diagnostic(Diagnostic::error(
                            DiagnosticKind::LinkDecode,
                            error,
                            vec![at.id],
                            at.frame,
                        ))
                    }
                }
            }
            Decoder::Layered(layered) => {
                let raw = EvidenceBytes::from_packet(packet.data, at.id, 0);
                match layers::decode(meta.link_type, &raw, scope.clone()) {
                    Ok(mut decoded) => {
                        if let Decoded::Ip(datagram) = &mut decoded {
                            place(&mut datagram.scope)?;
                        }
                        self.layer(decoded, &raw, OUTERMOST, at, observer, policy)
                    }
                    Err(error) => {
                        if snapped {
                            if let Some(mut witness) = layers::snapped_tcp(
                                meta.link_type,
                                &raw,
                                scope,
                                layered.max_tunnel_depth,
                                policy_cs,
                            ) {
                                place(&mut witness.scope)?;
                                omitted(witness, at, observer, policy)?;
                            }
                        }
                        observer.diagnostic(Diagnostic::error(
                            DiagnosticKind::LinkDecode,
                            error,
                            vec![at.id],
                            at.frame,
                        ))
                    }
                }
            }
        }
    }

    /// Retire every fragment set still held, at the end of the capture. The
    /// transport state has finished first or ignores rejected prefixes, so no
    /// witness is released.
    pub fn finish<O: PacketObserver + ?Sized>(&mut self, observer: &mut O) -> Result<()> {
        let contexts = std::mem::take(&mut self.contexts);
        for (_, context) in contexts {
            for Retired { notice, .. } in context.reassembly.finish() {
                observer.diagnostic(Diagnostic {
                    fragment: Some(notice.code),
                    ..Diagnostic::new(DiagnosticKind::FragmentIncomplete, notice.packets, 0)
                })?;
            }
        }
        Ok(())
    }

    fn expire<O, P>(&mut self, frame: u64, observer: &mut O, policy: &mut P) -> Result<()>
    where
        O: PacketObserver + ?Sized,
        P: EvictionPolicy<O> + ?Sized,
    {
        let paths: Vec<_> = self.contexts.keys().cloned().collect();
        for path in paths {
            let expired = self
                .contexts
                .get_mut(&path)
                .ok_or_else(|| Error::limit("fragment_context"))?
                .reassembly
                .expire(frame);
            for retired in expired {
                retire(retired, frame, observer, policy)?;
            }
        }
        Ok(())
    }

    fn layer<O, P>(
        &mut self,
        decoded: Decoded,
        raw: &EvidenceBytes,
        level: Level<'_>,
        at: At,
        observer: &mut O,
        policy: &mut P,
    ) -> Result<()>
    where
        O: PacketObserver + ?Sized,
        P: EvictionPolicy<O> + ?Sized,
    {
        observer.check()?;
        match decoded {
            Decoded::Metadata {
                protocol,
                data,
                supported,
            } => observer.link_frame(LinkFrame {
                protocol,
                data,
                supported,
                bytes: raw,
                frame: at.frame,
            }),
            Decoded::Ip(datagram) => self.datagram(datagram, level, at, observer, policy),
        }
    }

    fn datagram<O, P>(
        &mut self,
        d: Datagram,
        level: Level<'_>,
        at: At,
        observer: &mut O,
        policy: &mut P,
    ) -> Result<()>
    where
        O: PacketObserver + ?Sized,
        P: EvictionPolicy<O> + ?Sized,
    {
        if d.ip_checksum == Checksum::Invalid {
            observer.diagnostic(Diagnostic::new(
                DiagnosticKind::IpChecksumInvalid,
                vec![at.id],
                at.frame,
            ))?;
            if self.config.checksum_policy == ChecksumPolicy::RequireValid {
                self.resolve_rejected(&d, level.depth, level.ancestors, at, observer, policy)?;
                return observer.diagnostic(Diagnostic::new(
                    DiagnosticKind::IpChecksumRejected,
                    vec![at.id],
                    at.frame,
                ));
            }
        }
        if let Decoder::Layered(Layered {
            max_scope_hops: Some(max),
            ..
        }) = &self.config.decoder
        {
            if d.scope.tunnel.len() > *max {
                return observer.diagnostic(Diagnostic::new(
                    DiagnosticKind::TunnelScopeLimit,
                    vec![at.id],
                    at.frame,
                ));
            }
        }
        let fragmented = d.fragment.is_some();
        let Some((datagram, mut contributors)) = self.reassemble(d, level, at, observer, policy)?
        else {
            return Ok(());
        };
        if contributors.is_empty() {
            contributors.push(at.id);
        }
        let layered = match &self.config.decoder {
            Decoder::Direct => {
                return self.transport(&datagram, contributors, level.depth, at, observer, policy)
            }
            Decoder::Layered(layered) => *layered,
        };
        let datagram = match layers::normalize(datagram) {
            Ok(d) => d,
            Err(e) => {
                return observer.diagnostic(Diagnostic::error(
                    DiagnosticKind::Normalization,
                    e,
                    contributors,
                    at.frame,
                ))
            }
        };
        if fragmented {
            observer.reassembled(&datagram, &contributors)?;
        }
        // A UDP datagram without a tunnel port is plain UDP: its checksum and
        // header belong to the transport stage, not to an outer tunnel layer.
        let plain_udp = datagram.protocol == 17 && !layers::udp_tunnel_hinted(&datagram);
        // Outer UDP checksums must be evaluated before tunnel decapsulation.
        if datagram.protocol == 17 && !plain_udp {
            let kind = match wire::decode_transport(&datagram, self.config.checksum_policy) {
                Ok(Transport::Udp(u)) if u.checksum == Checksum::Invalid => {
                    Some(DiagnosticKind::OuterUdpChecksumInvalid)
                }
                Ok(Transport::Udp(u)) if u.checksum == Checksum::NotChecked => {
                    Some(DiagnosticKind::OuterUdpChecksumUnchecked)
                }
                Err(e) => {
                    self.resolve_rejected(
                        &datagram,
                        level.depth,
                        &contributors,
                        at,
                        observer,
                        policy,
                    )?;
                    return observer.diagnostic(Diagnostic::error(
                        DiagnosticKind::OuterUdpRejected,
                        e,
                        contributors,
                        at.frame,
                    ));
                }
                _ => None,
            };
            if let Some(kind) = kind {
                observer.diagnostic(Diagnostic::new(kind, contributors.clone(), at.frame))?;
            }
        }
        let peeled = if plain_udp {
            Ok(None)
        } else {
            layers::peel(&datagram)
        };
        match peeled {
            Ok(Some((inner, hop))) => {
                if level.depth >= layered.max_tunnel_depth {
                    return observer.diagnostic(Diagnostic::new(
                        DiagnosticKind::TunnelDepthLimit,
                        contributors,
                        at.frame,
                    ));
                }
                observer.tunnel(&datagram, &hop)?;
                let inner_level = Level {
                    ancestors: &contributors,
                    depth: level.depth + 1,
                };
                return self.layer(inner, &datagram.payload, inner_level, at, observer, policy);
            }
            Err(e) => {
                self.resolve_rejected(&datagram, level.depth, &contributors, at, observer, policy)?;
                observer.diagnostic(Diagnostic::error(
                    DiagnosticKind::TunnelRejected,
                    e,
                    contributors.clone(),
                    at.frame,
                ))?;
                // A standard UDP tunnel port is a hint, not proof. Still offer
                // the original UDP datagram to content-based application probes.
                if !(layered.rejected_tunnel_udp && datagram.protocol == 17) {
                    return Ok(());
                }
            }
            Ok(None) => {}
        }
        match layered.transports {
            Transports::MetadataFirst => match layers::read_transport_metadata(
                &datagram,
                observer.neighbor_discovery_fields(),
            ) {
                Ok(Some((protocol, data))) => {
                    let unchecked = datagram.protocol == 58
                        && datagram.checksum_context == ChecksumContext::Unsupported;
                    if unchecked {
                        let strict = self.config.checksum_policy == ChecksumPolicy::RequireValid;
                        let kind = if strict {
                            DiagnosticKind::MetadataChecksumRejected
                        } else {
                            DiagnosticKind::MetadataChecksumUnsupported
                        };
                        observer.diagnostic(Diagnostic::new(
                            kind,
                            contributors.clone(),
                            at.frame,
                        ))?;
                        if strict {
                            return Ok(());
                        }
                    }
                    let invalid = match &data {
                        Json::Object(fields) => fields.iter().any(|(key, value)| {
                            ["checksum_valid", "crc32c_valid"].contains(key)
                                && *value == Json::Bool(false)
                        }),
                        _ => false,
                    };
                    return observer.transport_metadata(TransportMetadata {
                        protocol,
                        data,
                        datagram: &datagram,
                        unchecked,
                        invalid,
                    });
                }
                Err(e) => {
                    return observer.diagnostic(Diagnostic::error(
                        DiagnosticKind::MetadataRejected,
                        e,
                        contributors,
                        at.frame,
                    ))
                }
                Ok(None) => {}
            },
            Transports::TcpOnly => {
                if datagram.protocol != 6 {
                    return observer.diagnostic(Diagnostic::new(
                        DiagnosticKind::NotTcp,
                        contributors,
                        at.frame,
                    ));
                }
            }
        }
        self.transport(&datagram, contributors, level.depth, at, observer, policy)
    }

    /// Admit `d` to its tunnel path's context and report what the admission
    /// changes. Returns the datagram once it is complete.
    fn reassemble<O, P>(
        &mut self,
        d: Datagram,
        level: Level<'_>,
        at: At,
        observer: &mut O,
        policy: &mut P,
    ) -> Result<Option<(Datagram, Vec<PacketId>)>>
    where
        O: PacketObserver + ?Sized,
        P: EvictionPolicy<O> + ?Sized,
    {
        if self.config.contexts.fragments_only && d.fragment.is_none() {
            let packets = d.payload.packets();
            return Ok(Some((d, packets)));
        }
        let path = d.scope.tunnel.clone();
        if !self.contexts.contains_key(&path) {
            if self.contexts.len() >= self.config.contexts.max {
                match self.config.contexts.overflow {
                    Overflow::EvictOldest => {
                        let oldest = self
                            .contexts
                            .iter()
                            .min_by_key(|(_, c)| c.last_frame)
                            .map(|(k, _)| k.clone())
                            .ok_or_else(|| Error::limit("fragment_context"))?;
                        let context = self
                            .contexts
                            .remove(&oldest)
                            .ok_or_else(|| Error::limit("fragment_context"))?;
                        for retired in context.reassembly.finish() {
                            retire(retired, at.frame, observer, policy)?;
                        }
                        observer.diagnostic(Diagnostic::new(
                            DiagnosticKind::FragmentContextEvicted,
                            Vec::new(),
                            at.frame,
                        ))?;
                    }
                    Overflow::ResetAll => {
                        for (_, context) in std::mem::take(&mut self.contexts) {
                            for retired in context.reassembly.finish() {
                                retire(retired, at.frame, observer, policy)?;
                            }
                        }
                        observer.diagnostic(Diagnostic::new(
                            DiagnosticKind::FragmentContextsReset,
                            vec![at.id],
                            at.frame,
                        ))?;
                    }
                }
            }
            self.contexts.insert(
                path.clone(),
                Context {
                    reassembly: Reassembly::new(match &self.config.contexts.outer {
                        Some(outer) if path.is_empty() => outer.clone(),
                        _ => self.config.contexts.limits.clone(),
                    })?,
                    last_frame: at.frame,
                },
            );
        }
        let contributors = d.payload.packets();
        let policy_cs = self.config.checksum_policy;
        let Push {
            retraction,
            outcome,
            events,
        } = {
            let context = self
                .contexts
                .get_mut(&path)
                .ok_or_else(|| Error::limit("fragment_context"))?;
            context.last_frame = at.frame;
            if !self.config.loss_witnesses {
                Push {
                    retraction: None,
                    outcome: context.reassembly.admit(d, at.frame, level.ancestors),
                    events: Vec::new(),
                }
            } else {
                let (direct, tunnelled);
                let classifier: &dyn TcpPrefixClassifier = match &self.config.decoder {
                    Decoder::Direct => {
                        direct = DirectTcp { policy: policy_cs };
                        &direct
                    }
                    Decoder::Layered(layered) => {
                        tunnelled = TunnelledTcp {
                            policy: policy_cs,
                            max_depth: layered.max_tunnel_depth.saturating_sub(level.depth),
                        };
                        &tunnelled
                    }
                };
                context
                    .reassembly
                    .push(d, at.frame, level.ancestors, classifier)
            }
        };
        if let Some(event) = retraction {
            policy.witness(observer, event, at.frame, at.time)?;
        }
        let delivered = match outcome {
            Ok(FragmentOutcome::Pending) => {
                observer.disposition(at.id, PacketDisposition::FragmentPending)?;
                None
            }
            Ok(FragmentOutcome::Complete(d, ids)) => Some((d, ids)),
            Ok(FragmentOutcome::Rejected(notice)) => {
                observer.diagnostic(Diagnostic {
                    fragment: Some(notice.code),
                    ..Diagnostic::new(DiagnosticKind::FragmentIncomplete, notice.packets, at.frame)
                })?;
                None
            }
            Err(error) => match self.config.contexts.on_error {
                OnError::Fail => return Err(error),
                OnError::Reset => {
                    // Never silently discard a contradictory fragment and continue
                    // the same reconstruction as though it had never been observed.
                    let context = self
                        .contexts
                        .remove(&path)
                        .ok_or_else(|| Error::limit("fragment_context"))?;
                    for retired in context.reassembly.finish() {
                        retire(retired, at.frame, observer, policy)?;
                    }
                    observer.diagnostic(Diagnostic::error(
                        DiagnosticKind::FragmentContextReset,
                        error,
                        contributors,
                        at.frame,
                    ))?;
                    None
                }
            },
        };
        for event in events {
            policy.witness(observer, event, at.frame, at.time)?;
        }
        Ok(delivered)
    }

    fn transport<O, P>(
        &mut self,
        datagram: &Datagram,
        contributors: Vec<PacketId>,
        depth: usize,
        at: At,
        observer: &mut O,
        policy: &mut P,
    ) -> Result<()>
    where
        O: PacketObserver + ?Sized,
        P: EvictionPolicy<O> + ?Sized,
    {
        let transport = match wire::decode_transport(datagram, self.config.checksum_policy) {
            Ok(t) => t,
            Err(e) => {
                self.resolve_rejected(datagram, depth, &contributors, at, observer, policy)?;
                return observer.diagnostic(Diagnostic::error(
                    DiagnosticKind::TransportRejected,
                    e,
                    contributors,
                    at.frame,
                ));
            }
        };
        let tcp_only = matches!(
            &self.config.decoder,
            Decoder::Layered(Layered {
                transports: Transports::TcpOnly,
                ..
            })
        );
        let checksum = match &transport {
            Transport::Tcp(s) => match s.checksum {
                Checksum::Invalid => Some(DiagnosticKind::TcpChecksumInvalid),
                Checksum::NotChecked => Some(DiagnosticKind::TcpChecksumUnchecked),
                _ => None,
            },
            Transport::Udp(_) if tcp_only => {
                return observer.diagnostic(Diagnostic::new(
                    DiagnosticKind::TransportNotTcp,
                    contributors,
                    at.frame,
                ))
            }
            Transport::Udp(u) => match u.checksum {
                Checksum::Invalid => Some(DiagnosticKind::UdpChecksumInvalid),
                Checksum::NotChecked => Some(DiagnosticKind::UdpChecksumUnchecked),
                _ => None,
            },
        };
        if let Some(kind) = checksum {
            observer.diagnostic(Diagnostic::new(kind, contributors.clone(), at.frame))?;
        }
        let arrival = Arrival {
            datagram,
            packets: contributors,
            frame: at.frame,
            time: at.time,
        };
        match transport {
            Transport::Tcp(segment) => policy.segment(observer, arrival, segment),
            Transport::Udp(udp) => policy.datagram(observer, arrival, udp),
        }
    }

    /// Release the provisional witnesses `packets` hold for a datagram whose
    /// transport was rejected. Without packets there is nothing to release.
    fn resolve_rejected<O, P>(
        &self,
        datagram: &Datagram,
        depth: usize,
        packets: &[PacketId],
        at: At,
        observer: &mut O,
        policy: &mut P,
    ) -> Result<()>
    where
        O: PacketObserver + ?Sized,
        P: EvictionPolicy<O> + ?Sized,
    {
        if !self.config.loss_witnesses || packets.is_empty() {
            return Ok(());
        }
        let found = match &self.config.decoder {
            Decoder::Direct => wire::tcp_header_observation(datagram)
                .map(|observation| (datagram.scope.clone(), observation.header)),
            Decoder::Layered(layered) => layers::tcp_prefix_path(
                datagram,
                layered.max_tunnel_depth.saturating_sub(depth),
                HeaderUse::Resolve,
            )
            .map(|witness| (witness.scope, witness.header)),
        };
        match found {
            Some((scope, header)) => policy.witness(
                observer,
                ReassemblyEvent::Resolve {
                    scope,
                    header,
                    packets: packets.to_vec(),
                },
                at.frame,
                None,
            ),
            None => Ok(()),
        }
    }
}

/// Report a header whose payload the capture omitted.
fn omitted<O, P>(witness: TcpWitness, at: At, observer: &mut O, policy: &mut P) -> Result<()>
where
    O: PacketObserver + ?Sized,
    P: EvictionPolicy<O> + ?Sized,
{
    policy.witness(
        observer,
        ReassemblyEvent::Observe {
            witness,
            disposition: HeaderDisposition::Omitted,
        },
        at.frame,
        at.time,
    )
}

/// Release a retired set's rejected header, then report the set.
fn retire<O, P>(retired: Retired, frame: u64, observer: &mut O, policy: &mut P) -> Result<()>
where
    O: PacketObserver + ?Sized,
    P: EvictionPolicy<O> + ?Sized,
{
    if let Some(event) = retired.resolution() {
        policy.witness(observer, event, frame, None)?;
    }
    observer.diagnostic(Diagnostic {
        fragment: Some(retired.notice.code),
        ..Diagnostic::new(
            DiagnosticKind::FragmentIncomplete,
            retired.notice.packets,
            frame,
        )
    })
}
