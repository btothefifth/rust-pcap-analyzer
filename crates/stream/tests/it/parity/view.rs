//! The normalised view both engines are reduced to.
//!
//! A capture becomes a map from `(Facet, Subject)` to a `Value`. The subject carries
//! identity (which frame, which flow, which datagram); the value carries what the engine
//! said about it. Values never contain engine-private identifiers (flow indexes, session
//! ids, event sequence numbers, the provisional packet namespace).
use pcap_evidence_core::ErrorCode;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub type Sha = [u8; 32];
pub type Frames = BTreeSet<u64>;
pub type Facts = BTreeMap<(Facet, Subject), Value>;

/// One comparable kind of fact. `ALL` is the list the harness reports as "facets".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Facet {
    /// Accepted, or rejected with an error code and field.
    Outcome,
    /// Source length and SHA-256 the engine bound its result to.
    Source,
    /// Container record, packet and metadata-record counts.
    Counts,
    /// Reconstruction-window cuts. The snapshot engine has none by construction.
    WindowCuts,
    /// What the engine's packet identifiers are bound to.
    PacketNamespace,
    /// Per frame: record offset and packet SHA-256.
    Packet,
    /// Per frame: network/transport observations and diagnostic kinds.
    Frame,
    /// Diagnostics an engine could not attribute to a packet.
    CaptureDiagnostics,
    /// Per TCP generation: closed, midstream, first/last time, uncertain payload.
    TcpFlow,
    /// Per TCP generation: contributing frames.
    TcpPackets,
    /// Per TCP direction: reconstructed chunks with hashes and source spans.
    TcpChunks,
    /// Per TCP direction: gaps.
    TcpGaps,
    /// Per TCP direction: rejected overlaps.
    TcpConflicts,
    /// Per UDP datagram: endpoints, payload length and hash.
    UdpDatagram,
    /// Per TCP direction or UDP datagram: protocols selected for decoding.
    Selection,
    /// Per TCP direction: Modbus ADUs.
    ModbusMessages,
    /// Per TCP direction: the role assigned to each Modbus ADU, in stream order.
    ModbusRoles,
    /// Per identifier group: the Modbus request/response verdict.
    ModbusPair,
    /// Per TCP direction or UDP datagram: DNP3 link frames.
    Dnp3Link,
    /// Per TCP direction or UDP datagram: DNP3 application messages.
    Dnp3Messages,
    /// Per identifier group: the DNP3 request/response verdict.
    Dnp3Pair,
    /// Per confirmation identifier group: confirms, targets and excluded targets.
    Dnp3Confirmation,
    /// Per confirmation identifier group: the verdict.
    Dnp3ConfirmationVerdict,
    /// Per TCP generation: reasons a confirmation-relevant fragment could not be verified.
    Dnp3UnverifiedFragments,
    /// Per TCP direction or UDP datagram: protocol issue kinds.
    ProtocolIssues,
}
impl Facet {
    pub const ALL: [Facet; 25] = [
        Facet::Outcome,
        Facet::Source,
        Facet::Counts,
        Facet::WindowCuts,
        Facet::PacketNamespace,
        Facet::Packet,
        Facet::Frame,
        Facet::CaptureDiagnostics,
        Facet::TcpFlow,
        Facet::TcpPackets,
        Facet::TcpChunks,
        Facet::TcpGaps,
        Facet::TcpConflicts,
        Facet::UdpDatagram,
        Facet::Selection,
        Facet::ModbusMessages,
        Facet::ModbusRoles,
        Facet::ModbusPair,
        Facet::Dnp3Link,
        Facet::Dnp3Messages,
        Facet::Dnp3Pair,
        Facet::Dnp3Confirmation,
        Facet::Dnp3ConfirmationVerdict,
        Facet::Dnp3UnverifiedFragments,
        Facet::ProtocolIssues,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Peer {
    pub address: IpAddr,
    pub port: u16,
}

/// One TCP generation. `tunnel_path` is always empty on the snapshot side: that engine
/// does not decapsulate.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FlowId {
    pub section: u32,
    pub interface: u32,
    pub link_interface: Option<u32>,
    pub vlans: Vec<u16>,
    pub tunnel_path: Vec<String>,
    pub a: Peer,
    pub b: Peer,
    pub generation: u64,
}

/// Where application bytes came from.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    Tcp(FlowId, u8),
    Udp(Frames),
}

/// A message named by a pair: capture direction, the frame and in-packet offset of its
/// first byte, and the SHA-256 of the message bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MessageRef {
    pub direction: u8,
    pub first_byte: Option<(u64, usize)>,
    pub sha256: Sha,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Subject {
    Capture,
    Frame(u64),
    Flow(FlowId),
    Scope(Scope),
    /// `key` is `transaction:unit:function` for Modbus and
    /// `controller:outstation:sequence` for DNP3.
    Pair {
        flow: FlowId,
        key: String,
        requests: Vec<MessageRef>,
        responses: Vec<MessageRef>,
        /// A message whose role is unknown.
        unclassified: Vec<MessageRef>,
    },
    /// Addresses are the confirming side's source and destination.
    Confirmation {
        flow: FlowId,
        source: u16,
        destination: u16,
        sequence: u8,
        unsolicited: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    Rejected {
        code: ErrorCode,
        field: &'static str,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub bytes: u64,
    pub sha256: Sha,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counts {
    pub records: u64,
    pub packets: u64,
    pub metadata_records: u64,
}

/// `PacketId::capture` of the packets an engine names in its evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketNamespace {
    /// The SHA-256 of the capture.
    SourceSha256,
    /// One value for the whole run that is not the SHA-256 of the capture.
    RunLocal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub record_offset: u64,
    pub sha256: Sha,
}

/// What an engine observed about one frame. Diagnostic kinds keep each engine's own
/// spelling, so a renamed diagnostic shows up as a difference on that frame.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Observation {
    Tcp {
        source: Peer,
        destination: Peer,
    },
    Udp {
        source: Peer,
        destination: Peer,
    },
    /// A link, network or transport protocol reported without a TCP/UDP payload.
    Metadata {
        protocol: String,
        supported: bool,
    },
    Tunnel(String),
    Diagnostic(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpFlow {
    pub closed: bool,
    pub midstream: bool,
    pub first_ns: Option<i128>,
    pub last_ns: Option<i128>,
    pub uncertain_payload: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub frame: u64,
    pub packet_start: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub offset: i64,
    pub length: usize,
    pub sha256: Sha,
    pub base_sequence: Option<u32>,
    pub anchored_by_syn: bool,
    pub spans: Vec<Span>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gap {
    pub start: i64,
    pub end: i64,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub start: i64,
    pub end: i64,
    pub frames: Frames,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    pub source: Peer,
    pub destination: Peer,
    pub length: usize,
    pub sha256: Sha,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Request,
    Response,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModbusMessage {
    pub offset: i64,
    pub sha256: Sha,
    pub transaction: u16,
    pub unit: u8,
    pub function: u8,
    pub boundary_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dnp3Link {
    pub offset: i64,
    pub sha256: Sha,
    pub control: u8,
    pub source: u16,
    pub destination: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dnp3Message {
    pub source: u16,
    pub destination: u16,
    pub function: u8,
    pub sequence: u8,
    pub class: String,
    pub complete: bool,
    pub objects_sha256: Sha,
}

/// A status and reason in the reporting engine's own vocabulary. The two engines share
/// no verdict vocabulary today, so every verdict is a difference and the allowlist names
/// each pair of spellings that was observed together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub status: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Participant {
    pub direction: u8,
    pub source: u16,
    pub destination: u16,
    pub function: u8,
    pub sequence: u8,
    pub unsolicited: bool,
    pub confirm_requested: bool,
    pub link_direction: bool,
    pub sha256: Sha,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirmation {
    pub confirms: Vec<Participant>,
    pub targets: Vec<Participant>,
    pub excluded: Vec<(Participant, String)>,
    /// Fragments the engine could not verify and therefore attached to this group.
    pub unclassified: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Outcome(Outcome),
    Source(Source),
    Counts(Counts),
    PacketNamespace(PacketNamespace),
    Packet(Packet),
    Observations(BTreeSet<Observation>),
    TcpFlow(TcpFlow),
    Frames(Frames),
    Chunks(Vec<Chunk>),
    Gaps(Vec<Gap>),
    Conflicts(Vec<Conflict>),
    Datagram(Datagram),
    /// A set of names: selected protocols, issue kinds, cut reasons.
    Names(BTreeSet<String>),
    /// A multiset of names, sorted.
    List(Vec<String>),
    ModbusMessages(Vec<ModbusMessage>),
    Roles(Vec<Role>),
    Dnp3Link(Vec<Dnp3Link>),
    Dnp3Messages(Vec<Dnp3Message>),
    Verdict(Verdict),
    Confirmation(Confirmation),
}

/// Add `name` to a set-valued fact, creating it when absent.
pub fn add_name(facts: &mut Facts, facet: Facet, subject: Subject, name: impl Into<String>) {
    match facts
        .entry((facet, subject))
        .or_insert_with(|| Value::Names(BTreeSet::new()))
    {
        Value::Names(names) => {
            names.insert(name.into());
        }
        other => panic!("{facet:?} holds {other:?}, not a name set"),
    }
}

/// Add an observation to a frame.
pub fn observe(facts: &mut Facts, frame: u64, observation: Observation) {
    match facts
        .entry((Facet::Frame, Subject::Frame(frame)))
        .or_insert_with(|| Value::Observations(BTreeSet::new()))
    {
        Value::Observations(set) => {
            set.insert(observation);
        }
        other => panic!("frame fact holds {other:?}"),
    }
}

/// `Error`'s `Display` is `"{code} at byte {offset} ({field}): {detail}"`. Both engines
/// put that rendering into diagnostics. The view keeps the code and the field and drops
/// the offset and the prose, optionally behind a `prefix:` the engine added.
pub fn diagnostic_kind(text: &str) -> String {
    fn rendered_error(text: &str) -> Option<String> {
        let (code, rest) = text.split_once(" at byte ")?;
        let (offset, rest) = rest.split_once(" (")?;
        let (field, _) = rest.split_once("): ")?;
        let plain = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        (plain(code) && plain(field) && offset.bytes().all(|b| b.is_ascii_digit()))
            .then(|| format!("{code}({field})"))
    }
    if let Some(kind) = rendered_error(text) {
        return kind;
    }
    if let Some((prefix, rest)) = text.split_once(':') {
        if let Some(kind) = rendered_error(rest) {
            return format!("{prefix}:{kind}");
        }
    }
    text.to_owned()
}
