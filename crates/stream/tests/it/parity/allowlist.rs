//! The differences between the two engines that are accepted today.
//!
//! A row names the captures it applies to (or `*`), the facets, optionally which
//! subjects, and what each engine reports. `Documented` rows cite
//! `docs/streaming/CONTRACT.md`. `KnownDivergence` rows were found by running this
//! harness; they name the package of `docs/implementation/ARCHITECTURE_PLAN.md` that
//! removes them. Delete a row when the test reports that it matches nothing any more.
//!
//! Matching. A difference is accepted when exactly one row matches both of its values.
//! Set-valued facts (frame observations, issue kinds, selected protocols) reach the
//! table reduced to the members only one engine reported, and for them a second rule
//! applies: the difference is also accepted when the rows that fit inside it explain it
//! completely. A row fits inside when each of its two sets is a subset of the
//! corresponding side; the union of the fitting rows must equal the difference on both
//! sides. So `{a} vs {x}` and `{b} vs nothing` together accept `{a, b} vs {x}`, but
//! neither accepts `{a} vs nothing`: a row's pairing has to be present in full.
use super::diff::Difference;
use super::view::*;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Package {
    /// One transport pipeline.
    P4,
    /// One protocol model.
    P5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Stated by `docs/streaming/CONTRACT.md` at these lines.
    Documented(&'static str),
    /// Not documented; the package removes it.
    KnownDivergence(Package),
}

pub enum Expect {
    /// The engine reports nothing for the subject.
    Absent,
    Is(Value),
    /// A named predicate, for values that carry capture-specific bytes or addresses.
    Where(&'static str, fn(&Value) -> bool),
    /// The engine reports something. Only for subjects the other engine cannot report
    /// at all, so there is no second value to compare with; such a row must restrict
    /// its subjects (checked by `rows`).
    Present,
}
impl Expect {
    fn matches(&self, value: Option<&Value>) -> bool {
        match (self, value) {
            (Self::Absent, None) | (Self::Present, Some(_)) => true,
            (Self::Is(expected), Some(value)) => expected == value,
            (Self::Where(_, predicate), Some(value)) => predicate(value),
            _ => false,
        }
    }
}
impl std::fmt::Debug for Expect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::Present => f.write_str("Present"),
            Self::Is(value) => write!(f, "Is({value:?})"),
            Self::Where(name, _) => write!(f, "Where({name})"),
        }
    }
}

/// A description of some subjects and the test that recognises them.
pub type SubjectTest = (&'static str, fn(&Subject) -> bool);

pub struct Row {
    /// Paths relative to the repository root, or `["*"]` for every capture. A row with
    /// named captures must match in each of them.
    pub captures: &'static [&'static str],
    pub facets: &'static [Facet],
    /// Restricts the row to some subjects of the facets.
    pub subjects: Option<SubjectTest>,
    pub snapshot: Expect,
    pub stream: Expect,
    pub class: Class,
    pub note: &'static str,
}
impl Row {
    fn applies(&self, capture: &str, difference: &Difference) -> bool {
        (self.captures == ["*"] || self.captures.contains(&capture))
            && self.facets.contains(&difference.facet)
            && self
                .subjects
                .is_none_or(|(_, test)| test(&difference.subject))
    }
}
impl std::fmt::Debug for Row {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Row")
            .field("captures", &self.captures)
            .field("facets", &self.facets)
            .field("subjects", &self.subjects.map(|(name, _)| name))
            .field("snapshot", &self.snapshot)
            .field("stream", &self.stream)
            .field("class", &self.class)
            .finish()
    }
}

/// The second matching rule of the module comment, for one kind of set.
fn cover<T: Ord + Clone>(
    rows: &[Row],
    capture: &str,
    difference: &Difference,
    members: fn(&Value) -> Option<&BTreeSet<T>>,
) -> Option<Vec<usize>> {
    let side = |value: &Option<Value>| match value {
        None => Some(BTreeSet::new()),
        Some(value) => members(value).cloned(),
    };
    let (snapshot, stream) = (side(&difference.snapshot)?, side(&difference.stream)?);
    let part = |expect: &Expect, whole: &BTreeSet<T>| match expect {
        Expect::Absent => Some(BTreeSet::new()),
        Expect::Is(value) => members(value).filter(|set| set.is_subset(whole)).cloned(),
        Expect::Where(..) | Expect::Present => None,
    };
    let mut covered = (BTreeSet::new(), BTreeSet::new());
    let mut used = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        if !row.applies(capture, difference) {
            continue;
        }
        if let (Some(left), Some(right)) =
            (part(&row.snapshot, &snapshot), part(&row.stream, &stream))
        {
            covered.0.extend(left);
            covered.1.extend(right);
            used.push(index);
        }
    }
    (covered == (snapshot, stream)).then_some(used)
}

/// The rows that accept `difference`, or a description of why it is not accepted.
pub fn explain(rows: &[Row], capture: &str, difference: &Difference) -> Result<Vec<usize>, String> {
    let whole: Vec<usize> = (0..rows.len())
        .filter(|index| {
            let row = &rows[*index];
            row.applies(capture, difference)
                && row.snapshot.matches(difference.snapshot.as_ref())
                && row.stream.matches(difference.stream.as_ref())
        })
        .collect();
    match whole.len() {
        1 => return Ok(whole),
        0 => {}
        _ => return Err(format!("allowlist rows {whole:?} overlap")),
    }
    let names = cover(rows, capture, difference, |value| match value {
        Value::Names(set) => Some(set),
        _ => None,
    });
    let observations = cover(rows, capture, difference, |value| match value {
        Value::Observations(set) => Some(set),
        _ => None,
    });
    names
        .or(observations)
        .ok_or_else(|| "not in the allowlist".to_owned())
}

fn row(
    facets: &'static [Facet],
    snapshot: Expect,
    stream: Expect,
    class: Class,
    note: &'static str,
) -> Row {
    Row {
        captures: &["*"],
        facets,
        subjects: None,
        snapshot,
        stream,
        class,
        note,
    }
}
fn diagnostics(kinds: &[&str]) -> Expect {
    Expect::Is(Value::Observations(
        kinds
            .iter()
            .map(|kind| Observation::Diagnostic((*kind).to_owned()))
            .collect(),
    ))
}
fn names(names: &[&str]) -> Expect {
    Expect::Is(Value::Names(
        names.iter().map(|name| (*name).to_owned()).collect(),
    ))
}
fn verdict(status: &str, reason: &str) -> Expect {
    Expect::Is(Value::Verdict(Verdict {
        status: status.to_owned(),
        reason: reason.to_owned(),
    }))
}
fn roles(roles: &[Role]) -> Expect {
    Expect::Is(Value::Roles(roles.to_vec()))
}

/// Ports `engine::Config::default()` treats as Modbus and DNP3.
const MODBUS_PORT: u16 = 502;
const DNP3_PORT: u16 = 20000;

fn flow_of(subject: &Subject) -> Option<&FlowId> {
    match subject {
        Subject::Flow(flow)
        | Subject::Scope(Scope::Tcp(flow, _))
        | Subject::Pair { flow, .. }
        | Subject::Confirmation { flow, .. } => Some(flow),
        Subject::Capture | Subject::Frame(_) | Subject::Scope(Scope::Udp(_)) => None,
    }
}
fn inside_tunnel(subject: &Subject) -> bool {
    flow_of(subject).is_some_and(|flow| !flow.tunnel_path.is_empty())
}
fn modbus_port(subject: &Subject) -> bool {
    flow_of(subject).is_some_and(|flow| {
        flow.tunnel_path.is_empty() && (flow.a.port == MODBUS_PORT || flow.b.port == MODBUS_PORT)
    })
}
fn no_modbus_port(subject: &Subject) -> bool {
    flow_of(subject).is_some_and(|flow| {
        flow.tunnel_path.is_empty() && flow.a.port != MODBUS_PORT && flow.b.port != MODBUS_PORT
    })
}
const ON_MODBUS_PORT: Option<SubjectTest> =
    Some(("a flow with a configured Modbus port", modbus_port));
const OFF_MODBUS_PORT: Option<SubjectTest> =
    Some(("a flow without a configured Modbus port", no_modbus_port));

pub fn rows() -> Vec<Row> {
    use Class::{Documented, KnownDivergence};
    use Expect::{Absent, Is, Present, Where};
    use Package::{P4, P5};
    let rows = vec![
        // ---- Documented ----
        row(
            &[Facet::PacketNamespace],
            Is(Value::PacketNamespace(PacketNamespace::SourceSha256)),
            Is(Value::PacketNamespace(PacketNamespace::RunLocal)),
            Documented("62-67"),
            "packet identifiers: snapshot binds them to the capture SHA-256, stream to a \
             provisional run namespace until capture.complete",
        ),
        row(
            &[Facet::Dnp3ConfirmationVerdict],
            verdict(
                "candidate_confirmation",
                "unique_verified_fragment_identifiers_not_receipt_or_causality",
            ),
            verdict(
                "candidate",
                "unique_verified_stream_fragment_identifiers_not_receipt_or_causality",
            ),
            Documented("115-127"),
            "verdict name: one DNP3 confirmation correlator, whose candidate the stream \
             engine states in its status vocabulary",
        ),
        // ---- Transport: removed by P4 ----
        row(
            &[Facet::Frame],
            diagnostics(&["capture_timestamp_absent"]),
            diagnostics(&["timestamp_absent_or_not_exact_nanoseconds"]),
            KnownDivergence(P4),
            "diagnostic name: a packet without a timestamp",
        ),
        row(
            &[Facet::Frame],
            diagnostics(&["timestamp_not_exact_in_nanoseconds"]),
            diagnostics(&["timestamp_absent_or_not_exact_nanoseconds"]),
            KnownDivergence(P4),
            "diagnostic name: a timestamp that is not a whole number of nanoseconds; the \
             stream name does not say which of the two cases occurred",
        ),
        row(
            &[Facet::Frame],
            diagnostics(&["unsupported_transport(ip_protocol)"]),
            diagnostics(&["tunnel_candidate_rejected:protocol_framing(gre_checksum)"]),
            KnownDivergence(P4),
            "GRE with a bad checksum: snapshot has no tunnel decoder and reports IP \
             protocol 47 as unsupported, stream decodes GRE and rejects the checksum",
        ),
        row(
            &[Facet::Frame],
            diagnostics(&["unsupported_transport(ip_protocol)"]),
            Where("one TCP segment behind one GRE hop", |value| {
                let Value::Observations(set) = value else {
                    return false;
                };
                let tcp = |o: &Observation| matches!(o, Observation::Tcp { .. });
                let gre = |o: &Observation| matches!(o, Observation::Tunnel(hop) if hop.starts_with("gre:"));
                set.len() == 2 && set.iter().any(tcp) && set.iter().any(gre)
            }),
            KnownDivergence(P4),
            "GRE: stream decapsulates and tracks the inner TCP segment, snapshot reports \
             IP protocol 47 as unsupported",
        ),
        Row {
            subjects: Some(("a TCP flow inside a tunnel", inside_tunnel)),
            ..row(
                &[
                    Facet::TcpFlow,
                    Facet::TcpPackets,
                    Facet::TcpChunks,
                    Facet::Selection,
                    Facet::ModbusMessages,
                    Facet::ModbusRoles,
                ],
                Absent,
                Present,
                KnownDivergence(P4),
                "tunnelled TCP: only stream reconstructs and decodes flows inside GRE",
            )
        },
        row(
            &[Facet::UdpDatagram],
            Absent,
            Where("a datagram on no configured DNP3 port", |value| {
                matches!(value, Value::Datagram(datagram)
                    if datagram.source.port != DNP3_PORT && datagram.destination.port != DNP3_PORT)
            }),
            KnownDivergence(P4),
            "UDP payload evidence: snapshot keeps a datagram's bytes only when a port is a \
             configured DNP3 port, stream reports every datagram",
        ),
        // ---- Protocol: removed by P5 ----
        row(
            &[Facet::Selection],
            Absent,
            names(&["http1"]),
            KnownDivergence(P5),
            "detectors: stream has an HTTP/1 detector, snapshot knows DNP3 and Modbus \
             only (the one hit is SIP, whose request line the HTTP detector accepts)",
        ),
        row(
            &[Facet::ProtocolIssues],
            Absent,
            names(&["http1:protocol_framing(http)"]),
            KnownDivergence(P5),
            "the HTTP/1 analyzer then fails on the SIP request line",
        ),
        row(
            &[Facet::ModbusRoles],
            roles(&[Role::Unknown]),
            roles(&[Role::Request]),
            KnownDivergence(P5),
            "Modbus role with no configured port on the flow: snapshot leaves it unknown, \
             stream infers a request from the PDU shape",
        ),
        row(
            &[Facet::ModbusRoles],
            roles(&[Role::Unknown]),
            roles(&[Role::Response]),
            KnownDivergence(P5),
            "same, for a response",
        ),
        Row {
            subjects: OFF_MODBUS_PORT,
            ..row(
                &[Facet::ModbusPair],
                verdict(
                    "unclassified",
                    "invalid_or_unsupported_pdu_shape_or_endpoint_role",
                ),
                Absent,
                KnownDivergence(P5),
                "consequence of the role rule: snapshot lists the message as unpairable",
            )
        },
        Row {
            subjects: OFF_MODBUS_PORT,
            ..row(
                &[Facet::ModbusPair],
                Absent,
                verdict("incomplete", "unanswered_in_window"),
                KnownDivergence(P5),
                "consequence of the role rule: stream reports the inferred request as \
                 unanswered",
            )
        },
        Row {
            subjects: OFF_MODBUS_PORT,
            ..row(
                &[Facet::ModbusPair],
                Absent,
                verdict("candidate", "matching_identifiers_not_causality"),
                KnownDivergence(P5),
                "consequence of the role rule: stream pairs the inferred request and \
                 response",
            )
        },
        Row {
            subjects: ON_MODBUS_PORT,
            ..row(
                &[Facet::ModbusPair],
                verdict(
                    "unclassified",
                    "invalid_or_unsupported_pdu_shape_or_endpoint_role",
                ),
                Absent,
                KnownDivergence(P5),
                "unpairable Modbus message: snapshot emits a one-message transaction, \
                 stream emits none",
            )
        },
        row(
            &[Facet::ModbusPair],
            verdict("unclassified", "modbus_transport_discontinuity"),
            Absent,
            KnownDivergence(P5),
            "Modbus on a flow with possible loss: snapshot emits a one-message \
             transaction naming the discontinuity, stream emits none",
        ),
        row(
            &[Facet::ModbusPair, Facet::Dnp3Pair],
            verdict(
                "candidate_pair",
                "matching_protocol_identifiers_not_attack_proof",
            ),
            verdict("candidate", "matching_identifiers_not_causality"),
            KnownDivergence(P5),
            "verdict name: a unique request/response pair",
        ),
        row(
            &[Facet::ModbusPair],
            verdict(
                "inconsistent_response",
                "request_response_pdu_fields_disagree",
            ),
            verdict("rejected", "inconsistent_response"),
            KnownDivergence(P5),
            "verdict name: a response whose PDU fields contradict the request",
        ),
        row(
            &[Facet::Dnp3Pair],
            verdict("unanswered", "response_not_observed"),
            verdict("incomplete", "unanswered_in_window"),
            KnownDivergence(P5),
            "verdict name: a request without a response",
        ),
        row(
            &[Facet::Dnp3Pair],
            verdict("orphan_response", "request_not_observed"),
            verdict("incomplete", "orphan_response"),
            KnownDivergence(P5),
            "verdict name: a response without a request",
        ),
        Row {
            captures: &[
                "fixtures/semantics/dnp3_split_conflict.pcap",
                "fixtures/semantics/dnp3_split_gap.pcap",
            ],
            ..row(
                &[Facet::Dnp3Pair],
                verdict("unanswered", "response_not_observed"),
                Absent,
                KnownDivergence(P5),
                "DNP3 request on a flow with a gap or a rejected overlap: snapshot still \
                 reports it unanswered, stream withholds every transaction verdict",
            )
        },
        row(
            &[Facet::Dnp3Pair],
            verdict("unsolicited", "no_request_required"),
            Absent,
            KnownDivergence(P5),
            "unsolicited DNP3 response: snapshot emits a one-message transaction, stream \
             emits none",
        ),
        row(
            &[Facet::Dnp3Pair],
            verdict(
                "confirmation",
                "fragment_confirmation_observed_pairing_not_implemented",
            ),
            Absent,
            KnownDivergence(P5),
            "DNP3 CONFIRM: snapshot emits a one-message transaction, stream emits none",
        ),
        row(
            &[Facet::ProtocolIssues],
            names(&["modbus:modbus_start_boundary_unverified"]),
            Absent,
            KnownDivergence(P5),
            "Modbus stream not anchored at a SYN: snapshot raises an issue, stream only \
             marks each message boundary_verified=false",
        ),
        row(
            &[Facet::ProtocolIssues],
            names(&["modbus:unsupported_modbus_function_or_role"]),
            Absent,
            KnownDivergence(P5),
            "unsupported Modbus function or role: snapshot raises an issue, stream only \
             lowers the message status",
        ),
        row(
            &[Facet::ProtocolIssues],
            names(&["modbus:truncated_modbus_mbap"]),
            names(&["modbus:incomplete_application_at_gap_or_window_end"]),
            KnownDivergence(P5),
            "issue name: trailing bytes shorter than an MBAP header",
        ),
        row(
            &[Facet::ProtocolIssues],
            names(&["modbus:truncated_modbus_adu"]),
            names(&["modbus:incomplete_application_at_gap_or_window_end"]),
            KnownDivergence(P5),
            "issue name: trailing bytes shorter than the declared ADU",
        ),
    ];
    for (index, row) in rows.iter().enumerate() {
        let present = |expect: &Expect| matches!(expect, Expect::Present);
        let absent = |expect: &Expect| matches!(expect, Expect::Absent);
        let unpinned = (present(&row.snapshot) && !absent(&row.stream))
            || (present(&row.stream) && !absent(&row.snapshot))
            || ((present(&row.snapshot) || present(&row.stream)) && row.subjects.is_none())
            || (absent(&row.snapshot) && absent(&row.stream));
        assert!(!unpinned, "allowlist row {index} pins nothing: {row:?}");
    }
    rows
}
