//! Window-close transaction events from the one transaction correlator,
//! `pcap_evidence_protocols::transaction`. [`stream_v1`] is the one table from
//! its typed verdicts to the stream status and reason; [`RecordPairing`] holds
//! the rules for the [`MessageRecord`]s of plugins without typed rules in
//! `protocols`.
use super::{MessageRecord, Role, Spent, TransactionCorrelator};
use crate::{
    events::{Event, EventKind, EventSink, EvidenceStatus},
    Error, Result,
};
use pcap_evidence_core::{json::Json, Limits};
use pcap_evidence_protocols::transaction::{
    self, Admission, Admitted, Ambiguity, Budget, Context, Input, Pairing, Side, Single, Verdict,
};

/// The stream event v1 status and reason for a correlator verdict.
pub(super) fn stream_v1(protocol: &str, verdict: Verdict) -> (EvidenceStatus, &'static str) {
    use EvidenceStatus::{Ambiguous, Candidate, Incomplete, Observed, Rejected, Unsupported};
    match verdict {
        Verdict::Pair => (Candidate, "matching_identifiers_not_causality"),
        Verdict::PairUnverifiedBoundary => (Candidate, "candidate_unverified_boundary"),
        Verdict::Inconsistent => (Rejected, "inconsistent_response"),
        Verdict::Ambiguous(Ambiguity::CompetingObservation) => {
            (Ambiguous, "competing_modbus_observation")
        }
        Verdict::Ambiguous(Ambiguity::IdentifierReuse | Ambiguity::DirectionsNotOpposite) => {
            (Ambiguous, "identifier_reuse_or_direction_conflict")
        }
        Verdict::Unanswered => (Incomplete, "unanswered_in_window"),
        Verdict::Orphan => (Incomplete, "orphan_response"),
        Verdict::MissingInTransportLoss(Side::Response) => {
            (Incomplete, "response_may_lie_in_transport_loss")
        }
        Verdict::MissingInTransportLoss(Side::Request) => {
            (Incomplete, "request_may_lie_in_transport_loss")
        }
        Verdict::Single(single) => match single {
            Single::Incomplete => (Incomplete, "application_fragments_missing"),
            Single::Unverified(field) => (Unsupported, field),
            Single::NoResponseExpected => {
                (Observed, "captured_function_explicitly_suppresses_response")
            }
            Single::Unsolicited => (Observed, "no_request_required"),
            Single::Confirmation => (
                Observed,
                "fragment_confirmation_observed_pairing_not_implemented",
            ),
            Single::UnsupportedFunctionOrRole => (Unsupported, "function_or_role_not_supported"),
            Single::TransportDiscontinuity => (
                Incomplete,
                if protocol == "modbus" {
                    "modbus_transport_discontinuity"
                } else {
                    "transport_discontinuity"
                },
            ),
            Single::CaptureScopeInvalid => {
                (Unsupported, "modbus_transaction_capture_scope_invalid")
            }
            Single::MetadataMismatch => (Unsupported, "modbus_mbap_metadata_mismatch"),
            Single::UnpairableShapeOrRole => (
                Unsupported,
                "invalid_or_unsupported_pdu_shape_or_endpoint_role",
            ),
            Single::AmbiguousContext => (Ambiguous, "ambiguous_stream_context"),
        },
    }
}

/// One transaction event. `requests` and `responses` are message event ids,
/// `competing` the ids of competing observations; `fields` are added to the data.
pub(super) fn transaction_event(
    session: u64,
    protocol: &'static str,
    key: String,
    transaction: &transaction::Transaction<impl Sized, u64, u64>,
    fields: Vec<(&'static str, Json)>,
) -> Event {
    let (status, reason) = stream_v1(protocol, transaction.verdict);
    let mut data = vec![
        ("reason", reason.into()),
        ("correlation_key", key.into()),
        (
            "requests",
            Json::array(transaction.requests.iter().map(|r| r.to_string().into())),
        ),
        (
            "responses",
            Json::array(transaction.responses.iter().map(|r| r.to_string().into())),
        ),
        ("scope", "bounded_analysis_window".into()),
    ];
    if !transaction.unclassified.is_empty() {
        data.push((
            "unclassified_messages",
            Json::array(
                transaction
                    .unclassified
                    .iter()
                    .map(|r| r.to_string().into()),
            ),
        ));
    }
    data.extend(fields);
    let mut e = Event::new(EventKind::Transaction, status, Json::object(data));
    e.session = Some(session);
    e.protocol = Some(protocol.into());
    e.related_events = transaction
        .requests
        .iter()
        .chain(&transaction.responses)
        .chain(&transaction.unclassified)
        .chain(&transaction.competing)
        .copied()
        .collect();
    e
}

/// The rules for [`MessageRecord`]s: a complete record with a role pairs with
/// records of its protocol, session and key; equal or empty compatibility
/// strings agree; transport loss keeps a record out of pairing.
#[derive(Clone, Copy, Debug, Default)]
pub struct RecordPairing;
impl Pairing for RecordPairing {
    type Message<'m> = &'m MessageRecord;
    type Key = (&'static str, String);
    type Summary = String;
    fn admit(
        &self,
        record: &&MessageRecord,
        _: &Context,
        budget: &mut Budget<'_>,
    ) -> Result<Admission<Self::Key, String>> {
        budget.charge(1, "correlation_checks")?;
        let admitted = if !record.complete {
            Err(Single::Incomplete)
        } else if record.hint.role == Role::Unknown {
            Err(Single::UnpairableShapeOrRole)
        } else {
            Ok(Admitted {
                // Every packet of a run shares one namespace.
                capture: [0; 32],
                summary: record.hint.compatibility.clone(),
                boundary_verified: record.boundary_verified,
            })
        };
        Ok(Admission {
            key: (record.protocol, record.hint.key.clone()),
            side: match record.hint.role {
                Role::Request => Some(Side::Request),
                Role::Response => Some(Side::Response),
                Role::Unknown => None,
            },
            admitted,
        })
    }
    fn compatible(&self, request: &String, response: &String) -> bool {
        request.is_empty() || response.is_empty() || request == response
    }
    fn loss_blocks_pairing(&self) -> bool {
        true
    }
}

/// Conservative grouping within ONE retained analysis window. Reused identifiers
/// are reported as ambiguous, not greedily paired using an invented time rule.
pub struct IdentifierCorrelator;
impl TransactionCorrelator for IdentifierCorrelator {
    fn correlate(
        &self,
        records: &[MessageRecord],
        sink: &mut dyn EventSink,
        limits: &Limits,
        spent: &mut Spent,
    ) -> Result<()> {
        let mut inputs = Vec::with_capacity(records.len());
        for record in records {
            inputs.push(Input::<RecordPairing, u64> {
                context: Context {
                    flow: usize::try_from(record.session)
                        .map_err(|_| Error::limit("correlation_session"))?,
                    direction: usize::from(record.direction),
                    ambiguous: record.ambiguous,
                    transport_loss: record.transport_loss,
                    boundary_verified: record.boundary_verified,
                },
                message: record,
                reference: record.event,
            });
        }
        let mut budget = Budget::new(limits).with_spent(*spent);
        let transactions =
            transaction::correlate(&RecordPairing, &inputs, &[], |event| *event, &mut budget)?;
        *spent = budget.spent();
        for t in &transactions {
            let (protocol, key) = t.key.clone();
            sink.emit(&transaction_event(
                t.flow as u64,
                protocol,
                key,
                t,
                Vec::new(),
            ))?;
        }
        Ok(())
    }
}
