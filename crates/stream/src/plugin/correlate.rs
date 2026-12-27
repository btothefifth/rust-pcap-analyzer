//! Window-close transaction events from the one transaction correlator,
//! `pcap_evidence_protocols::transaction`, named by the verdict's own
//! [`Verdict::status`](pcap_evidence_protocols::transaction::Verdict::status) and
//! [`Verdict::reason`](pcap_evidence_protocols::transaction::Verdict::reason); [`RecordPairing`] holds
//! the rules for the [`MessageRecord`]s of plugins without typed rules in
//! `protocols`.
use super::{MessageRecord, Role, Spent, TransactionCorrelator};
use crate::{
    events::{Event, EventSink, Transaction, TransactionDetail},
    Error, Result,
};
use pcap_evidence_core::Limits;
use pcap_evidence_protocols::transaction::{
    self, Admission, Admitted, Budget, Competes, Context, Input, Pairing, Side, Single,
};

/// One transaction event. `requests` and `responses` are message event ids,
/// `competing` the ids of competing observations; `detail` is the pair's
/// field comparison, if the protocol makes one.
pub(super) fn transaction_event(
    session: u64,
    protocol: &'static str,
    key: String,
    transaction: &transaction::Transaction<impl Sized, u64, u64>,
    detail: TransactionDetail,
) -> Event {
    let mut e = Event::new(
        transaction.verdict.status(),
        Transaction {
            reason: transaction.verdict.reason(),
            correlation_key: key,
            requests: transaction.requests.clone(),
            responses: transaction.responses.clone(),
            unclassified: transaction.unclassified.clone(),
            detail,
        },
    );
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
pub(super) struct RecordPairing;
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
            Err(Single::MessageIncomplete)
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
            // Every packet of a run shares one namespace.
            capture: Some([0; 32]),
            competes: match record.hint.role {
                Role::Request => Competes::With(Side::Request),
                Role::Response => Competes::With(Side::Response),
                Role::Unknown => Competes::No,
            },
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
                    order_uncertain: record.ambiguous,
                    acknowledged: None,
                    silent: false,
                    missing: None,
                    transport_loss: record.transport_loss,
                    boundary_verified: record.boundary_verified,
                    next_unseen: false,
                    goes_on: record.goes_on,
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
                TransactionDetail::None,
            ))?;
        }
        Ok(())
    }
}
