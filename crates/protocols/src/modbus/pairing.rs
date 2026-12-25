//! Modbus rules for the transaction correlator ([`crate::transaction`]).
//!
//! A message pairs only when its role comes from configuration, its PDU is
//! supported and complete, its MBAP metadata agrees with its bytes and its
//! bytes are bound to one capture. Messages pair across transport loss, but no
//! pair after one has a verified boundary: MBAP framing has no checksum, and the lost
//! bytes may hold another message with the same identifiers. Unpairable
//! observations compete with the groups whose key they could belong to.
//! Several requests or responses under one key are told apart by their order
//! where the capture leaves one reading, for a client which sends every request
//! with the same identifier. Where the capture lacks bytes, that takes a client
//! which waits for each response. Otherwise they are ambiguous before a missing
//! partner is reported.
use super::{competing_witnesses, observation_prefix, ModbusMessage, Role};
use crate::tcp::{Acknowledgement, Missing};
use crate::transaction::{
    Admission, Admitted, Budget, Context, Evidence, Pairing, Place, Side, Single,
};
use crate::Result;

impl ModbusMessage {
    /// The offset in its direction's stream after the frame's last byte.
    pub fn stream_end(&self) -> Option<i64> {
        self.stream_offset
            .checked_add_unsigned(self.raw.len() as u64)
    }
    /// How much of the other direction the sender had when it first sent some of this
    /// message, by the `acknowledgements` of the flow.
    pub fn acknowledged(&self, acknowledgements: &[Acknowledgement]) -> Option<i64> {
        let frames = self.raw.spans().iter().map(|span| span.packet.frame);
        frames
            .filter_map(|frame| Acknowledgement::find(acknowledgements, frame))
            .min()
    }
    /// [`Context::missing`] of this message of one `direction`, which acknowledged the
    /// other one up to `acknowledged`.
    pub fn missing(
        &self,
        missing: &Missing,
        direction: usize,
        acknowledged: Option<i64>,
    ) -> Option<[u64; 2]> {
        let other = 1usize.checked_sub(direction)?;
        Some([
            missing.before(direction, self.stream_end()?),
            missing.before(other, acknowledged?),
        ])
    }
}

/// Transaction identity: unit, transaction identifier and function without
/// the exception bit, in that order.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Key {
    pub unit: u8,
    pub transaction: u16,
    pub function: u8,
}
impl Key {
    pub(super) fn of(message: &ModbusMessage) -> Self {
        Self {
            unit: message.unit,
            transaction: message.transaction,
            function: message.function & 0x7f,
        }
    }
}
impl std::fmt::Display for Key {
    /// `transaction:unit:function`, the form competing prefixes extend.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.transaction, self.unit, self.function)
    }
}

impl std::str::FromStr for Key {
    type Err = ();
    fn from_str(text: &str) -> std::result::Result<Self, ()> {
        let mut fields = text.split(':');
        let mut next = || fields.next().ok_or(());
        let [transaction, unit, function] = [next()?, next()?, next()?];
        let key = Self {
            transaction: transaction.parse().map_err(|_| ())?,
            unit: unit.parse().map_err(|_| ())?,
            function: function.parse().map_err(|_| ())?,
        };
        (key.to_string() == text).then_some(key).ok_or(())
    }
}

/// What a message contributes to agreement within a pair.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairSummary {
    /// `None` when the PDU has no summary (an opaque PDU).
    pub summary: Option<super::transaction::Summary>,
    /// The function has the exception bit.
    pub exception: bool,
}

/// The Modbus rules.
#[derive(Clone, Copy, Debug, Default)]
pub struct ModbusPairing;

impl Pairing for ModbusPairing {
    type Message<'m> = &'m ModbusMessage;
    type Key = Key;
    type Summary = PairSummary;

    fn admit(
        &self,
        message: &&ModbusMessage,
        context: &Context,
        budget: &mut Budget<'_>,
    ) -> Result<Admission<Key, PairSummary>> {
        budget.charge(
            message.raw.spans().len().saturating_add(1),
            "transaction_capture_scope_work",
        )?;
        let key = Key::of(message);
        let side = match message.role {
            Role::Request => Some(Side::Request),
            Role::Response => Some(Side::Response),
            Role::Unknown => None,
        };
        let capture = message.raw.capture_scope();
        let admitted = if let Some(capture) = capture {
            if context.direction > 1 || !message.pairable_pdu() {
                Err(Single::UnpairableShapeOrRole)
            } else {
                let bytes = &message.raw.data()[7..];
                let summary = message
                    .interpretation(message.role)
                    .ok()
                    .and_then(|pdu| super::transaction::Summary::from_pdu(bytes, &pdu));
                Ok(Admitted {
                    capture,
                    summary: PairSummary {
                        summary,
                        exception: message.function & 0x80 != 0,
                    },
                    boundary_verified: message.boundary_verified && !message.contested,
                })
            }
        } else {
            Err(Single::CaptureScopeInvalid)
        };
        Ok(Admission {
            key,
            side,
            admitted,
            capture,
            // With a capture, a kept-out message competes through its
            // observed MBAP prefix (`competing_prefix`), not its decoded key,
            // which a metadata mismatch leaves untrusted.
            counterpart: capture.is_none(),
        })
    }

    /// A client that sends one identifier with every request does so for all functions.
    fn identifier(&self, key: &Key) -> Key {
        Key {
            unit: 0,
            function: 0,
            ..*key
        }
    }

    fn compatible(&self, request: &PairSummary, response: &PairSummary) -> bool {
        match (&request.summary, &response.summary) {
            (Some(request), Some(response)) => request.agrees(response),
            _ => false,
        }
    }

    fn reuse_is_ambiguous(&self) -> bool {
        true
    }

    fn place(&self, message: &&ModbusMessage) -> Option<Place> {
        let frames = || message.raw.spans().iter().map(|span| span.packet.frame);
        Some(Place {
            first: frames().min()?,
            last: frames().max()?,
            start: message.stream_offset,
            end: message.stream_end()?,
        })
    }

    fn sizes(&self, side: Side) -> (u64, u64) {
        // The unit and transaction header takes 7 bytes. A function code follows, and in a
        // response at least one byte more.
        (if side == Side::Request { 8 } else { 9 }, 260)
    }

    fn partner_size(&self, side: Side, summary: &PairSummary) -> Option<u64> {
        super::transaction::partner_size(side, summary.summary.as_ref()?)
    }

    fn competing_prefix(&self, message: &&ModbusMessage) -> Option<([u8; 32], String)> {
        let capture = message.raw.capture_scope()?;
        Some((
            capture,
            observation_prefix(message.raw.data(), message.role),
        ))
    }

    fn competing<W: Copy>(
        &self,
        evidence: &Evidence<W>,
        key: &Key,
        _requests: usize,
        responses: &[&PairSummary],
        remaining: &mut usize,
    ) -> Result<Vec<W>> {
        let exception = responses.iter().any(|r| r.exception);
        competing_witnesses(evidence, &key.to_string(), exception, remaining)
    }
}
