//! DNP3 rules for the transaction correlator ([`crate::transaction`]).
//!
//! A complete request or solicited response pairs when its link frames verify
//! one capture direction ([`super::workflow::message_direction`]); the key is
//! controller, outstation and first application sequence. Confirmations are
//! correlated separately ([`super::confirm`]); unsolicited responses, requests
//! whose function suppresses a response and other classes are single-message
//! transactions. There are only 16 sequence numbers, so every longer connection
//! repeats them; exchanges with one number are told apart by the order of their
//! messages. Link frames delimit themselves and carry CRCs, so transport
//! loss on the flow does not keep complete messages out of pairing. A transport
//! fragment dropped before its final segment competes with a group of its key
//! that it could complete.
use super::{ApplicationMessage, Dnp3Result, FunctionCode, MessageClass};
use crate::transaction::{
    Admission, Admitted, Budget, Competes, Context, Evidence, Pairing, Place, Side, Single,
};
use crate::{Error, ErrorCode, Result};

/// One application message of a decode.
#[derive(Clone, Copy, Debug)]
pub struct MessageAt<'a> {
    pub result: &'a Dnp3Result,
    /// Index in [`Dnp3Result::messages`].
    pub index: usize,
}
impl<'a> MessageAt<'a> {
    /// Where the link frames that carry the message lie in their stream.
    pub fn place(&self) -> Option<Place> {
        Place::around(self.frames())
    }
    /// Where each of these link frames lies, or `None` for one without a place.
    pub fn frames(self) -> impl Iterator<Item = Option<Place>> + 'a {
        let Self { result, index } = self;
        let message = result.messages().get(index);
        let fragments = message.into_iter().flat_map(|message| message.fragments());
        let frames = fragments.filter_map(|&i| result.fragments().get(i));
        frames.flat_map(|f| f.frames()).map(|&i| {
            let frame = result.frames().get(i)?;
            Place::of(frame.raw(), frame.stream_offset())
        })
    }
}

/// Transaction identity: controller and outstation addresses and the first
/// application sequence number.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Key {
    pub controller: u16,
    pub outstation: u16,
    pub sequence: u8,
}

/// Whether the controller sent the message to ask for something. The codes of the answers have the
/// highest bit.
fn asks(message: &ApplicationMessage) -> bool {
    match message.class() {
        MessageClass::Request => true,
        MessageClass::Unknown => message.function() < 0x80,
        _ => false,
    }
}

impl Key {
    pub(crate) fn of(message: &ApplicationMessage) -> Self {
        let (controller, outstation) = if asks(message) {
            (message.source(), message.destination())
        } else {
            (message.destination(), message.source())
        };
        Self {
            controller,
            outstation,
            sequence: message.first_sequence(),
        }
    }
}
impl std::fmt::Display for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.controller, self.outstation, self.sequence
        )
    }
}

/// The DNP3 rules.
#[derive(Clone, Copy, Debug, Default)]
pub struct Dnp3Pairing;

impl Pairing for Dnp3Pairing {
    type Message<'m> = MessageAt<'m>;
    type Key = Key;
    type Summary = ();

    fn admit(
        &self,
        at: &MessageAt<'_>,
        context: &Context,
        budget: &mut Budget<'_>,
    ) -> Result<Admission<Key, ()>> {
        let message = at.result.messages().get(at.index).ok_or_else(|| {
            Error::new(
                ErrorCode::Invariant,
                0,
                "dnp3_pairing_witness_mismatch",
                "message index outside the decode",
            )
        })?;
        let class = message.class();
        let authenticates = matches!(
            FunctionCode::from_wire(message.function()),
            FunctionCode::AuthRequest | FunctionCode::AuthRequestNoAck
        );
        let key = Key::of(message);
        let side = match class {
            MessageClass::Request => Some(Side::Request),
            MessageClass::Response | MessageClass::Unsolicited | MessageClass::Confirm => {
                Some(Side::Response)
            }
            // A function outside the request/response model has no role.
            MessageClass::Unknown => None,
        };
        let verified = if message.complete() && context.direction <= 1 {
            let limits = budget.limits();
            super::workflow::message_direction(at.result, at.index, limits, budget.work())
        } else {
            Err(Error::new(
                ErrorCode::Truncated,
                0,
                "dnp3_pairing_incomplete_or_direction_unknown",
                "not pairable",
            ))
        };
        if verified
            .as_ref()
            .is_err_and(|e| e.code == ErrorCode::LimitExceeded)
        {
            return Err(Error::limit("dnp3_correlation_work"));
        }
        let no_response = class == MessageClass::Request
            && FunctionCode::from_wire(message.function()).suppresses_response();
        let admitted = if !message.complete() {
            Err(Single::Incomplete)
        } else if class == MessageClass::Unknown {
            Err(Single::UnsupportedFunctionOrRole)
        } else if let Err(error) = verified {
            Err(Single::Unverified(error.field))
        } else if no_response {
            Err(Single::NoResponseExpected)
        } else {
            match class {
                MessageClass::Request | MessageClass::Response => Ok(Admitted {
                    // The verifier established one nonempty capture.
                    capture: message.packets()[0].capture,
                    summary: (),
                    boundary_verified: context.boundary_verified && !at.result.contested(at.index),
                }),
                MessageClass::Unsolicited => Err(Single::Unsolicited),
                MessageClass::Confirm => Err(Single::Confirmation),
                MessageClass::Unknown => Err(Single::UnsupportedFunctionOrRole),
            }
        };
        // The capture its packets share, when they share one.
        let packets = message.packets();
        budget.charge(
            packets.len().saturating_add(1),
            "transaction_capture_scope_work",
        )?;
        let capture = packets
            .first()
            .map(|first| first.capture)
            .filter(|capture| packets.iter().all(|p| p.capture == *capture));
        Ok(Admission {
            key,
            side,
            admitted,
            capture,
            competes: match class {
                MessageClass::Request => Competes::With(Side::Request),
                MessageClass::Response => Competes::With(Side::Response),
                // An unsolicited response or a confirmation has its own sequence
                // space; even incomplete it answers no request of this key.
                MessageClass::Unsolicited | MessageClass::Confirm => Competes::No,
                // A station also answers a request that it does not know. But one to
                // prove who asks comes in the middle of another exchange.
                MessageClass::Unknown if authenticates => Competes::WithoutPartner(Side::Request),
                MessageClass::Unknown if asks(message) => Competes::With(Side::Request),
                MessageClass::Unknown => Competes::WithoutPartner(Side::Response),
            },
        })
    }

    fn compatible(&self, _request: &(), _response: &()) -> bool {
        true
    }

    /// There are only 16 sequence numbers, so every connection uses them again.
    fn place(&self, at: &MessageAt<'_>) -> Option<Place> {
        at.place()
    }

    /// Unfinished transport fragments ([`super::UnfinishedFragment`]) that
    /// could be a missing member of the group of `key`: a request when the
    /// group has a response, a response when it has a request, and one whose
    /// role is unknown (under its sequence, or any sequence when that is
    /// unknown too).
    fn competing<W: Copy>(
        &self,
        evidence: &Evidence<W>,
        key: &Key,
        requests: usize,
        responses: &[&()],
        remaining: &mut usize,
    ) -> Result<Vec<W>> {
        use super::transport::{unfinished_prefix, Side as Role};
        let (c, o, s) = (key.controller, key.outstation, Some(key.sequence));
        let mut prefixes = vec![
            unfinished_prefix(c, o, s, Role::Unknown),
            unfinished_prefix(c, o, None, Role::Unknown),
        ];
        if requests > 0 {
            prefixes.push(unfinished_prefix(c, o, s, Role::Response));
        }
        if !responses.is_empty() {
            prefixes.push(unfinished_prefix(c, o, s, Role::Request));
        }
        let mut witnesses = Vec::new();
        for prefix in prefixes {
            let items = evidence.get(&prefix);
            *remaining = remaining
                .checked_sub(items.len())
                .ok_or_else(|| Error::limit("dnp3_competing_references"))?;
            witnesses.extend_from_slice(items);
        }
        Ok(witnesses)
    }
}
