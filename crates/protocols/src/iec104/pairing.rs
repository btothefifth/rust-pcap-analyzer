//! IEC 60870-5-104 rules for the transaction correlator ([`crate::transaction`]).
//!
//! Only wire-unambiguous request/confirmation pairs enter correlation:
//! - U-format activation ↔ confirmation (`STARTDT`, `STOPDT`, `TESTFR`)
//! - I-format `COT=6` (activation) ↔ `COT=7` (activation_confirm) or `COT=44..=47`
//!   (negative/unknown reply), keyed by `(common_address, type_id, originator, first_ioa)`
//! - I-format `COT=8` (deactivation) ↔ `COT=9` (deactivation_confirm), keyed
//!   identically.
//!
//! Monitoring reports (`COT=1..4, 11..12, 20..41`), `COT=10` (`activation_termination`),
//! and S-format acknowledgements are never forced into synthetic pairs; they
//! carry the key `none`. U-format frames carry no identifier, so a flow with
//! more than one exchange of the same function is `identifier_reuse`.
//! Transport loss blocks pairing because TCP APCI framing carries no link CRC.
use super::{Control, Iec104Message};
use crate::transaction::{Admission, Admitted, Budget, Context, Evidence, Pairing, Side, Single};
use crate::Result;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum CommandKind {
    Activation,
    Deactivation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key {
    /// A message outside pairing: it has no correlation identifier.
    None,
    /// U-format pair: 0 = STARTDT, 1 = STOPDT, 2 = TESTFR.
    UFrame { pair: u8 },
    /// I-format command activation/deactivation pair.
    AsduCommand {
        common_address: u16,
        type_id: u8,
        originator: u8,
        first_ioa: Option<u32>,
        kind: CommandKind,
    },
}

impl std::fmt::Display for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::None => f.write_str("none"),
            Self::UFrame { pair } => write!(f, "u:{pair}"),
            Self::AsduCommand {
                common_address,
                type_id,
                originator,
                first_ioa,
                kind,
            } => {
                let tag = match kind {
                    CommandKind::Activation => "act",
                    CommandKind::Deactivation => "deact",
                };
                match first_ioa {
                    Some(ioa) => {
                        write!(
                            f,
                            "asdu:{common_address}:{type_id}:{originator}:{ioa}:{tag}"
                        )
                    }
                    None => write!(f, "asdu:{common_address}:{type_id}:{originator}:none:{tag}"),
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PairSummary {
    pub test: bool,
}

/// The IEC 104 transaction pairing rules.
#[derive(Clone, Copy, Debug, Default)]
pub struct Iec104Pairing;

/// The canonical correlation key string for `message` (matching [`Key`]'s `Display` format).
pub fn key_string(message: &Iec104Message) -> String {
    match classify(message) {
        Some((key, _, _)) => key.to_string(),
        None => Key::None.to_string(),
    }
}

fn classify(message: &Iec104Message) -> Option<(Key, Side, PairSummary)> {
    match message.control() {
        Control::U { function } => match function {
            0x07 => Some((
                Key::UFrame { pair: 0 },
                Side::Request,
                PairSummary { test: false },
            )),
            0x0b => Some((
                Key::UFrame { pair: 0 },
                Side::Response,
                PairSummary { test: false },
            )),
            0x13 => Some((
                Key::UFrame { pair: 1 },
                Side::Request,
                PairSummary { test: false },
            )),
            0x23 => Some((
                Key::UFrame { pair: 1 },
                Side::Response,
                PairSummary { test: false },
            )),
            0x43 => Some((
                Key::UFrame { pair: 2 },
                Side::Request,
                PairSummary { test: false },
            )),
            0x83 => Some((
                Key::UFrame { pair: 2 },
                Side::Response,
                PairSummary { test: false },
            )),
            _ => None,
        },
        Control::S { .. } => None,
        Control::I { .. } => {
            let asdu = message.asdu()?;
            let (kind, side) = match asdu.cause {
                6 => (CommandKind::Activation, Side::Request),
                7 | 44..=47 => (CommandKind::Activation, Side::Response),
                8 => (CommandKind::Deactivation, Side::Request),
                9 => (CommandKind::Deactivation, Side::Response),
                _ => return None,
            };
            Some((
                Key::AsduCommand {
                    common_address: asdu.common_address,
                    type_id: asdu.type_id,
                    originator: asdu.originator,
                    first_ioa: asdu.first_ioa,
                    kind,
                },
                side,
                PairSummary { test: asdu.test },
            ))
        }
    }
}

impl Pairing for Iec104Pairing {
    type Message<'m> = &'m Iec104Message;
    type Key = Key;
    type Summary = PairSummary;

    fn admit(
        &self,
        message: &&Iec104Message,
        context: &Context,
        budget: &mut Budget<'_>,
    ) -> Result<Admission<Key, PairSummary>> {
        budget.charge(
            message.raw().spans().len().saturating_add(1),
            "transaction_capture_scope_work",
        )?;
        let Some((key, side, summary)) = classify(message) else {
            let reason = match (message.class(), message.asdu().map(|asdu| asdu.cause)) {
                (super::MessageClass::Monitoring, Some(20..=41)) => {
                    Single::Uncorrelated("interrogation_reply_not_correlated")
                }
                (super::MessageClass::Monitoring, _) => Single::Unsolicited,
                (super::MessageClass::Supervisory, Some(10)) => {
                    Single::Uncorrelated("activation_termination_not_correlated")
                }
                (super::MessageClass::Supervisory, _) => {
                    Single::Uncorrelated("sequence_acknowledgement_not_correlated")
                }
                _ => Single::UnsupportedFunctionOrRole,
            };
            return Ok(Admission {
                key: Key::None,
                side: match message.class() {
                    super::MessageClass::Monitoring | super::MessageClass::Supervisory => {
                        Some(Side::Response)
                    }
                    _ => None,
                },
                admitted: Err(reason),
                capture: message.raw().capture_scope(),
                counterpart: false,
            });
        };
        let capture = message.raw().capture_scope();
        let admitted = if !message.complete() {
            // An ASDU that does not decode completely could carry a different
            // command than its header suggests.
            match message.asdu() {
                Some(asdu) if super::semantic::asdu_shape(asdu.type_id).is_none() => {
                    Err(Single::UnpairableShapeOrRole)
                }
                _ => Err(Single::MessageIncomplete),
            }
        } else if let Some(capture) = capture {
            if context.direction > 1 {
                Err(Single::UnpairableShapeOrRole)
            } else {
                Ok(Admitted {
                    capture,
                    summary,
                    boundary_verified: message.boundary_verified(),
                })
            }
        } else {
            Err(Single::CaptureScopeInvalid)
        };
        // An incomplete command still names its key: it competes with that
        // key's group, so a confirmation is not paired past it or reported
        // as having no request.
        let counterpart = capture.is_none() || !message.complete();
        Ok(Admission {
            key,
            side: Some(side),
            admitted,
            capture,
            counterpart,
        })
    }

    fn compatible(&self, request: &PairSummary, response: &PairSummary) -> bool {
        request.test == response.test
    }

    fn reuse_is_ambiguous(&self) -> bool {
        true
    }

    fn loss_blocks_pairing(&self) -> bool {
        true
    }

    fn competing<W: Copy>(
        &self,
        evidence: &Evidence<W>,
        _key: &Key,
        _requests: usize,
        _responses: &[&PairSummary],
        remaining: &mut usize,
    ) -> Result<Vec<W>> {
        // Unfinished/blanket competitors on the flow block every IEC 104 group
        // on that flow because a truncated APDU could have carried any key.
        let items = evidence.get("");
        *remaining = remaining
            .checked_sub(items.len())
            .ok_or_else(|| pcap_evidence_core::Error::limit("iec104_competing_references"))?;
        Ok(items.to_vec())
    }
}
