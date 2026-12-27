//! IEC 60870-5-104 rules for the transaction correlator ([`crate::transaction`]).
//!
//! Only wire-unambiguous request/confirmation pairs enter correlation:
//! - U-format activation ↔ confirmation (`STARTDT`, `STOPDT`, `TESTFR`)
//! - I-format `COT=6` (activation) ↔ `COT=7` (activation_confirm) or `COT=44..=47`
//!   (negative/unknown reply), keyed by `(common_address, type_id, originator, first_ioa)`
//! - I-format `COT=8` (deactivation) ↔ `COT=9` (deactivation_confirm) or `COT=44..=47`,
//!   keyed identically.
//!
//! A refusal (`COT=44..=47`) has everything of the refused message but its cause. So where
//! a connection also has a deactivation or a message of another cause that it can belong
//! to, all of them share one key ([`Iec104Pairing::over`]).
//!
//! Monitoring reports (`COT=1..4, 11..12, 20..41`), `COT=10` (`activation_termination`),
//! and S-format acknowledgements are never forced into synthetic pairs; they
//! carry the key `none`. U-format frames carry no identifier, and a command to
//! one object always has the same, so repeated exchanges are told apart by the
//! order of their messages. A confirmation repeats what the command says of its
//! objects, so one that says something else is not of that command. A request to
//! the common address 65535 goes to every station, and each confirms it with its
//! own address. Transport loss blocks pairing of all that comes after it, because
//! TCP APCI framing carries no link CRC.
use super::{AsduHeader, Control, Iec104Message};
use crate::transaction::{
    Admission, Admitted, Budget, Competes, Context, Evidence, Input, Pairing, Place, Side, Single,
};
use crate::Result;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum CommandKind {
    Activation,
    Deactivation,
    /// Any request to an object, where the capture has a refusal that can be to several.
    Any,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key {
    /// A message outside pairing: it has no correlation identifier.
    None,
    /// U-format pair: 0 = STARTDT, 1 = STOPDT, 2 = TESTFR. Both stations can ask for the
    /// last, so a confirmation belongs to the `asker` on the other side.
    UFrame { pair: u8, asker: usize },
    /// I-format command activation/deactivation pair. Both stations can have the same objects.
    AsduCommand {
        asker: usize,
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
            Self::UFrame { pair, .. } => write!(f, "u:{pair}"),
            Self::AsduCommand {
                common_address,
                type_id,
                originator,
                first_ioa,
                kind,
                ..
            } => {
                let tag = match kind {
                    CommandKind::Activation => "act",
                    CommandKind::Deactivation => "deact",
                    CommandKind::Any => "any",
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

impl Iec104Message {
    pub fn place(&self) -> Option<Place> {
        Place::of(self.raw(), self.stream_offset())
    }
}

/// What a confirmation repeats of its command.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PairSummary {
    /// What a command asks for, and what a confirmation confirms. A refusal does not say.
    pub kind: Option<CommandKind>,
    pub test: bool,
    /// The number of objects, and their addresses, values and qualifiers. `None` for a
    /// type whose confirmation has another content, and for a U-format message.
    pub objects: Option<Vec<u8>>,
}

/// The object of a request: the flow, who asked, the type, the originator and the address. The
/// station is left out, because a refusal can answer a request to all of them.
type Object = (usize, usize, u8, u8, Option<u32>);

/// The IEC 104 transaction pairing rules.
#[derive(Clone, Debug, Default)]
pub struct Iec104Pairing {
    /// Objects with a refusal that is perhaps not of an activation.
    unclear: BTreeSet<Object>,
}
impl Iec104Pairing {
    /// The rules for these messages.
    pub fn over<R>(inputs: &[Input<'_, Self, R>]) -> Self {
        let objects = |wanted: fn(u8) -> bool, of: fn(&Iec104Message, &Context) -> _| {
            inputs.iter().filter_map(move |input| {
                input.message.asdu().filter(|asdu| wanted(asdu.cause))?;
                of(input.message, &input.context)
            })
        };
        let refused: BTreeSet<_> = objects(refuses, asked).collect();
        let others = objects(|cause| cause != 6, sent);
        Self {
            unclear: others.filter(|object| refused.contains(object)).collect(),
        }
    }
    /// The key of the requests that a refusal of this message can also be to.
    fn refused_with(&self, message: &Iec104Message, context: &Context) -> Option<Key> {
        sent(message, context).filter(|object| self.unclear.contains(object))?;
        Some(command(
            &message.asdu()?,
            context.direction,
            CommandKind::Any,
        ))
    }
}

/// The object of a message that the other side can refuse, whatever its cause is.
fn sent(message: &Iec104Message, context: &Context) -> Option<Object> {
    let asdu = message.asdu()?;
    let (kind, originator) = (asdu.type_id, asdu.originator);
    let asker = context.direction;
    Some((context.flow, asker, kind, originator, asdu.first_ioa))
}

/// The object of the request that a message answers.
fn asked(message: &Iec104Message, context: &Context) -> Option<Object> {
    message.asdu().filter(|asdu| answers(asdu.cause))?;
    let (flow, asker, kind, originator, object) = sent(message, context)?;
    let asker = 1usize.checked_sub(asker)?;
    Some((flow, asker, kind, originator, object))
}

/// Whether a message with this cause says that the type, cause, station or object of another
/// one is not known.
fn refuses(cause: u8) -> bool {
    matches!(cause, 44..=47)
}

/// Whether a message with this cause is a reaction to a command.
fn answers(cause: u8) -> bool {
    matches!(cause, 7 | 9 | 10) || refuses(cause)
}

/// The canonical correlation key string for `message` (matching [`Key`]'s `Display` format).
pub fn key_string(message: &Iec104Message) -> String {
    match classify(message, 0, false) {
        Some((key, _, _)) => key.to_string(),
        None => Key::None.to_string(),
    }
}

/// The common address that stands for every station.
pub(crate) const EVERY_STATION: u16 = 0xffff;

/// The content of a message that its confirmation repeats. That to a clock synchronization has
/// the time of the station, and that to a delay acquisition the time it took.
fn repeated(message: &Iec104Message) -> Option<Vec<u8>> {
    let asdu = message.asdu().filter(|a| !matches!(a.type_id, 103 | 106))?;
    let objects = message.raw().data().get(12..)?;
    let count = asdu.object_count | (u8::from(asdu.sequential) << 7);
    Some([&[count], objects].concat())
}

/// What a confirmation repeats of its command, in bytes. The [`CommandKind`] is not among it.
pub(crate) fn form(message: &Iec104Message) -> Vec<u8> {
    let test = message.asdu().is_some_and(|asdu| asdu.test);
    let objects = repeated(message);
    let head = [u8::from(test), u8::from(objects.is_some())];
    [&head[..], &objects.unwrap_or_default()].concat()
}

fn command(asdu: &AsduHeader, asker: usize, kind: CommandKind) -> Key {
    Key::AsduCommand {
        asker,
        common_address: asdu.common_address,
        type_id: asdu.type_id,
        originator: asdu.originator,
        first_ioa: asdu.first_ioa,
        kind,
    }
}

/// `unclear` if a refusal of the object of the request can be of several kinds of requests.
fn classify(
    message: &Iec104Message,
    direction: usize,
    unclear: bool,
) -> Option<(Key, Side, PairSummary)> {
    let asker = |side| match side {
        Side::Request => direction,
        Side::Response => 1usize.wrapping_sub(direction),
    };
    match message.control() {
        Control::U { function } => {
            let (pair, side) = match function {
                0x07 => (0, Side::Request),
                0x0b => (0, Side::Response),
                0x13 => (1, Side::Request),
                0x23 => (1, Side::Response),
                0x43 => (2, Side::Request),
                0x83 => (2, Side::Response),
                _ => return None,
            };
            let asker = asker(side);
            let summary = PairSummary::default();
            Some((Key::UFrame { pair, asker }, side, summary))
        }
        Control::S { .. } => None,
        Control::I { .. } => {
            let asdu = message.asdu()?;
            let (kind, side) = match asdu.cause {
                6 => (Some(CommandKind::Activation), Side::Request),
                7 => (Some(CommandKind::Activation), Side::Response),
                8 => (Some(CommandKind::Deactivation), Side::Request),
                9 => (Some(CommandKind::Deactivation), Side::Response),
                cause if refuses(cause) => (None, Side::Response),
                _ => return None,
            };
            let known = kind.unwrap_or(CommandKind::Activation);
            let wanted = if unclear { CommandKind::Any } else { known };
            Some((
                command(&asdu, asker(side), wanted),
                side,
                PairSummary {
                    kind,
                    test: asdu.test,
                    objects: repeated(message),
                },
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
        let object = asked(message, context).or_else(|| sent(message, context));
        let unclear = object.is_some_and(|object| self.unclear.contains(&object));
        let Some((key, side, summary)) = classify(message, context.direction, unclear) else {
            if let Some(key) = self.refused_with(message, context) {
                return Ok(Admission {
                    key,
                    // Its role is the same whatever else the capture has.
                    side: None,
                    admitted: Err(Single::UnsupportedFunctionOrRole),
                    capture: message.raw().capture_scope(),
                    competes: Competes::With(Side::Request),
                });
            }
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
                competes: Competes::No,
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
                    boundary_verified: message.boundary_verified() && !message.contested,
                })
            }
        } else {
            Err(Single::CaptureScopeInvalid)
        };
        // An incomplete command still names its key: it competes with that
        // key's group, so a confirmation is not paired past it or reported
        // as having no request.
        let competes = if capture.is_none() || !message.complete() {
            Competes::With(side)
        } else {
            Competes::No
        };
        Ok(Admission {
            key,
            side: Some(side),
            admitted,
            capture,
            competes,
        })
    }

    fn also_asks(&self, message: &&Iec104Message, context: &Context) -> Option<Key> {
        asked(message, context)?;
        self.refused_with(message, context)
    }

    fn compatible(&self, request: &PairSummary, response: &PairSummary) -> bool {
        let kind = response.kind.is_none() || request.kind == response.kind;
        kind && request.test == response.test && request.objects == response.objects
    }

    fn reuse_is_ambiguous(&self) -> bool {
        true
    }

    fn place(&self, message: &&Iec104Message) -> Option<Place> {
        message.place()
    }

    fn to_every_station(&self, key: &Key) -> Option<Key> {
        let mut key = *key;
        let Key::AsduCommand { common_address, .. } = &mut key else {
            return None;
        };
        *common_address = EVERY_STATION;
        Some(key)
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
