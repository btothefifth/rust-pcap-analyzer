//! What a search shows of a result: `transaction_rows.build` in another language. The two
//! share nothing, and the tests compare them.
use super::{
    canonical, points,
    tree::{origin, Origin, Tree},
    Base,
};
use crate::{bad, hash, name, MAX_OUTPUT};
use pcap_evidence_core::{json::Json as J, Error, Result};
use pcap_evidence_export::replay_input::Input;
use pcap_evidence_protocols::transaction::{Association, Verdict};
use std::collections::{BTreeMap, HashMap};

/// What a row is called, and what its identifier is made of. That is the name of what was seen,
/// so it stays when the row says more or says it in other words.
#[derive(Clone, Copy)]
pub(super) struct Kind {
    pub schema: &'static str,
    pub name: &'static str,
}

const ROW: Kind = Kind {
    schema: "pcap-evidence.transaction-row.v2",
    name: "pcap-evidence.transaction-row.v1",
};
const EXCHANGE: Kind = Kind {
    schema: "pcap-evidence.modbus-exchange.v2",
    name: "pcap-evidence.modbus-exchange.v1",
};

/// The field with one entry for each item that a message carries.
fn items(asking: bool, function: i64) -> Option<&'static str> {
    Some(match (asking, function) {
        (true, 5) => "coil_value",
        (true, 6) => "wire_value",
        (true, 15) => "value",
        (true, 16 | 23) | (false, 3 | 4 | 23) => "register_u16",
        _ => return None,
    })
}

fn space(function: i64) -> Option<&'static str> {
    Some(match function {
        1 | 5 | 15 => "coil",
        2 => "discrete_input",
        4 => "input_register",
        3 | 6 | 16 | 22 | 23 => "holding_register",
        _ => return None,
    })
}

type Names = (&'static str, Option<&'static str>);

fn reads(function: i64) -> Option<Names> {
    match function {
        1..=4 => Some(("starting_address_zero_based", Some("quantity"))),
        23 => Some(("read_start_zero_based", Some("read_quantity"))),
        _ => None,
    }
}

fn writes(function: i64) -> Option<Names> {
    match function {
        5 | 6 | 22 => Some(("address_zero_based", None)),
        15 | 16 => Some(("starting_address_zero_based", Some("quantity"))),
        23 => Some(("write_start_zero_based", Some("write_quantity"))),
        _ => None,
    }
}

pub(super) fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or_else(|| bad("rows"))
}

pub(super) fn optional(value: Option<&J>) -> J {
    value.cloned().unwrap_or(J::Null)
}

/// Whether this part has the rows of a message, and not one of the parts next to it.
pub(super) fn reported(bundle: &J, side: &str, message: usize) -> Result<bool> {
    let all = bundle.get("reported").and_then(|r| r.get(side));
    all.map_or(Ok(true), |all| Ok(all.list()?.contains(&J::int(message))))
}

/// How a connection ended, as `tcp::ending` says it, or a planner about the packets after a part.
const ENDS: [&str; 2] = ["closed", "reset"];
const AFTER_LOSS: &str = "reset_after_loss";
/// What each message has before its content.
const HEADER: [&str; 5] = [
    "transaction_id",
    "protocol_id",
    "length",
    "unit_id",
    "function",
];

/// What follows the packets of a flow.
enum After {
    /// The replay has all of the connection, and shows these ends of its flows.
    Whole(HashMap<String, String>),
    /// What the planner says about the packets after a part, if it knows.
    Part(Option<Vec<String>>),
}

/// What is known about a request beyond the messages of its flow: how its connection ended, and
/// what the packets say that a part of it does not show.
pub(super) struct Beside {
    begins: bool,
    /// The identifiers of the requests that wait at the start of the part, and the first item and
    /// the number of items that some of them read.
    open: Option<HashMap<String, Option<[i64; 2]>>>,
    after: After,
}

impl Beside {
    fn new(input: &Input, replay: &J) -> Result<Self> {
        let split = |text: &str| text.split(',').map(str::to_owned).collect::<Vec<_>>();
        let Some(part) = &input.part else {
            let mut ends = HashMap::new();
            for row in replay.at("connection_ends")?.list()? {
                let (flow, end) = (row.at("flow")?.text()?, row.at("end")?.text()?);
                require(end == AFTER_LOSS || ENDS.contains(&end))?;
                require(ends.insert(flow.to_owned(), end.to_owned()).is_none())?;
            }
            return Ok(Self {
                begins: true,
                open: None,
                after: After::Whole(ends),
            });
        };
        Ok(Self {
            begins: part.first == *part.owned.start(),
            // The name of the protocol and two sequence numbers come first. None is an identifier.
            open: match &part.declared {
                Some(all) => Some(split(all).into_iter().map(waiting).collect::<Result<_>>()?),
                None => None,
            },
            after: After::Part(part.later.as_ref().map(|all| split(all))),
        })
    }

    /// What became of the request without a reply whose first byte has this sequence number. Only
    /// the end of the connection says that no reply comes any more.
    pub(super) fn reply_to(&self, flow: &J, sequence: u32) -> Result<&'static str> {
        let ended = match &self.after {
            After::Whole(ends) => match ends.get(flow.text()?).map(String::as_str) {
                Some(AFTER_LOSS) => return Ok("unresolved"),
                end => end.is_some(),
            },
            After::Part(None) => return Ok("unresolved"),
            After::Part(Some(later)) => {
                let own = sequence.to_string();
                if later.contains(&format!("?{own}")) {
                    return Ok("unresolved");
                }
                if later.contains(&own) {
                    return Ok("answered_later");
                }
                later.first().is_some_and(|end| ENDS.contains(&&**end))
            }
        };
        Ok(if ended { "unanswered" } else { "open" })
    }

    /// Where the request is to which a response with one of these identifiers belongs.
    pub(super) fn request_of(&self, keys: &[String]) -> &'static str {
        if self.begins {
            return "no_request";
        }
        match &self.open {
            None => "unresolved",
            Some(open) if keys.iter().any(|key| open.contains_key(key)) => "asked_earlier",
            Some(_) => "no_request",
        }
    }

    fn request_of_message(&self, response: &Message<'_>) -> Result<&'static str> {
        Ok(self.request_of(&[response.key()?]))
    }

    /// What the request of a response reads if an earlier part has it and the planner says so.
    fn read_earlier(&self, pair: &Pair<'_>, response: &Message<'_>) -> Result<Option<[i64; 2]>> {
        let alone = pair.reason.text()? == "request_not_observed";
        let open = self.open.as_ref().filter(|_| alone && !self.begins);
        let key = response.key()?;
        Ok(open.and_then(|open| open.get(&key).copied().flatten()))
    }
}

/// `KEY` or, for a request of Modbus that reads something, `KEY:ITEM:COUNT`. Only these have five
/// numbers and no letter.
fn waiting(text: String) -> Result<(String, Option<[i64; 2]>)> {
    let fields: Vec<_> = text.split(':').collect();
    let [number, unit, function, item, count] = fields[..] else {
        return Ok((text, None));
    };
    if !text.starts_with(|c: char| c.is_ascii_digit()) {
        return Ok((text, None));
    }
    let decimal = |text: &str| text.parse().map_err(|_| bad("rows_start"));
    let read = [decimal(item)?, decimal(count)?];
    Ok((format!("{number}:{unit}:{function}"), Some(read)))
}

struct Message<'a> {
    asking: bool,
    event: &'a J,
    fields: BTreeMap<&'a str, Vec<&'a J>>,
    first: i64,
    /// The packet with the first byte, and where in it that is.
    place: [(&'static str, J); 3],
    sequence: u32,
    timestamp: &'a J,
    server: &'a J,
    client: &'a J,
    reported: bool,
    framing: &'static str,
}

impl<'a> Message<'a> {
    fn role(&self) -> &'static str {
        if self.asking {
            "request"
        } else {
            "response"
        }
    }
    fn field(&self, name: &str) -> Result<&'a J> {
        let found = self.fields.get(name).ok_or_else(|| bad("rows_field"))?;
        Ok(found[0])
    }
    fn value(&self, name: &str) -> Result<&'a J> {
        self.field(name)?.at("value")
    }
    fn first_value(&self, name: &str) -> Result<Option<&'a J>> {
        self.fields
            .get(name)
            .map(|all| all[0].at("value"))
            .transpose()
    }
    fn reference(&self) -> Result<&'a J> {
        self.field("transaction_id")?.at("reference")
    }

    /// Whether it says anything after its function. If not, nobody can read what does come there.
    fn is_readable(&self) -> bool {
        self.fields.keys().any(|name| !HEADER.contains(name))
    }

    /// The identifiers as the planner has them.
    fn key(&self) -> Result<String> {
        let field = |name| self.value(name)?.int();
        Ok(format!(
            "{}:{}:{}",
            field("transaction_id")?,
            field("unit_id")?,
            field("function")? & 0x7f
        ))
    }
}

/// A request with its response, or neither.
#[derive(Default)]
struct Matched<'a, 'm> {
    request: Option<&'m Message<'a>>,
    response: Option<&'m Message<'a>>,
}

pub(super) struct Pair<'a> {
    pub status: &'a J,
    pub reason: &'a J,
    reference: &'a J,
    association: &'static str,
}

impl<'a> Pair<'a> {
    fn new(bundle: &'a J) -> Result<Self> {
        let pair = bundle.at("pairing")?;
        let (status, reason) = (pair.at("status")?, pair.at("reason")?);
        // Whoever does not know a reason cannot say how sure the pair is.
        let paired = Association::of_reason(reason.text()?);
        let mut several = Verdict::AMBIGUOUS.into_iter();
        let several =
            several.any(|why| Verdict::Ambiguous(why).reason() == reason.text().unwrap_or(""));
        let association = match (status.text()?, paired) {
            ("paired", Some(association)) => association.as_str(),
            ("ambiguous", None) if several => "ambiguous",
            ("unpaired", None) if !several => "none",
            _ => return Err(bad("rows_reason")),
        };
        Ok(Self {
            status,
            reason,
            reference: pair.at("reference")?,
            association,
        })
    }

    /// Whether the reply can also belong to another request. Then it says nothing certain about
    /// this one.
    pub(super) fn is_candidate(&self) -> bool {
        self.association == Association::Candidate.as_str()
    }

    /// What became of the request, and what the reply says, whichever request that is to. A
    /// message that is itself a reply and refuses says so in any case.
    fn outcome(
        &self,
        asking: bool,
        flow: &J,
        request: Option<&Message<'_>>,
        response: Option<&Message<'_>>,
        beside: &Beside,
    ) -> Result<[(&'static str, J); 3]> {
        let code = match response {
            Some(message) => message.first_value("exception_code")?,
            None => None,
        };
        let outcome = if code.is_some() && !(asking && self.is_candidate()) {
            "exception"
        } else {
            match (self.status.text()?, self.reason.text()?) {
                ("paired", _) if self.is_candidate() => "candidate",
                ("paired", _) => "answered",
                ("ambiguous", _) => "ambiguous",
                (_, "captured_function_explicitly_suppresses_response") => "no_response_expected",
                (_, "response_not_observed") => {
                    let request = request.ok_or_else(|| bad("rows_request"))?;
                    beside.reply_to(flow, request.sequence)?
                }
                (_, "request_not_observed") => {
                    beside.request_of_message(response.ok_or_else(|| bad("rows_response"))?)?
                }
                _ => "unresolved",
            }
        };
        let reply = response.map(|message| match code {
            Some(_) => "exception",
            None if message.is_readable() => "accepted",
            None => "unclear",
        });
        Ok([
            ("outcome", outcome.into()),
            ("reply", reply.map_or(J::Null, J::from)),
            ("exception_code", optional(code)),
        ])
    }

    pub(super) fn json(&self) -> [(&'static str, J); 4] {
        [
            ("association", self.association.into()),
            ("pairing_status", self.status.clone()),
            ("pairing_reason", self.reason.clone()),
            ("pairing_reference", self.reference.clone()),
        ]
    }
}

pub(super) type Members = Vec<(&'static str, J)>;

fn times(
    request: Option<&Message<'_>>,
    response: Option<&Message<'_>>,
) -> Result<[(&'static str, J); 6]> {
    let time = |message: Option<&Message<'_>>| -> Result<[J; 3]> {
        let Some(message) = message else {
            return Ok([J::Null, J::Null, J::Null]);
        };
        let reference = message.reference()?.clone();
        Ok(match message.timestamp.known() {
            Some(t) => [t.at("unix_ns")?.clone(), t.at("raw")?.clone(), reference],
            None => [J::Null, J::Null, reference],
        })
    };
    let [asked, asked_clock, asked_reference] = time(request)?;
    let [told, told_clock, told_reference] = time(response)?;
    Ok([
        ("request_time_ns", asked),
        ("request_clock", asked_clock),
        ("response_time_ns", told),
        ("response_clock", told_clock),
        ("request_reference", asked_reference),
        ("response_reference", told_reference),
    ])
}

/// The same name for the same message or item, whatever part or program shows it.
pub(super) fn identity(
    kind: Kind,
    base: &Members,
    role: &str,
    place: &[(&'static str, J); 3],
    ordinal: Option<usize>,
) -> J {
    let mut seen = vec![
        ("schema", kind.name.into()),
        ("role", role.into()),
        ("ordinal", ordinal.map_or(J::Null, |n| J::Number(n as u64))),
    ];
    let same = |(k, _): &&(&str, J)| matches!(*k, "capture_point" | "epoch" | "session");
    seen.extend(base.iter().filter(same).cloned());
    seen.extend(place.iter().cloned());
    name(&hash(J::Object(seen).canonical().as_bytes())).into()
}

pub(super) struct Packets<'a>(HashMap<Origin, (i64, &'a J)>);

impl<'a> Packets<'a> {
    pub(super) fn at(&self, packet: &J) -> Result<(i64, &'a J)> {
        let found = self.0.get(&origin(packet)?);
        found.copied().ok_or_else(|| bad("rows_packet"))
    }
    pub(super) fn earliest<'p>(
        &self,
        packets: impl Iterator<Item = Result<&'p J>>,
    ) -> Result<(&'p J, i64)> {
        let mut found: Option<(&J, i64)> = None;
        for packet in packets {
            let packet = packet?;
            let at = self.at(packet)?.0;
            if found.is_none_or(|(_, first)| at < first) {
                found = Some((packet, at));
            }
        }
        found.ok_or_else(|| bad("rows_packets"))
    }
}

struct Projector<'a> {
    analysis: &'a J,
    packets: Packets<'a>,
    beside: Beside,
    remaining: usize,
}

/// What belongs to one bundle.
struct Transaction<'a> {
    bundle: &'a J,
    candidate: &'a J,
    refs: HashMap<&'a str, &'a J>,
    pair: Pair<'a>,
    base: Members,
}

pub(super) struct Projection {
    pub rows: Vec<J>,
    pub exchanges: Vec<J>,
    pub replied: Vec<J>,
    pub maps: Vec<J>,
    pub gaps: Vec<J>,
    pub undecoded: Vec<J>,
    pub points: Vec<J>,
    /// Why a search of the points is not complete.
    pub unread: Vec<J>,
    pub units: Vec<J>,
}

/// Values in the order in which their keys came first.
#[derive(Clone, Default)]
struct Kept(HashMap<String, usize>, Vec<J>);

impl Kept {
    fn put(&mut self, key: String, value: J) {
        match self.0.get(&key) {
            Some(&at) => self.1[at] = value,
            None => {
                self.0.insert(key, self.1.len());
                self.1.push(value);
            }
        }
    }
}

impl<'a> Projector<'a> {
    fn charge(&mut self, item: &J) -> Result<()> {
        let limit = || Error::limit("rows_bytes");
        let size = item.encoded_len_bounded(MAX_OUTPUT)? + 1;
        self.remaining = self.remaining.checked_sub(size).ok_or_else(limit)?;
        Ok(())
    }

    fn messages(&self, bundle: &'a J, candidate: &'a J) -> Result<Vec<Message<'a>>> {
        let mut groups: [Vec<BTreeMap<&str, Vec<&J>>>; 2] = Default::default();
        let mut order = vec![];
        for field in bundle.at("fields")?.list()? {
            let asking = match field.at("role")?.text()? {
                "request" => true,
                "response" => false,
                _ => continue,
            };
            let group = &mut groups[usize::from(!asking)];
            let name = field.at("name")?.text()?;
            if name == "transaction_id" {
                group.push(BTreeMap::new());
                if !order.contains(&asking) {
                    order.push(asking);
                }
            }
            let message = group.last_mut().ok_or_else(|| bad("rows_field"))?;
            message.entry(name).or_default().push(field);
        }
        let mut found = vec![];
        for asking in order {
            let side = if asking { "requests" } else { "responses" };
            let events = candidate.at(side)?.list()?;
            let all = std::mem::take(&mut groups[usize::from(!asking)]);
            require(events.len() == all.len())?;
            for (i, (fields, event)) in all.into_iter().zip(events).enumerate() {
                let reported = reported(bundle, side, i)?;
                found.push(self.message(bundle, asking, fields, event, reported)?);
            }
        }
        Ok(found)
    }

    fn message(
        &self,
        bundle: &J,
        asking: bool,
        fields: BTreeMap<&'a str, Vec<&'a J>>,
        event: &'a J,
        reported: bool,
    ) -> Result<Message<'a>> {
        let nth = |list: &'a J, n: &J| -> Result<&'a J> {
            let n = usize::try_from(n.int()?).map_err(|_| bad("rows_index"))?;
            list.list()?.get(n).ok_or_else(|| bad("rows_index"))
        };
        let app = nth(self.analysis.at("applications")?, event.at("application")?)?;
        let message = nth(app.at("data")?.at("messages")?, event.at("message")?)?;
        let flow = bundle.at("flow")?;
        require(app.at("flow")? == flow && app.at("protocol")?.text()? == "modbus")?;
        let field = |name: &str| -> Result<&'a J> {
            let found = fields.get(name).ok_or_else(|| bad("rows_field"))?;
            found[0].at("value")
        };
        require(message.at("transaction")? == field("transaction_id")?)?;
        require(message.at("unit")? == field("unit_id")?)?;
        let raw = message.at("raw")?;
        let (earliest, first) = self
            .packets
            .earliest(raw.at("packets")?.list()?.iter().map(Ok))?;
        let packet = self.packets.at(earliest)?.1;
        let mut begin = None;
        for span in raw.at("spans")?.list()? {
            if span.at("start")?.int()? == 0 {
                require(begin.replace(span).is_none())?;
            }
        }
        let begin = begin.ok_or_else(|| bad("rows_span"))?;
        let flow = nth(self.analysis.at("flows")?, flow)?;
        let stream = nth(flow.at("streams")?, app.at("direction")?)?;
        let sequence = stream
            .at("base_sequence")?
            .int()?
            .checked_add(message.at("stream_offset")?.int()?)
            .ok_or_else(|| bad("rows_sequence"))?
            .rem_euclid(1 << 32);
        let (to, from) = (packet.at("destination")?, packet.at("source")?);
        let (server, client) = if asking { (to, from) } else { (from, to) };
        Ok(Message {
            asking,
            event,
            fields,
            first,
            place: [
                ("member", begin.at("member")?.clone()),
                ("frame", begin.at("frame")?.clone()),
                ("offset", begin.at("packet_start")?.clone()),
            ],
            sequence: sequence as u32,
            timestamp: packet.at("metadata")?.at("timestamp")?,
            server,
            client,
            reported,
            framing: match message.at("boundary_verified")? {
                J::Bool(true) => "verified",
                _ => "candidate",
            },
        })
    }

    fn exchange(
        &self,
        of: &Transaction<'a>,
        message: &Message<'a>,
        matched: &Matched<'a, '_>,
    ) -> Result<J> {
        let asking = message.asking;
        let (request, response) = if asking {
            (Some(message), matched.response)
        } else {
            (matched.request, Some(message))
        };
        let function = message.value("function")?.int()? & 0x7f;
        let span = |names: Option<Names>| -> Result<J> {
            let (Some(request), Some((start, quantity))) = (request, names) else {
                return Ok(J::Null);
            };
            let Some(start) = request.first_value(start)? else {
                return Ok(J::Null);
            };
            let quantity = match quantity {
                Some(name) => optional(request.first_value(name)?),
                None => J::Number(1),
            };
            Ok(J::object([
                ("start", start.clone()),
                ("quantity", quantity),
            ]))
        };
        let operation = match (reads(function), writes(function)) {
            (Some(_), Some(_)) => "read_write",
            (Some(_), None) => "read",
            (None, Some(_)) => "write",
            (None, None) => "other",
        };
        let first = [request, response].into_iter().flatten().map(|m| m.first);
        let read = match self.beside.read_earlier(&of.pair, message)? {
            Some([start, quantity]) if !asking => {
                J::object([("start", number(start)?), ("quantity", number(quantity)?)])
            }
            _ => span(reads(function))?,
        };
        let mut row = of.common(message, EXCHANGE, None)?;
        row.extend([
            ("role", message.role().into()),
            ("source_function", number(function)?),
            ("operation", operation.into()),
            ("space", space(function).map_or(J::Null, J::from)),
            ("client", message.client.clone()),
            ("read", read),
            ("write", span(writes(function))?),
            ("first_frame", J::int(first.min().unwrap_or(0))),
        ]);
        let flow = of.bundle.at("flow")?;
        row.extend(
            of.pair
                .outcome(asking, flow, request, response, &self.beside)?,
        );
        row.extend(times(request, response)?);
        Ok(J::Object(row))
    }

    fn items(
        &self,
        of: &Transaction<'a>,
        message: &Message<'a>,
        matched: &Matched<'a, '_>,
        out: &mut Vec<J>,
    ) -> Result<()> {
        let function = message.value("function")?.int()?;
        let Some(name) = items(message.asking, function) else {
            return Ok(());
        };
        let (request, response) = if message.asking {
            (Some(message), matched.response)
        } else {
            (matched.request, Some(message))
        };
        let flow = of.bundle.at("flow")?;
        let outcome = of
            .pair
            .outcome(message.asking, flow, request, response, &self.beside)?;
        let times = times(request, response)?;
        let first = [request, response].into_iter().flatten().map(|m| m.first);
        let first = J::int(first.min().unwrap_or(0));
        let space = space(function).ok_or_else(|| bad("rows_function"))?;
        // A message that contradicts itself has a function and no values.
        let words = message.fields.get(name).map_or(&[][..], Vec::as_slice);
        let earlier = match message.asking {
            true => None,
            false => self.beside.read_earlier(&of.pair, message)?,
        };
        let earlier = earlier.filter(|[_, count]| usize::try_from(*count) == Ok(words.len()));
        for (ordinal, word) in words.iter().enumerate() {
            require(word.at("status")?.text()? == "observed")?;
            let value = match (space, word.at("value")?) {
                ("coil", J::Bool(on)) => u64::from(*on),
                ("coil", _) => return Err(bad("rows_value")),
                (_, J::Number(n)) => *n,
                _ => return Err(bad("rows_value")),
            };
            require(value <= 65535)?;
            let witnesses = word.at("witnesses")?.list()?.iter();
            let (span, _) = self
                .packets
                .earliest(witnesses.map(|id| of.reference(id)))?;
            let mut row = of.common(message, ROW, Some(ordinal))?;
            row.extend([
                ("ordinal", J::Number(ordinal as u64)),
                (
                    "operation",
                    if message.asking { "write" } else { "read" }.into(),
                ),
                ("source_function", number(function)?),
                ("first_frame", first.clone()),
                ("member", span.at("member")?.clone()),
                ("frame", span.at("frame")?.clone()),
                ("space", space.into()),
                ("value", J::Number(value)),
                ("value_reference", word.at("reference")?.clone()),
            ]);
            row.extend(match earlier {
                Some([first, _]) => {
                    let address = first + ordinal as i64;
                    require((0..=65535).contains(&address))?;
                    // No bundle has the request, so there is nothing to refer to.
                    place([
                        number(address)?,
                        "earlier_request".into(),
                        J::Null,
                        number(first)?,
                        J::Null,
                    ])
                }
                None => of.address(message.asking, word, function, ordinal, request, response)?,
            });
            row.extend(outcome.iter().cloned());
            row.extend(times.iter().cloned());
            out.push(J::Object(row));
        }
        Ok(())
    }

    /// Bytes that no message accounts for, and the times of the packets around them.
    fn region(&self, of: &Region<'a>, region: &J, extent: Option<(i64, i64)>) -> Result<J> {
        let mut times = vec![];
        let mut untimed = false;
        let mut add = |time: Option<i64>| match time {
            Some(time) => times.push(time),
            None => untimed = true,
        };
        let recipe = of.reference(region.at("reference")?)?;
        for id in recipe.at("inputs")?.list()? {
            let input = of.reference(id)?;
            if input.get("frame").is_some() {
                let packet = self.packets.at(input)?.1;
                let time = packet.at("metadata")?.at("timestamp")?.at("unix_ns")?;
                add(time.known().map(Tree::int).transpose()?);
            }
        }
        let reason = region.at("reason")?;
        if reason.text()? == "missing_capture_bytes" {
            let mut edges = vec![];
            for seen in of.bundle.at("observations")?.list()? {
                let direction = seen.at("direction")?.int()?;
                let start = seen.at("offset")?.int()?;
                let end = start + seen.at("length")?.int()?;
                edges.push([(direction, start), (direction, end)]);
            }
            let mut missing = vec![];
            for i in region.at("ranges")?.list()? {
                let i = usize::try_from(i.int()?).map_err(|_| bad("rows_index"))?;
                missing.push(*edges.get(i).ok_or_else(|| bad("rows_index"))?);
            }
            let follows = |at| edges.iter().any(|edge| edge[1] == at);
            let goes_on = |at| edges.iter().any(|edge| edge[0] == at);
            // Without a packet on one side the gap can last from the start of the connection
            // or to its end.
            if missing.iter().any(|edge| !follows(edge[0])) {
                add(extent.map(|(first, _)| first));
            }
            if missing.iter().any(|edge| !goes_on(edge[1])) {
                add(extent.map(|(_, last)| last));
            }
        }
        let known = |time: Option<&i64>| match time {
            Some(time) if !untimed => J::int(*time),
            _ => J::Null,
        };
        Ok(J::object([
            ("reason", reason.clone()),
            ("start_ns", known(times.iter().min())),
            ("end_ns", known(times.iter().max())),
        ]))
    }
}

fn number(value: i64) -> Result<J> {
    u64::try_from(value)
        .map(J::Number)
        .map_err(|_| bad("rows_number"))
}

struct Region<'a> {
    bundle: &'a J,
    refs: HashMap<&'a str, &'a J>,
}

impl<'a> Region<'a> {
    fn reference(&self, id: &J) -> Result<&'a J> {
        let found = self.refs.get(id.text()?);
        found.copied().ok_or_else(|| bad("rows_reference"))
    }
}

impl<'a> Transaction<'a> {
    fn reference(&self, id: &J) -> Result<&'a J> {
        let found = self.refs.get(id.text()?);
        found.copied().ok_or_else(|| bad("rows_reference"))
    }

    /// The members that an exchange and a value have in common.
    fn common(&self, message: &Message<'a>, kind: Kind, ordinal: Option<usize>) -> Result<Members> {
        let mut row = Vec::with_capacity(48);
        row.push(("schema", kind.schema.into()));
        row.extend(self.base.iter().cloned());
        row.extend([
            ("flow", number(self.bundle.at("flow")?.int()?)?),
            (
                "transaction",
                number(self.bundle.at("transaction")?.int()?)?,
            ),
            ("message", message.event.clone()),
            (
                "id",
                identity(kind, &self.base, message.role(), &message.place, ordinal),
            ),
            ("transaction_id", message.value("transaction_id")?.clone()),
            ("server", message.server.clone()),
            ("unit_id", message.value("unit_id")?.clone()),
            ("framing", message.framing.into()),
            (
                "unit_reference",
                message.field("unit_id")?.at("reference")?.clone(),
            ),
            (
                "function_reference",
                message.field("function")?.at("reference")?.clone(),
            ),
            ("bundle_sha256", self.bundle.at("bundle_sha256")?.clone()),
        ]);
        row.extend(self.pair.json());
        Ok(row)
    }

    /// A response cannot borrow the address of a request without the verdict on its read.
    fn address(
        &self,
        writing: bool,
        word: &J,
        function: i64,
        ordinal: usize,
        request: Option<&Message<'a>>,
        response: Option<&Message<'a>>,
    ) -> Result<[(&'static str, J); 5]> {
        let ordinal = ordinal as i64;
        let mapping = self.candidate.get("read_mapping").and_then(Tree::known);
        let derived = word.at("address_reference")?;
        if !writing {
            let (Some(request), Some(mapping), Some(_)) = (request, mapping, derived.known())
            else {
                return Ok(place([J::Null, J::Null, J::Null, J::Null, J::Null]));
            };
            let response = response.ok_or_else(|| bad("rows_response"))?;
            require(
                mapping.at("request")? == request.event
                    && mapping.at("response")? == response.event,
            )?;
            let rule = mapping.at("address_rule")?.text()?;
            require(rule == "starting_address_plus_zero_based_value_index")?;
            require(ordinal < mapping.at("quantity")?.int()?)?;
        }
        let name = match function {
            23 if writing => "write_start_zero_based",
            23 => "read_start_zero_based",
            5 | 6 => "address_zero_based",
            _ => "starting_address_zero_based",
        };
        let request = request.ok_or_else(|| bad("rows_request"))?;
        let start = request.fields.get(name).ok_or_else(|| bad("rows_field"))?;
        let [start] = start.as_slice() else {
            return Err(bad("rows_field"));
        };
        let first = start.at("value")?.int()?;
        let from = start.at("reference")?;
        let (basis, reference) = match function {
            5 | 6 => {
                require(ordinal == 0)?;
                ("direct_wire_field", from)
            }
            // The bundle derives no reference for each of up to 1,968 coils.
            15 => ("starting_address_plus_record_ordinal", from),
            _ => {
                let recipe = self.reference(derived)?;
                require(recipe.at("kind")?.text()? == "address")?;
                let mut said = BTreeMap::new();
                for parameter in recipe.at("parameters")?.list()? {
                    said.insert(
                        parameter.at("name")?.text()?,
                        parameter.at("value")?.text()?,
                    );
                }
                let n = ordinal.to_string();
                let role = if writing { "request" } else { "response" };
                require(said == BTreeMap::from([("role", role), ("ordinal", n.as_str())]))?;
                let mut inputs = vec![from];
                let mut basis = "starting_address_plus_record_ordinal";
                if !writing {
                    let mapping = mapping.ok_or_else(|| bad("rows_mapping"))?;
                    require(mapping.at("starting_address_zero_based")?.int()? == first)?;
                    inputs.push(self.pair.reference);
                    basis = "pairing_read_mapping";
                }
                require(recipe.at("inputs")?.list()?.iter().eq(inputs))?;
                require(word.at("address")?.int()? == first + ordinal)?;
                (basis, derived)
            }
        };
        require(0 <= first && first + ordinal <= 65535)?;
        Ok(place([
            number(first + ordinal)?,
            basis.into(),
            reference.clone(),
            number(first)?,
            from.clone(),
        ]))
    }
}

/// Where a value lies, and what says so.
fn place([address, basis, reference, start, from]: [J; 5]) -> [(&'static str, J); 5] {
    [
        ("address", address),
        ("address_basis", basis),
        ("address_reference", reference),
        ("starting_address", start),
        ("start_reference", from),
    ]
}

/// The scope of each flow. The engine renumbers the sections of connections that follow a
/// missing file, so the section comes from the capture.
fn scopes(analysis: &J, input: &Input) -> Result<HashMap<String, J>> {
    let sections: HashMap<Origin, u32> = input
        .frames
        .iter()
        .map(|f| ((i64::from(f.at.0), f.at.1 as i64), f.replay.section))
        .collect();
    let mut found = HashMap::new();
    for flow in analysis.at("flows")?.list()? {
        let J::Object(scope) = flow.at("scope")? else {
            return Err(bad("rows_scope"));
        };
        let first = flow.at("packets")?.list()?.first();
        let first = origin(first.ok_or_else(|| bad("rows_packets"))?)?;
        let section = sections.get(&first).ok_or_else(|| bad("rows_packet"))?;
        let mut scope: Members = scope.clone();
        scope.retain(|(k, _)| *k != "section");
        scope.push(("section", (*section).into()));
        if !scope.iter().any(|(k, _)| *k == "tunnel_path") {
            scope.push(("tunnel_path", J::Array(vec![])));
        }
        found.insert(flow.at("id")?.text()?.to_owned(), J::Object(scope));
    }
    Ok(found)
}

pub(super) fn build(
    input: &Input,
    replay: &J,
    bundles: &[crate::Bundle],
    base: &Base,
) -> Result<Projection> {
    let analysis = replay.at("analysis")?;
    let mut candidates = HashMap::<&str, Vec<&J>>::new();
    for candidate in analysis.at("transaction_candidates")?.list()? {
        if matches!(
            candidate.at("protocol")?.text()?,
            "modbus" | "dnp3" | "iec104"
        ) {
            let flow = candidate.at("flow")?.text()?;
            candidates.entry(flow).or_default().push(candidate);
        }
    }
    let part = input.part.as_ref();
    let start = part.map_or(1, |p| p.first as i64 - *p.owned.start() as i64 + 1);
    let all = analysis.at("packets")?.list()?;
    let mut packets = HashMap::with_capacity(all.len());
    let mut clocks = vec![];
    for (i, packet) in all.iter().enumerate() {
        packets.insert(origin(packet.at("id")?)?, (start + i as i64, packet));
        let time = packet.at("metadata")?.at("timestamp")?.at("unix_ns")?;
        if let Some(time) = time.known() {
            clocks.push(time.int()?);
        }
    }
    let extent = clocks
        .iter()
        .min()
        .copied()
        .zip(clocks.iter().max().copied());
    let scopes = scopes(analysis, input)?;
    let mut regions = Kept::default();
    // The engine decodes nothing when a connection could be two protocols.
    for app in analysis.at("applications")?.list()? {
        if app.at("protocol")?.text()? == "ambiguous" {
            let key = format!("flow {}", app.at("flow")?.text()?);
            regions.put(key, "protocol_ambiguous".into());
        }
    }
    if part.is_some_and(|p| p.protocols.len() > 1 && p.protocols.iter().any(|p| p == "modbus"))
        && analysis.at("applications")?.list()?.is_empty()
    {
        regions.put("part".into(), "protocol_ambiguous".into());
    }
    for edge in replay.at("applied_boundaries")?.list()? {
        let reason = edge.at("reason")?;
        // Packets that could belong to another connection as well were left out.
        if matches!(reason.text()?, "ambiguous_excluded" | "fragment_unassigned") {
            regions.put(reason.text()?.into(), reason.clone());
        }
    }
    let mut unread = regions.clone();
    let mut points = vec![];
    let mut project = Projector {
        analysis,
        packets: Packets(packets),
        beside: Beside::new(input, replay)?,
        remaining: MAX_OUTPUT,
    };
    let mut gaps = Kept::default();
    let mut units = Kept::default();
    let (mut rows, mut exchanges) = (vec![], vec![]);
    let (mut replied, mut maps) = (vec![], vec![]);
    for bundle in bundles {
        let bundle = bundle.json();
        require(*bundle.at("snapshot_sha256")? == base.key)?;
        let protocol = bundle.at("protocol")?;
        let mut refs = HashMap::new();
        for reference in bundle.at("references")?.list()? {
            refs.insert(reference.at("sha256")?.text()?, reference);
        }
        let flow = bundle.at("flow")?.text()?;
        let candidate = || -> Result<&J> {
            let ordinal = usize::try_from(bundle.at("transaction")?.int()?).ok();
            let candidate = candidates
                .get(flow)
                .zip(ordinal)
                .and_then(|(all, n)| all.get(n).copied())
                .ok_or_else(|| bad("rows_candidate"))?;
            require(candidate.at("protocol")? == protocol)?;
            Ok(candidate)
        };
        let mut own = base.members.clone();
        let scope = scopes.get(flow).ok_or_else(|| bad("rows_scope"))?;
        own.push(("scope", scope.clone()));
        if protocol.text()? != "modbus" {
            for item in bundle.at("undecoded")?.list()? {
                let id = item.at("reference")?.text()?;
                unread.put(id.into(), item.at("reason")?.clone());
            }
            if !bundle.at("fields")?.list()?.is_empty() {
                let reader = points::Reader {
                    analysis,
                    beside: &project.beside,
                    packets: &project.packets,
                };
                let found = reader.rows(bundle, candidate()?, &refs, &Pair::new(bundle)?, &own)?;
                for row in found {
                    project.charge(&row)?;
                    points.push(row);
                }
            }
            continue;
        }
        let of = Region { bundle, refs };
        for item in bundle.at("undecoded")?.list()? {
            let id = item.at("reference")?.text()?;
            regions.put(id.into(), item.at("reason")?.clone());
            gaps.put(id.into(), project.region(&of, item, extent)?);
        }
        if bundle.at("fields")?.list()?.is_empty() {
            continue;
        }
        let candidate = candidate()?;
        let pair = Pair::new(bundle)?;
        let unclassified = candidate.get("unclassified_messages").and_then(Tree::known);
        if unclassified.is_some_and(|all| all.list().is_ok_and(|all| !all.is_empty())) {
            regions.put(pair.reference.text()?.into(), "message_role_unknown".into());
        }
        let messages = project.messages(bundle, candidate)?;
        let mut matched = Matched::default();
        if pair.status.text()? == "paired" {
            let side = |asking| messages.iter().find(|m| m.asking == asking);
            (matched.request, matched.response) = (side(true), side(false));
            require(messages.len() == 2)?;
            require(matched.request.is_some() && matched.response.is_some())?;
        }
        let of = Transaction {
            bundle,
            candidate,
            refs: of.refs,
            pair,
            base: own,
        };
        let shown: Vec<_> = messages.iter().filter(|m| m.reported).collect();
        for message in &shown {
            let told = matched.request.is_some_and(|request| request.reported);
            if !message.asking && told {
                continue;
            }
            let exchange = project.exchange(&of, message, &matched)?;
            let unit = message.value("unit_id")?;
            let key = format!("{} {}", canonical(message.server), canonical(unit));
            units.put(
                key,
                J::object([
                    ("server", message.server.clone()),
                    ("unit_id", unit.clone()),
                ]),
            );
            project.charge(&exchange)?;
            exchanges.push(exchange);
        }
        let mut found = vec![];
        for message in &shown {
            project.items(&of, message, &matched, &mut found)?;
        }
        let mut ids = HashMap::new();
        for row in found {
            project.charge(&row)?;
            ids.insert(
                row.at("value_reference")?.text()?.to_owned(),
                row.at("id")?.clone(),
            );
            rows.push(row);
        }
        if let (Some(request), [only]) = (matched.request, shown.as_slice()) {
            if !only.asking {
                let begin = replied.len();
                project.items(&of, request, &matched, &mut replied)?;
                for row in &replied[begin..] {
                    project.charge(row)?;
                }
            }
        }
        // Multi-word interpretations apply at their starting address once.
        for model in bundle.at("interpretations")?.list()? {
            let first = model.at("field_references")?.list()?.first();
            let first = first.ok_or_else(|| bad("rows_map"))?.text()?;
            if let (Some(id), J::Object(members)) = (ids.get(first), model) {
                let mut members = members.clone();
                members.push(("row_id", id.clone()));
                let shown = J::Object(members);
                project.charge(&shown)?;
                maps.push(shown);
            }
        }
    }
    Ok(Projection {
        rows: sorted(rows)?,
        exchanges: sorted(exchanges)?,
        replied: sorted(replied)?,
        maps,
        gaps: gaps.1,
        undecoded: regions.1,
        points: sorted(points)?,
        unread: unread.1,
        units: units.1,
    })
}

/// By the first packet. All else that `transaction_rows.order` looks at is the same here.
fn sorted(rows: Vec<J>) -> Result<Vec<J>> {
    let mut keyed = vec![];
    for row in rows {
        let number = |name| row.get(name).map_or(Ok(0), Tree::int);
        let first = row.at("first_frame")?.int()?;
        let place = (first, number("offset")?, number("ordinal")?);
        keyed.push(((place, row.at("id")?.text()?.to_owned()), row));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(keyed.into_iter().map(|(_, row)| row).collect())
}
