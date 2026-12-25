//! What a result says about lost, repeated and unseen bytes: `quality_evidence` in another
//! language. The two share nothing, and the tests compare them.
use super::tree::{origin, Origin, Tree};
use crate::{bad, Bundle};
use pcap_evidence_core::{json::Json as J, Result};
use pcap_evidence_export::replay_input::Input;
use std::collections::{BTreeMap, BTreeSet, HashMap};

type Members = Vec<(&'static str, J)>;
/// A flow, a direction in it, and why bytes of it were not decoded.
type Place<'a> = (&'a str, i64, &'a str);
/// Bytes from one offset to another, and the evidence for that.
type Span<'a> = (i64, i64, &'a str);

struct Evidence<'a> {
    undecoded: HashMap<Place<'a>, Vec<Span<'a>>>,
    pairings: HashMap<(&'a str, i64), &'a J>,
    truncated: HashMap<&'a str, &'a J>,
}

impl<'a> Evidence<'a> {
    fn new(bundles: &'a [Bundle]) -> Result<Self> {
        let mut spans = HashMap::<_, BTreeSet<_>>::new();
        let (mut pairings, mut truncated) = (HashMap::new(), HashMap::new());
        for bundle in bundles.iter().map(Bundle::json) {
            let flow = bundle.at("flow")?.text()?;
            let transaction = bundle.at("transaction")?.int()?;
            pairings.insert((flow, transaction), bundle.at("pairing")?.at("reference")?);
            let observations = bundle.at("observations")?.list()?;
            for seen in observations {
                let witness = seen.at("witnesses")?.list()?.first();
                if let ("truncated", Some(id)) = (seen.at("status")?.text()?, witness) {
                    truncated.insert(flow, id);
                }
            }
            for item in bundle.at("undecoded")?.list()? {
                let (direction, reason) = (item.at("direction")?.int()?, item.at("reason")?);
                let id = item.at("reference")?.text()?;
                for i in item.at("ranges")?.list()? {
                    let i = usize::try_from(i.int()?).map_err(|_| bad("rows_index"))?;
                    let seen = observations.get(i).ok_or_else(|| bad("rows_index"))?;
                    let start = seen.at("offset")?.int()?;
                    let end = start + seen.at("length")?.int()?;
                    let place = (flow, direction, reason.text()?);
                    spans.entry(place).or_default().insert((start, end, id));
                }
            }
        }
        Ok(Self {
            undecoded: spans
                .into_iter()
                .map(|(place, spans)| (place, spans.into_iter().collect()))
                .collect(),
            pairings,
            truncated,
        })
    }

    /// Bundle intervals partition by byte disagreement while TCP conflicts describe whole
    /// segment intersections. Their starting offsets can differ.
    fn overlap(&self, place: Place<'_>, start: i64, end: i64) -> J {
        let spans = self.undecoded.get(&place).map_or(&[][..], Vec::as_slice);
        match spans[..spans.partition_point(|span| span.0 < end)].last() {
            Some((_, stop, id)) if *stop > start => (*id).into(),
            _ => J::Null,
        }
    }
}

/// What a part of a long connection tells and its neighbors do not.
struct Share {
    begins: bool,
    ends: bool,
    told: i64,
    /// The first packet that no neighbor before this part tells of.
    owned: i64,
    /// The packets that it shows.
    shown: Vec<Origin>,
    places: HashMap<Origin, i64>,
}

/// Which part of a long connection tells an observation.
enum Teller {
    /// The first that shows all its packets.
    Packets,
    /// The first that shows where it happened, if no packet of the connection does.
    Place(Origin),
    /// Every part that has it, because only one of them does.
    Any,
}

impl Share {
    fn new(input: &Input) -> Option<Self> {
        let part = input.part.as_ref()?;
        let shown: Vec<Origin> = input
            .frames
            .iter()
            .map(|frame| (i64::from(frame.at.0), frame.at.1 as i64))
            .collect();
        let (ends, previous) = (!part.continues, part.previous as i64);
        // The part before this one can show the end of the connection as well.
        let all = ends && previous == shown.len() as i64;
        Some(Self {
            begins: part.first == 1,
            ends,
            told: previous + i64::from(all),
            owned: *part.owned.start() as i64,
            places: shown.iter().copied().zip(1..).collect(),
            shown,
        })
    }

    /// A file and a packet that was left out count as the packet that follows them.
    fn place(&self, at: &Origin) -> i64 {
        let next = || self.shown.partition_point(|shown| shown < at) as i64 + 1;
        self.places.get(at).copied().unwrap_or_else(next)
    }

    /// The first part that shows all packets of an observation tells it.
    fn holds(&self, reason: &str, packets: &BTreeSet<Origin>) -> bool {
        if reason == "midstream_start" && !self.begins || reason == "unclosed_end" && !self.ends {
            return false;
        }
        let last = packets.iter().map(|at| self.place(at)).max();
        last.is_none_or(|last| last > self.told)
    }

    fn resumes(&self, flow: &J) -> Result<bool> {
        let first = flow.at("packets")?.list()?.first();
        let first = origin(first.ok_or_else(|| bad("rows_packets"))?)?;
        Ok(self.places.get(&first).is_some_and(|at| *at < self.owned))
    }
}

fn places<'a>(packets: impl IntoIterator<Item = &'a J>) -> Result<BTreeSet<Origin>> {
    packets.into_iter().map(origin).collect()
}

fn ids(packets: &BTreeSet<Origin>) -> J {
    let place = |(member, frame): &Origin| {
        J::Array(vec![
            J::Number(*member as u64),
            J::string(frame.to_string()),
        ])
    };
    J::array(packets.iter().map(place))
}

struct Observations {
    share: Option<Share>,
    found: Vec<J>,
    /// What a part holds of each stream. Only its neighbors tell where all gaps end.
    streams: Vec<J>,
}

type Edges<'a> = BTreeMap<i64, Vec<&'a J>>;

/// The runs of captured bytes, each with the packets of its first and of its last byte.
fn held(mut pieces: Vec<(i64, i64)>, starts: &Edges<'_>, ends: &Edges<'_>) -> Result<J> {
    pieces.sort_unstable();
    let mut runs: Vec<(i64, i64)> = vec![];
    for (start, end) in pieces {
        match runs.last_mut() {
            Some(run) if start <= run.1 => run.1 = run.1.max(end),
            _ => runs.push((start, end)),
        }
    }
    let side = |edges: &Edges<'_>, at| -> Result<J> {
        let packets = edges.get(&at).ok_or_else(|| bad("rows_edge"))?;
        Ok(ids(&places(packets.iter().copied())?))
    };
    let mut out = vec![];
    for (start, end) in runs {
        out.push(J::Array(vec![
            J::int(start),
            J::int(end),
            side(starts, start)?,
            side(ends, end)?,
        ]));
    }
    Ok(J::Array(out))
}

impl Observations {
    fn emit(
        &mut self,
        metric: &'static str,
        reason: &J,
        packets: &BTreeSet<Origin>,
        teller: Teller,
        details: impl IntoIterator<Item = (&'static str, J)>,
    ) -> Result<()> {
        if let Some(share) = &self.share {
            let told = match teller {
                Teller::Packets => share.holds(reason.text()?, packets),
                Teller::Place(at) => share.holds(reason.text()?, &BTreeSet::from([at])),
                Teller::Any => true,
            };
            if !told {
                return Ok(());
            }
        }
        let mut found: Members = details.into_iter().collect();
        found.extend([
            ("metric", metric.into()),
            ("reason", reason.clone()),
            ("packets", ids(packets)),
        ]);
        self.found.push(J::Object(found));
        Ok(())
    }

    /// Return whether the stream has the form that the program always gives it.
    fn stream(
        &mut self,
        flow: &J,
        direction: i64,
        stream: &J,
        evidence: &Evidence<'_>,
    ) -> Result<bool> {
        let id = flow.at("id")?;
        let way = J::Number(direction as u64);
        // A gap lies between captured bytes, or a SYN, a FIN or an acknowledgment proves
        // its edge. Those have no packet id here, so such an edge is linked to the
        // session.
        let (mut starts, mut ends) = (Edges::new(), Edges::new());
        let mut pieces = vec![];
        for chunk in stream.at("chunks")?.list()? {
            let start = chunk.at("offset")?.int()?;
            let bytes = chunk.at("evidence")?;
            let end = start + bytes.at("byte_length")?.int()?;
            let spans = bytes.at("spans")?.list()?;
            let (Some(first), Some(last)) = (spans.first(), spans.last()) else {
                return Err(bad("rows_spans"));
            };
            starts.insert(start, vec![first]);
            ends.insert(end, vec![last]);
            pieces.push((start, end));
        }
        for conflict in stream.at("conflicts")?.list()? {
            let (start, end) = (conflict.at("start")?.int()?, conflict.at("end")?.int()?);
            let packets: Vec<_> = conflict.at("packets")?.list()?.iter().collect();
            starts.insert(start, packets.clone());
            ends.insert(end, packets.clone());
            pieces.push((start, end));
            // A conflict interval may contain agreeing bytes as well.
            let reason = "conflicting_capture_bytes";
            self.emit(
                "stream.conflict",
                &reason.into(),
                &places(packets)?,
                Teller::Packets,
                [
                    ("flow", id.clone()),
                    ("direction", way.clone()),
                    (
                        "reference",
                        evidence.overlap((id.text()?, direction, reason), start, end),
                    ),
                ],
            )?;
        }
        let mut gaps = vec![];
        for gap in stream.at("gaps")?.list()? {
            let reason = gap.at("reason")?;
            if reason.text()? == "conflicting_capture_bytes" {
                continue;
            }
            let (start, end) = (gap.at("start")?.int()?, gap.at("end")?.int()?);
            if reason.text()? != "missing_capture_bytes" || start >= end {
                return Ok(false);
            }
            if [&starts, &ends]
                .iter()
                .any(|edges| edges.range(start + 1..end).next().is_some())
            {
                return Ok(false);
            }
            let place = (id.text()?, direction, reason.text()?);
            let reference = evidence.overlap(place, start, end);
            gaps.push(J::Array(vec![
                J::int(start),
                J::int(end),
                reference.clone(),
            ]));
            if self.share.is_none() {
                let sides = [ends.get(&start), starts.get(&end)];
                self.emit(
                    "stream.gap",
                    reason,
                    &places(sides.into_iter().flatten().flatten().copied())?,
                    Teller::Packets,
                    [
                        ("flow", id.clone()),
                        ("direction", way.clone()),
                        ("quantity", "measured".into()),
                        ("length", J::Number((end - start) as u64)),
                        ("reference", reference),
                    ],
                )?;
            }
        }
        if let Some(share) = &self.share {
            self.streams.push(J::object([
                ("flow", id.clone()),
                ("direction", way),
                ("resumes", share.resumes(flow)?.into()),
                ("base", stream.at("base_sequence")?.clone()),
                ("gaps", J::Array(gaps)),
                ("held", held(pieces, &starts, &ends)?),
            ]));
        }
        Ok(true)
    }
}

fn witnesses(analysis: &J, transaction: &J) -> Result<BTreeSet<Origin>> {
    let applications = analysis.at("applications")?.list()?;
    let mut found = BTreeSet::new();
    for side in ["requests", "responses", "unclassified_messages"] {
        let Some(pointers) = transaction.get(side) else {
            continue;
        };
        for pointer in pointers.list()? {
            let index = |name| -> Result<usize> {
                usize::try_from(pointer.at(name)?.int()?).map_err(|_| bad("rows_index"))
            };
            let app = applications.get(index("application")?);
            let app = app.ok_or_else(|| bad("rows_index"))?;
            let messages = app.at("data")?.at("messages")?.list()?;
            let message = messages.get(index("message")?);
            let message = message.ok_or_else(|| bad("rows_index"))?;
            if let Some(packets) = message.get("raw").unwrap_or(message).get("packets") {
                found.extend(places(packets.list()?)?);
            }
        }
    }
    Ok(found)
}

/// What the views of a whole capture need of a result, but for the opening of the
/// connection. None if the result has a form that they refuse.
pub(super) fn build(
    input: &Input,
    replay: &J,
    bundles: &[Bundle],
    units: Vec<J>,
) -> Result<Option<J>> {
    let evidence = Evidence::new(bundles)?;
    let mut all = Observations {
        share: Share::new(input),
        found: vec![],
        streams: vec![],
    };
    let none = BTreeSet::new();
    for edge in replay.at("applied_boundaries")?.list()? {
        let packets = match edge.at("frame")?.int()? {
            0 => none.clone(),
            _ => places([edge])?,
        };
        let reason = edge.at("reason")?;
        let unknown = matches!(edge.at("missing_bytes")?, J::String(text) if text == "unknown")
            || reason.text()? == "midstream_start";
        all.emit(
            "coverage.boundary",
            reason,
            &packets,
            Teller::Place(origin(edge)?),
            [
                ("member", edge.at("member")?.clone()),
                ("kind", edge.at("kind")?.clone()),
                (
                    "quantity",
                    if unknown { "extent_unknown" } else { "exact" }.into(),
                ),
            ],
        )?;
    }
    let analysis = replay.at("analysis")?;
    for flow in analysis.at("flows")?.list()? {
        let id = flow.at("id")?;
        let packets = flow.at("packets")?.list()?;
        let edges = [
            (
                *flow.at("midstream")? == J::Bool(true),
                "midstream_start",
                packets.first(),
            ),
            (
                *flow.at("closed")? != J::Bool(true),
                "unclosed_end",
                packets.last(),
            ),
        ];
        for (there, reason, packet) in edges {
            if there {
                let details = [("quantity", "extent_unknown".into()), ("flow", id.clone())];
                all.emit(
                    "extent",
                    &reason.into(),
                    &places(packet)?,
                    Teller::Packets,
                    details,
                )?;
            }
        }
        if let Some(packet) = flow.at("uncertain_payload_packet")?.known() {
            let reference = evidence.truncated.get(id.text()?);
            all.emit(
                "inferred_loss",
                &"uncertain_payload_packet".into(),
                &places([packet])?,
                Teller::Packets,
                [
                    ("quantity", "inferred".into()),
                    ("flow", id.clone()),
                    ("reference", reference.map_or(J::Null, |id| (*id).clone())),
                ],
            )?;
        }
        for (direction, stream) in flow.at("streams")?.list()?.iter().enumerate() {
            if *stream != J::Null && !all.stream(flow, direction as i64, stream, &evidence)? {
                return Ok(None);
            }
        }
    }
    let mut ordinal = HashMap::<&str, i64>::new();
    for candidate in analysis.at("transaction_candidates")?.list()? {
        let id = candidate.at("flow")?;
        let next = ordinal.entry(id.text()?).or_default();
        let index = *next;
        *next += 1;
        let pairing = evidence.pairings.get(&(id.text()?, index));
        if all.share.is_some() && pairing.is_none() {
            continue; // Another part reports these messages.
        }
        let reason = candidate.at("reason")?;
        let text = reason.text()?;
        if text == "transport_discontinuity" || text.ends_with("_may_lie_in_transport_loss") {
            all.emit(
                "inferred_loss",
                reason,
                &witnesses(analysis, candidate)?,
                Teller::Any,
                [
                    ("quantity", "inferred".into()),
                    ("reference", pairing.map_or(J::Null, |id| (*id).clone())),
                    ("flow", id.clone()),
                    ("transaction", J::Number(index as u64)),
                ],
            )?;
        }
    }
    let mut modbus = false;
    for bundle in bundles.iter().map(Bundle::json) {
        if bundle.at("protocol")?.text()? == "modbus" {
            for field in bundle.at("fields")?.list()? {
                modbus |= field.at("name")?.text()? == "function"
                    && field.at("status")?.text()? == "observed";
            }
        }
    }
    Ok(Some(J::object([
        ("observed", J::Array(all.found)),
        ("streams", J::Array(all.streams)),
        ("modbus", modbus.into()),
        ("units", J::Array(units)),
    ])))
}
