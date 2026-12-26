//! Keep transaction selection and provenance in the same snapshot. No
//! inferred application record survives a gap just because bytes exist
//! on both sides of it.
use super::*;
use crate::{
    observed::{Input, Layer, Range},
    scope,
    source::{Metadata, Packet, Ranges},
};
use pcap_evidence::{
    correlate::Transaction,
    engine::{self, Analysis, ApplicationData, Config},
};
use pcap_evidence_core::{sealed, tcp::FlowResult, wire};
use pcap_evidence_export::replay_input;
use pcap_evidence_index::config::IndexEncoder;
use pcap_evidence_protocols::{modbus, transaction::Verdict};
use std::path::Path;

pub fn capture(bytes: &[u8], snapshot: Option<Digest>, omit: bool) -> Result<Vec<Bundle>> {
    build(bytes, None, &Ranges::new(), snapshot, omit, None)
}

pub fn replay(
    dir: &Path,
    ranges: &Ranges,
    snapshot: Option<Digest>,
    omit: bool,
) -> Result<Vec<Bundle>> {
    replay_with(dir, ranges, snapshot, omit, None)
}

type Model<'a> = (&'a model::Maps, &'a str);
pub fn mapped_capture(
    bytes: &[u8],
    snapshot: Option<Digest>,
    omit: bool,
    maps: &model::Maps,
    point: &str,
) -> Result<Vec<Bundle>> {
    build(
        bytes,
        None,
        &Ranges::new(),
        snapshot,
        omit,
        Some((maps, point)),
    )
}
pub fn mapped_replay(
    dir: &Path,
    ranges: &Ranges,
    snapshot: Option<Digest>,
    omit: bool,
    maps: &model::Maps,
    point: &str,
) -> Result<Vec<Bundle>> {
    replay_with(dir, ranges, snapshot, omit, Some((maps, point)))
}
fn replay_with(
    dir: &Path,
    ranges: &Ranges,
    snapshot: Option<Digest>,
    omit: bool,
    model: Option<Model<'_>>,
) -> Result<Vec<Bundle>> {
    let limits = pcap_evidence_export::Limits {
        max_packets: 65536,
        max_bytes: MAX_BYTES as u64,
        max_document_bytes: MAX_OUTPUT,
        ..Default::default()
    };
    let input = replay_input::read(dir, snapshot, &limits)?;
    build(&input.bytes, Some(&input), ranges, snapshot, omit, model)
}

#[derive(Default)]
pub(super) struct Edges {
    reasons: Vec<String>,
    // Stream offsets the decoder left outside frames at either end of a
    // direction, with the boundary that limits them.
    unframed: [Vec<(std::ops::Range<i64>, &'static str)>; 2],
}
impl Edges {
    pub(super) fn unframed(&self, r: &Range) -> Option<&'static str> {
        self.unframed[r.direction]
            .iter()
            .find(|(offsets, _)| offsets.contains(&r.offset))
            .map(|&(_, cause)| cause)
    }
}

/// What every candidate of one flow shares.
#[derive(Clone, Copy)]
struct Stream<'a> {
    layer: &'a Layer,
    flow: &'a FlowResult,
    protocol: &'a str,
    edges: &'a Edges,
    whole: Digest,
}

struct Context<'a> {
    model: Option<Model<'a>>,
    analysis: &'a Analysis,
    packets: &'a [Packet<'a>],
    ranges: &'a Ranges,
    metadata: &'a Metadata,
    replay: Option<&'a replay_input::Input>,
    snapshot: Option<Digest>,
    omit: bool,
}

fn build(
    bytes: &[u8],
    replay: Option<&replay_input::Input>,
    ranges: &Ranges,
    snapshot: Option<Digest>,
    omit: bool,
    model: Option<Model<'_>>,
) -> Result<Vec<Bundle>> {
    if model.is_some_and(|(_, point)| point.is_empty() || point.len() > 4096) {
        return Err(bad("capture_point"));
    }
    if bytes.len() > MAX_BYTES {
        return Err(Error::limit("producer_input_bytes"));
    }
    let config = Config::default();
    let (packets, metadata) = source::packets(bytes, &config, replay, ranges)?;
    let scopes = replay.map(replay_input::Input::scopes);
    let mut raw = BTreeMap::<usize, Vec<Input>>::new();
    let a = engine::analyze_observing(
        bytes,
        config,
        replay
            .zip(scopes.as_deref())
            .map(|(input, scopes)| input.replay(scopes)),
        |id, direction, seq, payload| {
            raw.entry(id).or_default().push(Input {
                direction,
                seq,
                bytes: payload.clone(),
            });
            Ok(())
        },
    )?;
    if let Some(error) = a.correlation_error.clone() {
        return Err(error);
    }
    let ctx = Context {
        model,
        analysis: &a,
        packets: &packets,
        ranges,
        metadata: &metadata,
        replay,
        snapshot,
        omit,
    };
    let mut groups = BTreeMap::<usize, Vec<&Transaction>>::new();
    for t in &a.transactions {
        if matches!(t.protocol, "modbus" | "dnp3") {
            groups.entry(t.flow).or_default().push(t);
        }
    }
    let mut bundles = vec![];
    let mut remaining = MAX_OUTPUT;
    for (flow, selection) in a.flows().iter().zip(a.selections()) {
        let group = groups.get(&flow.id);
        let Some(protocol) = group
            .map(|v| v[0].protocol)
            .or(match selection.matched.as_slice() {
                [p @ ("modbus" | "dnp3")] => Some(*p),
                _ => None,
            })
        else {
            continue;
        };
        let mut book = Book::new(&packets, (MAX_FLOW_RANGES, "flow_ranges"));
        let mut layer = Layer::new();
        let data = raw.remove(&flow.id).unwrap_or_default();
        let cuts = unframed(&a, flow);
        for (dir, cuts) in cuts.iter().enumerate() {
            layer.sweep(&mut book, flow, &data, dir, cuts)?;
        }
        ctx.truncation(flow, &mut layer, &mut book)?;
        if layer.ranges.is_empty() {
            continue;
        }
        let edges = ctx.boundaries(flow);
        let group = group.map_or(&[][..], Vec::as_slice);
        let part = replay.and_then(|r| r.part.as_ref());
        let owned = part.map(|part| &part.owned);
        let scopes = scope::assign(&a, &layer, group, &edges, owned)?;
        let reported = part
            .map(|part| scope::reported(&a, flow, group, part))
            .transpose()?;
        let whole = scope::digest(&layer.ranges);
        for (ordinal, scope) in scopes.iter().enumerate() {
            let candidate = group.get(ordinal).copied();
            let reported = reported.as_ref().and_then(|all| all.get(ordinal));
            if reported.is_some_and(|sides| sides.iter().all(Vec::is_empty)) {
                continue;
            }
            let mut own = Book::new(&packets, (4096, "references_per_request"));
            for id in scope.iter().flat_map(|&i| &layer.ranges[i].witnesses) {
                own.adopt(&book, id)?;
            }
            let bundle = ctx.bundle(
                &mut own,
                Stream {
                    layer: &layer,
                    flow,
                    protocol,
                    edges: &edges,
                    whole,
                },
                scope,
                (ordinal, candidate),
                reported,
            )?;
            let size = bundle
                .document
                .encoded_len_bounded(remaining)
                .map_err(|_| Error::limit("rendered_output_bytes"))?;
            remaining = remaining
                .checked_sub(size + 1)
                .ok_or_else(|| Error::limit("rendered_output_bytes"))?;
            bundles.push(bundle);
        }
    }
    Ok(bundles)
}

/// Where the bytes of each direction that no Modbus message holds start and end. A
/// packet can carry them next to a message.
fn unframed(a: &Analysis, flow: &FlowResult) -> [BTreeSet<i64>; 2] {
    let mut cuts = [BTreeSet::new(), BTreeSet::new()];
    for app in a.applications().iter().filter(|app| app.flow == flow.id) {
        let (ApplicationData::Modbus(m), Some(stream)) = (&app.data, &flow.streams[app.direction])
        else {
            continue;
        };
        let mut messages = m.messages.iter().peekable();
        for chunk in &stream.chunks {
            let end = chunk.offset + chunk.bytes.len() as i64;
            let mut at = chunk.offset;
            while let Some(message) = messages.next_if(|m| m.stream_offset() < end) {
                if message.stream_offset() > at {
                    cuts[app.direction].extend([at, message.stream_offset()]);
                }
                at = message.stream_offset() + message.raw().len() as i64;
            }
            if at < end {
                cuts[app.direction].extend([at, end]);
            }
        }
    }
    cuts
}

impl Context<'_> {
    fn truncation(&self, flow: &FlowResult, layer: &mut Layer, book: &mut Book<'_>) -> Result<()> {
        let Some(id) = flow.uncertain_payload else {
            return Ok(());
        };
        let packet = &self.packets[id.frame as usize - 1];
        if packet.truncated == 0 {
            return Ok(());
        }
        let row = &self.analysis.packets[id.frame as usize - 1];
        let Some((_, header)) = wire::snapped_tcp_with_policy(
            row.metadata.link_type,
            packet.bytes,
            id,
            flow.key.scope.clone(),
            self.analysis.config().checksum_policy,
        ) else {
            return Ok(());
        };
        let dir = usize::from(header.source != flow.key.a);
        let reference = book.span(id.frame, 0, packet.bytes.len())?;
        let seq = header
            .sequence
            .wrapping_add(u32::from(header.flags & 2 != 0));
        let origin = flow.streams[dir]
            .as_ref()
            .and_then(|s| s.base_sequence)
            .unwrap_or(seq);
        layer.ranges.push(Range {
            direction: dir,
            offset: pcap_evidence_core::tcp::sequence_delta(seq, origin)?,
            length: header.payload_len.unwrap_or(packet.truncated as usize),
            status: "truncated",
            witnesses: vec![reference],
        });
        Ok(())
    }

    fn boundaries(&self, flow: &FlowResult) -> Edges {
        let mut edges = Edges::default();
        let Some(input) = self.replay else {
            return edges;
        };
        if input.boundaries.is_empty() {
            return edges;
        }
        let (Some(first), Some(last)) = (flow.packets.first(), flow.packets.last()) else {
            return edges;
        };
        let start = first.frame as usize - 1;
        let end = last.frame as usize;
        let first = &input.frames[start];
        let last = &input.frames[end - 1];
        // Several markers can fall between successive packets of this scope.
        // A session link or midstream birth must not hide the cut that led to it.
        let prior = input.frames[..start]
            .iter()
            .rev()
            .find(|f| f.scope == first.scope);
        let next = input.frames[end..].iter().find(|f| f.scope == first.scope);
        let mut before = None;
        let mut after = None;
        for b in &input.boundaries {
            if b.scope != first.scope
                || matches!(b.reason.as_str(), "member_boundary" | "sequence_gap")
                || prior.is_some_and(|p| b.at <= p.at)
                || next.is_some_and(|n| b.at > n.at)
            {
                continue;
            }
            if !edges.reasons.contains(&b.reason) {
                edges.reasons.push(b.reason.clone());
            }
            let cause = match b.reason.as_str() {
                "chain_gap" => "chain_gap",
                "cut_by_budget" => "cut_by_budget",
                _ => continue,
            };
            if b.at <= first.at {
                before = Some(cause);
            } else if b.at > last.at && after.is_none() {
                after = Some(cause);
            }
        }
        if before.is_none() && after.is_none() {
            return edges;
        }
        // A complete response may coexist with a request suffix whose header
        // was never observed. Only annotate the bytes the decoder left outside
        // frames. Never infer the number of bytes beyond either edge.
        for app in self
            .analysis
            .applications()
            .iter()
            .filter(|a| a.flow == flow.id)
        {
            let ApplicationData::Modbus(m) = &app.data else {
                continue;
            };
            let Some(stream) = &flow.streams[app.direction] else {
                continue;
            };
            let [chunk] = stream.chunks.as_slice() else {
                continue;
            };
            for issue in &m.issues {
                let offset = issue.stream_offset;
                let (end, cause) = match issue.code {
                    modbus::framing::SKIPPED if offset == chunk.offset => {
                        let resumed = m
                            .messages
                            .iter()
                            .map(modbus::ModbusMessage::stream_offset)
                            .find(|at| *at > offset);
                        (resumed.unwrap_or(i64::MAX), before)
                    }
                    "truncated_modbus_adu" | "truncated_modbus_mbap" => (i64::MAX, after),
                    _ => continue,
                };
                if let Some(reason) = cause {
                    edges.unframed[app.direction].push((offset..end, reason));
                }
            }
        }
        edges
    }
    fn bundle(
        &self,
        book: &mut Book<'_>,
        stream: Stream<'_>,
        scope: &[usize],
        (ordinal, t): (usize, Option<&Transaction>),
        reported: Option<&scope::Reported>,
    ) -> Result<Bundle> {
        let Stream {
            layer,
            flow,
            protocol,
            edges,
            whole,
        } = stream;
        let ranges = scope
            .iter()
            .map(|&i| &layer.ranges[i])
            .collect::<Vec<&Range>>();
        let mut groups = vec![];
        let mut fields = if let Some(t) = t {
            fields::collect(self.analysis, t, book, layer, &mut groups)?
        } else {
            vec![]
        };
        let verdict = t.map(|t| t.verdict);
        let status = match verdict {
            Some(verdict) if verdict.is_pair() => "paired",
            Some(Verdict::Ambiguous(_)) => "ambiguous",
            _ => "unpaired",
        };
        let boundaries = if status == "paired" {
            &[][..]
        } else {
            edges.reasons.as_slice()
        };
        let reason = verdict.map_or("no_framed_message", Verdict::reason);
        let mut undecoded = vec![];
        let mut inputs = vec![];
        for (i, r) in ranges.iter().enumerate() {
            inputs.extend_from_slice(&r.witnesses);
            let why = match r.status {
                "missing" => "missing_capture_bytes",
                "conflicting" => "conflicting_capture_bytes",
                "truncated" => "truncated_capture_record",
                _ => match edges.unframed(r) {
                    Some(cause) => cause,
                    None if t.is_none() => "no_framed_message",
                    None => continue,
                },
            };
            let mut params = BTreeMap::from([
                ("direction".into(), r.direction.to_string()),
                ("offset".into(), r.offset.to_string()),
                ("length".into(), r.length.to_string()),
                ("reason".into(), why.to_string()),
            ]);
            if matches!(why, "chain_gap" | "cut_by_budget") {
                if let Some(input) = self.replay {
                    params.insert("manifest".into(), input.manifest.clone());
                }
            }
            // No byte witnesses exist inside a gap. Its extent follows
            // from the observed sequence positions bounding it.
            let evidence = if r.status == "missing" {
                [i.wrapping_sub(1), i + 1]
                    .into_iter()
                    .filter_map(|index| ranges.get(index))
                    .filter(|other| other.direction == r.direction)
                    .flat_map(|other| other.witnesses.iter().copied())
                    .collect()
            } else {
                r.witnesses.clone()
            };
            let id = book.derived(Kind::Undecoded, evidence, params, hash(why.as_bytes()))?;
            inputs.push(id);
            undecoded.push(J::object([
                ("direction", (r.direction as u32).into()),
                ("reason", why.into()),
                ("ranges", J::array([J::Number(i as u64)])),
                ("reference", name(&id).into()),
            ]));
        }
        let mut params = BTreeMap::from([
            ("protocol".into(), protocol.into()),
            ("flow".into(), flow.id.to_string()),
            ("generation".into(), flow.generation.to_string()),
            ("candidate".into(), ordinal.to_string()),
            ("basis".into(), reason.into()),
            ("capture_sha256".into(), name(&self.analysis.capture_sha256)),
            ("flow_ranges".into(), layer.ranges.len().to_string()),
            ("flow_ranges_sha256".into(), name(&whole)),
        ]);
        if let Some(r) = self.replay {
            params.insert("manifest".into(), r.manifest.clone());
        }
        for (i, b) in boundaries.iter().enumerate() {
            params.insert(format!("boundary_{i}"), b.clone());
        }
        let pair = book.derived(
            Kind::Pairing,
            inputs,
            params,
            sealed::digest(&[
                b"pcap-evidence.pair.v1\0",
                status.as_bytes(),
                reason.as_bytes(),
            ]),
        )?;
        if protocol == "modbus" {
            fields::addresses(book, &mut fields, (status == "paired").then_some(pair))?;
        }
        let mut identity = IndexEncoder::default();
        let mut interpretations = Vec::new();
        let schema = if let Some((maps, point)) = self.model {
            identity.u8(2);
            identity.hash(&maps.sha256());
            identity.text(point)?;
            if protocol == "modbus" {
                interpretations = overlay::apply(book, &groups, &fields, flow, maps, point)?;
            }
            "pcap-evidence.transaction-evidence.v2"
        } else {
            identity.u8(1);
            "pcap-evidence.transaction-evidence.v1"
        };
        identity.u8(u8::from(self.omit));
        identity.u8(u8::from(self.snapshot.is_some()));
        if let Some(d) = self.snapshot {
            identity.hash(&d)
        }
        identity.hash(&pair);
        for id in book.refs.keys() {
            identity.hash(id);
        }
        let domain = format!("{schema}\0");
        let digest = sealed::digest(&[domain.as_bytes(), &identity.0]);
        let mut bytes = 0;
        let mut packets = vec![];
        let mut metadata = Metadata::new();
        for &frame in &book.used {
            let p = &book.packets[frame as usize - 1];
            if let Some(meta) = self.metadata.get(&frame) {
                metadata.insert(frame, meta.clone());
            }
            let raw = if self.omit {
                J::Null
            } else {
                bytes += 2 * p.bytes.len();
                if bytes > MAX_OUTPUT {
                    return Err(Error::limit("rendered_output_bytes"));
                }
                J::string(hex::encode(p.bytes))
            };
            packets.push(J::object([
                ("frame", J::int(p.span.frame)),
                ("member", p.span.member.into()),
                ("hex", raw),
                ("unix_ns", p.instant.as_ref().map_or(J::Null, J::string)),
                ("captured_length", J::int(p.bytes.len())),
            ]));
        }
        let refs = book
            .refs
            .values()
            .map(Reference::json)
            .collect::<Result<Vec<_>>>()?;
        let mut document = vec![
            ("schema", schema.into()),
            ("bundle_sha256", name(&digest).into()),
            (
                "snapshot_sha256",
                self.snapshot.as_ref().map_or(J::Null, |d| name(d).into()),
            ),
            ("payload_bytes_omitted", self.omit.into()),
            ("protocol", protocol.into()),
            ("flow", J::int(flow.id)),
            ("transaction", J::int(ordinal)),
            ("observations", J::array(ranges.iter().map(|r| r.json()))),
            ("fields", J::array(fields.iter().map(Field::json))),
            ("undecoded", J::array(undecoded)),
            (
                "pairing",
                J::object([
                    ("status", status.into()),
                    ("reason", reason.into()),
                    ("reference", name(&pair).into()),
                    ("boundaries", J::array(boundaries.iter().map(J::string))),
                ]),
            ),
            ("interpretations", J::array(interpretations)),
            ("references", J::array(refs)),
            ("packets", J::array(packets)),
        ];
        if let Some([requests, responses, unclassified]) = reported {
            let places = |all: &[usize]| J::array(all.iter().map(|&i| J::int(i)));
            document.push((
                "reported",
                J::object([
                    ("requests", places(requests)),
                    ("responses", places(responses)),
                    ("unclassified", places(unclassified)),
                ]),
            ));
        }
        Ok(Bundle {
            digest,
            document: J::object(document),
            references: book.refs.clone(),
            fields,
            ranges: self.ranges.clone(),
            metadata,
        })
    }
}
