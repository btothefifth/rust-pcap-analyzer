//! The retrieval plan names the current locator. Only stable, original
//! coordinates survive in the committed export.
use crate::{
    bad,
    fragments::{self, Place},
    retrieval::{Packet, Plan, Usage},
    selection::{Boundary, Selection},
    source::Store,
    writer::{self, Format},
    Digest, Limits,
};
use pcap_evidence_core::{hex, json::Json as J, publish::Staged, sha256, Result};
use pcap_evidence_index::receipt::Receipt;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub(crate) const MARKER: &str = "manifest.json";
pub(crate) const SCHEMA: &str = "pcap-evidence.session-export-manifest.v1";

fn plans(selection: &Selection, store: &impl Store, limits: &Limits) -> Result<(Vec<Plan>, Usage)> {
    let mut used = Usage::default();
    let mut plans = Vec::new();
    let mut fragments_left = limits.max_fragment_candidates;
    for member in selection.members() {
        fragments_left = fragments_left
            .checked_sub(member.fragments.len())
            .ok_or_else(|| pcap_evidence_core::Error::limit("export_fragment_candidates"))?;
    }
    for m in &selection.members {
        let mut ranges = m.range_index(limits)?;
        let frames: BTreeSet<_> = m.frames.keys().chain(m.fragments.keys()).copied().collect();
        plans.push(Plan::build(
            store,
            m.number,
            &mut ranges,
            frames,
            limits,
            &mut used,
        )?);
    }
    Ok((plans, used))
}

pub fn retrieval_plan(selection: &Selection, store: &impl Store, limits: &Limits) -> Result<J> {
    let part = selection.settled(store, limits)?;
    let selection = part.as_ref().map_or(selection, |(part, _)| part);
    let (plans, used) = plans(selection, store, limits)?;
    let doc = J::object([
        ("schema", "pcap-evidence.packet-retrieval-plan.v1".into()),
        ("members", J::array(plans.iter().map(Plan::json))),
        ("packets", J::int(used.packets)),
        ("ranges", J::int(used.ranges)),
        ("bytes", J::int(used.bytes)),
        ("overread_bytes", J::int(used.overread_bytes)),
    ]);
    doc.encoded_len_bounded(limits.max_document_bytes)?;
    Ok(doc)
}

pub(crate) fn kind(reason: &str) -> &'static str {
    match reason {
        "member_boundary" | "sequence_gap" => "informational",
        "midstream_start" => "pairing-limiting",
        _ => "reconstruction-limiting",
    }
}

/// What the replay needs to know of the declared lines that the packets come from.
fn lines(selection: &Selection, used: &BTreeSet<u32>) -> Vec<J> {
    let header = selection.members.iter().find_map(|m| m.header.as_ref());
    let lines = header.map_or(&[][..], |header| &header.lines);
    let used = lines.iter().filter(|line| used.contains(&line.id));
    used.map(|line| {
        J::object([
            ("id", line.id.into()),
            ("tolerance_ns", J::int(line.tolerance_ns)),
        ])
    })
    .collect()
}

fn origin(plan: &Plan, p: &Packet) -> J {
    J::object([
        ("member", p.member.into()),
        ("object", plan.object.json()),
        ("source_sha256", hex::encode(&plan.source).into()),
        ("section", p.interface.section.into()),
        ("interface", p.interface.interface.into()),
        ("frame", J::int(p.entry.frame)),
        ("record_offset", J::int(p.entry.record_offset)),
        ("data_offset", p.entry.data_offset.into()),
        ("record_sha256", hex::encode(&p.entry.record_sha256).into()),
    ])
}

fn scopes(selection: &Selection) -> Result<BTreeMap<&str, String>> {
    let mut scopes = BTreeMap::new();
    for m in &selection.members {
        for (id, row) in &m.scopes {
            let hash = sha256::digest(fragments::scope_key(row)?.as_bytes());
            let key = hex::encode(&hash);
            if scopes
                .insert(id.as_str(), key.clone())
                .is_some_and(|prior| prior != key)
            {
                return Err(bad("export_scope_change"));
            }
        }
    }
    Ok(scopes)
}

fn boundary(b: &Boundary, scopes: &BTreeMap<&str, String>) -> Result<J> {
    let k = kind(b.reason);
    Ok(J::object([
        ("member", b.member.into()),
        ("frame", J::int(b.frame)),
        ("session", b.session.as_str().into()),
        (
            "scope_sha256",
            scopes
                .get(b.session.as_str())
                .ok_or_else(|| bad("export_boundary_scope"))?
                .as_str()
                .into(),
        ),
        ("reason", b.reason.into()),
        ("kind", k.into()),
        (
            "missing_bytes",
            if k == "reconstruction-limiting" {
                "unknown".into()
            } else {
                J::Null
            },
        ),
    ]))
}

/// The protocols that the first bytes of the session look like. A part does not hold
/// those bytes, and its own can look like another protocol.
fn protocols(selection: &Selection) -> Result<BTreeSet<String>> {
    let mut found = BTreeSet::new();
    for row in selection.members.iter().flat_map(|m| m.scopes.values()) {
        let row = Receipt::parse(row)?;
        for i in 0..row.array_len("application_probe.candidates")? {
            found.insert(row.string(&format!("application_probe.candidates.{i}"))?);
        }
    }
    Ok(found)
}

/// Stage all verified packet bytes first. The manifest is the commit marker.
/// The directory must already exist and neither output name may exist.
pub fn export_session(
    selection: &Selection,
    store: &impl Store,
    dest: &Path,
    format: Format,
    snapshot: Option<Digest>,
    limits: &Limits,
) -> Result<J> {
    let part = selection.settled(store, limits)?;
    let (selection, owned) = part
        .as_ref()
        .map_or((selection, None), |(part, owned)| (part, Some(owned)));
    let (plans, _) = plans(selection, store, limits)?;
    let scopes = scopes(selection)?;
    let mut boundaries = selection.boundaries.clone();
    let mut rows = Vec::new();
    let mut on_lines = BTreeSet::new();
    let mut packets = Vec::<Packet>::new();
    let mut remaining = limits.max_document_bytes;
    for (m, plan) in selection.members.iter().zip(&plans) {
        for p in plan.fetch(store)? {
            let frame = p.entry.frame;
            let place = Place::of(m, &p)?;
            if let Some(candidates) = m.fragments.get(&frame) {
                for session in candidates {
                    let row = m
                        .scopes
                        .get(session)
                        .ok_or_else(|| bad("fragment_session"))?;
                    if fragments::applies(&p, &place, row)? {
                        boundaries.push(Boundary {
                            member: m.number,
                            frame,
                            session: session.clone(),
                            reason: "fragment_unassigned",
                        });
                    }
                }
            }
            let Some(choice) = m.frames.get(&frame) else {
                continue;
            };
            let scope = choice
                .sessions
                .first()
                .and_then(|s| scopes.get(s.as_str()))
                .ok_or_else(|| bad("export_session_scope"))?;
            if !choice
                .sessions
                .iter()
                .all(|s| scopes.get(s.as_str()) == Some(scope))
            {
                return Err(bad("export_mixed_scope"));
            }
            let mut row = vec![
                ("origin", origin(plan, &p)),
                ("logical_section", place.section.into()),
                ("logical_interface", place.interface.into()),
                ("scope_sha256", scope.as_str().into()),
                (
                    "sessions",
                    J::array(choice.sessions.iter().map(|s| s.as_str().into())),
                ),
                ("candidate_only", choice.candidate_only.into()),
            ];
            if let Some(side) = place.line {
                on_lines.insert(place.interface);
                let vlans = |stack: Vec<u16>| J::array(stack.into_iter().map(J::from));
                let fields = [
                    ("side", J::from(side.number as u32 + 1)),
                    ("vlans", side.vlans.map_or(J::Null, vlans)),
                ];
                row.push(("line", J::object(fields)));
            }
            let row = J::object(row);
            remaining -= row.encoded_len_bounded(remaining)?;
            rows.push(row);
            packets.push(p);
        }
    }
    let (bytes, interfaces) = writer::encode(&packets.iter().collect::<Vec<_>>(), format, limits)?;
    for (row, interface) in rows.iter_mut().zip(interfaces) {
        if let J::Object(fields) = row {
            fields.push(("export_interface", interface.into()))
        }
    }
    boundaries.sort();
    boundaries.dedup();
    let partial = owned.is_some() || boundaries.iter().any(|b| b.reason != "member_boundary");
    let boundaries = boundaries
        .iter()
        .map(|b| boundary(b, &scopes))
        .collect::<Result<Vec<_>>>()?;
    let mut fields = vec![
        ("schema", SCHEMA.into()),
        ("verification", "record_verified".into()),
        ("format", format.name().into()),
        ("bytes", J::int(bytes.len())),
        ("sha256", hex::encode(&sha256::digest(&bytes)).into()),
        (
            "snapshot_sha256",
            snapshot.map_or(J::Null, |h| hex::encode(&h).into()),
        ),
        ("pins", selection.pins.clone()),
        (
            "sessions",
            J::array(selection.sessions.iter().map(|s| s.as_str().into())),
        ),
        (
            "coverage",
            if partial { "partial" } else { "selected" }.into(),
        ),
        ("boundaries", J::Array(boundaries)),
        ("packets", J::Array(rows)),
    ];
    if !on_lines.is_empty() {
        fields.push(("lines", J::Array(lines(selection, &on_lines))));
    }
    if !selection.ports.is_usual() {
        fields.push(("ports", selection.ports.json()));
    }
    if let Some(owned) = owned {
        let through = |at| packets.partition_point(|p| (p.member, p.entry.frame) <= at);
        let [previous, next] = [owned.previous, owned.next].map(|at| at.map_or(0, through));
        fields.push((
            "part",
            J::object([
                ("first", J::int(owned.part.first)),
                ("last", J::int(owned.part.last)),
                ("continues", owned.continues.into()),
                ("first_frame", J::int(through(owned.first))),
                ("last_frame", J::int(through(owned.last))),
                ("previous_last_frame", J::int(previous)),
                ("next_first_frame", J::int(next)),
                (
                    "start",
                    owned
                        .part
                        .start
                        .as_ref()
                        .map_or(J::Null, |start| start.to_string().into()),
                ),
                (
                    "later",
                    owned.part.later.as_deref().map_or(J::Null, J::from),
                ),
                (
                    "protocols",
                    J::array(protocols(selection)?.iter().map(|p| p.as_str().into())),
                ),
            ]),
        ));
    }
    let doc = J::object(fields);
    let marker = doc.encode_bounded_line(limits.max_document_bytes)?;
    let mut staged = Staged::new(dest)?;
    staged.write(format.filename(), &bytes)?;
    staged.write(MARKER, marker.as_bytes())?;
    staged.publish()?;
    Ok(doc)
}
