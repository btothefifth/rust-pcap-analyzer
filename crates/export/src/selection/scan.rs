use super::*;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

pub(super) fn rows(
    path: &Path,
    limit: usize,
    mut visit: impl FnMut(&str, &Receipt<'_>) -> Result<()>,
) -> Result<()> {
    let mut file = BufReader::new(File::open(path)?);
    let mut bytes = Vec::new();
    loop {
        bytes.clear();
        if file
            .by_ref()
            .take((limit as u64).saturating_add(1))
            .read_until(b'\n', &mut bytes)?
            == 0
        {
            return Ok(());
        }
        if bytes.len() > limit {
            return Err(Error::limit("export_selection_bytes"));
        }
        if bytes.pop() != Some(b'\n') {
            return Err(bad("export_index_row"));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| bad("export_index_row"))?;
        visit(text, &Receipt::parse(text)?)?;
    }
}

struct Requested {
    selected: BTreeSet<String>,
    // A selected successor still needs the cause of the break even if
    // the caller did not request the predecessor's packets.
    prior: BTreeMap<String, String>,
}

fn requested(inputs: &[Input], options: &Options, budget: &mut Budget<'_>) -> Result<Requested> {
    if options.sessions.is_empty() || options.sessions.iter().any(|id| !hex::is_digest(id)) {
        return Err(bad("export_sessions"));
    }
    budget.charge(options.sessions.len().saturating_mul(64))?;
    let mut selected: BTreeSet<_> = options.sessions.iter().cloned().collect();
    let mut links = BTreeMap::new();
    for input in inputs {
        if input.boundary == Some("chain_gap") {
            continue;
        }
        rows(
            &input.member.directory.join(SESSIONS),
            budget.limits.max_document_bytes,
            |_, row| {
                if row.raw("possible_predecessor")? == "null" {
                    return Ok(());
                }
                let id = row.string("identity")?;
                if options.with_predecessors || selected.contains(&id) {
                    let previous = row.string("possible_predecessor")?;
                    if !hex::is_digest(&previous) || !hex::is_digest(&id) {
                        return Err(bad("export_session_link"));
                    }
                    if let Some(known) = links.get(&id) {
                        if *known != previous {
                            return Err(bad("export_session_link"));
                        }
                    } else {
                        budget.charge(128)?;
                        links.insert(id, previous);
                    }
                }
                Ok(())
            },
        )?;
    }
    if options.with_predecessors {
        for id in &options.sessions {
            let mut next = id;
            while let Some(prior) = links.get(next) {
                if !selected.insert(prior.clone()) {
                    break;
                }
                next = prior;
            }
        }
    }
    let prior = links
        .into_iter()
        .filter_map(|(id, p)| (selected.contains(&id) && !selected.contains(&p)).then_some((p, id)))
        .collect();
    Ok(Requested { selected, prior })
}

struct Span {
    first: u64,
    last: u64,
    birth: u64,
    row: String,
}

#[derive(Default)]
struct Scan {
    spans: BTreeMap<String, Span>,
    boundaries: Vec<Boundary>,
    window: Option<Window>,
    between: Between,
}

impl Scan {
    fn mark(
        &mut self,
        budget: &mut Budget<'_>,
        number: u32,
        frame: u64,
        session: &str,
        reason: &'static str,
    ) -> Result<()> {
        budget.charge(128)?;
        self.boundaries.push(Boundary {
            member: number,
            frame,
            session: session.into(),
            reason,
        });
        Ok(())
    }

    fn sessions(
        &mut self,
        input: &mut Input,
        request: &Requested,
        first_gap: Option<u32>,
        budget: &mut Budget<'_>,
    ) -> Result<()> {
        let member = &mut input.member;
        let number = member.number;
        let gap = input.boundary == Some("chain_gap");
        let mut frames = if gap {
            None
        } else {
            Some(File::open(member.directory.join(SESSION_FRAMES))?)
        };
        rows(
            &member.directory.join(SESSIONS),
            budget.limits.max_document_bytes,
            |text, row| {
                let id = row.string("identity")?;
                let selected = request.selected.contains(&id);
                let Some(affected) = (if selected {
                    Some(&id)
                } else {
                    request.prior.get(&id)
                }) else {
                    return Ok(());
                };
                if gap {
                    return self.mark(budget, number, 0, affected, "chain_gap");
                }
                if number != 0 && decimal(row, "frame_base")? != input.base {
                    return Err(bad("export_frame_base"));
                }
                match row.string("end.reason")?.as_str() {
                    "ledger_cut" => {
                        let frame = decimal(row, "end.frame")?
                            .checked_sub(input.base)
                            .filter(|f| *f > 0 && *f <= input.count)
                            .ok_or_else(|| bad("export_cut"))?;
                        self.mark(budget, number, frame, affected, "cut_by_budget")?;
                    }
                    "chain_boundary" => self.mark(
                        budget,
                        number,
                        0,
                        affected,
                        input.boundary.ok_or_else(|| bad("export_boundary"))?,
                    )?,
                    _ => {}
                }
                if !selected {
                    return Ok(());
                }
                let first = decimal(row, "first_frame")?;
                let last = decimal(row, "last_frame")?;
                let birth = decimal(row, "birth_frame")?;
                if first == 0 || first > birth || birth > last || last > input.base + input.count {
                    return Err(bad("export_session_span"));
                }
                if let Some(span) = self.spans.get_mut(&id) {
                    if span.birth != birth {
                        return Err(bad("export_session_birth"));
                    }
                    span.first = span.first.min(first);
                    span.last = span.last.max(last);
                } else {
                    let start = first
                        .checked_sub(input.base)
                        .filter(|f| *f > 0)
                        .ok_or_else(|| bad("export_session_birth"))?;
                    budget.charge(text.len())?;
                    self.spans.insert(
                        id.clone(),
                        Span {
                            first,
                            last,
                            birth,
                            row: text.into(),
                        },
                    );
                    if row.raw("tcp")? != "null" && row.raw("tcp.midstream")? == "true" {
                        self.mark(budget, number, start, &id, "midstream_start")?;
                        // A missing first member has no session to close. Keep
                        // the preceding gap on the midstream birth itself.
                        if let Some(first) = first_gap {
                            if row.raw("possible_predecessor")? == "null" {
                                for missing in first..number {
                                    self.mark(budget, missing, 0, &id, "chain_gap")?;
                                }
                            }
                        }
                    }
                    if row.raw("possible_predecessor")? != "null" {
                        let prior = row.string("possible_predecessor")?;
                        if request.selected.contains(&prior) {
                            if self.spans.get(&prior).is_none_or(|s| s.birth >= birth) {
                                return Err(bad("export_session_link"));
                            }
                            self.mark(budget, number, start, &id, "session_link")?;
                        }
                    }
                }
                if number > 0 && row.raw("coverage")? == "\"sequence_gap\"" {
                    self.mark(budget, number, 0, &id, "sequence_gap")?;
                }
                budget.charge(text.len())?;
                member.scopes.insert(id.clone(), text.into());
                let file = frames.as_mut().ok_or_else(|| bad("export_frames"))?;
                let offset = decimal(row, "frames.offset")?
                    .checked_mul(8)
                    .ok_or_else(|| bad("export_frames"))?;
                let count = decimal(row, "frames.count")?;
                let part = self.window.as_ref().map_or(0..count, |w| w.next(count));
                let offset = part
                    .start
                    .checked_mul(8)
                    .and_then(|skipped| offset.checked_add(skipped))
                    .ok_or_else(|| bad("export_frames"))?;
                file.seek(SeekFrom::Start(offset))?;
                for _ in part {
                    budget.packet()?;
                    let mut raw = [0; 8];
                    file.read_exact(&mut raw)?;
                    let frame = u64::from_le_bytes(raw);
                    if frame == 0
                        || frame > input.count
                        || !(first..=last).contains(&(input.base + frame))
                    {
                        return Err(bad("export_frame"));
                    }
                    if member
                        .frames
                        .insert(
                            frame,
                            Choice {
                                sessions: vec![id.clone()],
                                candidate_only: false,
                            },
                        )
                        .is_some()
                    {
                        return Err(bad("export_frame_owner"));
                    }
                    if let Some(window) = &mut self.window {
                        window.visit((number, frame), input.base + frame);
                    }
                }
                if let Some(window) = &mut self.window {
                    window.passed += count;
                }
                Ok(())
            },
        )
    }

    /// Leave out what the scan found beyond the packets it read for a part.
    fn narrow(&mut self) -> Result<()> {
        let Some(window) = &self.window else {
            return Ok(());
        };
        let (between, [first, last]) = window.between()?;
        for span in self.spans.values_mut() {
            span.first = first.unwrap_or(span.first);
            span.last = last.unwrap_or(span.last);
        }
        self.boundaries.retain(|b| between.holds(b.member, b.frame));
        self.between = between;
        Ok(())
    }

    // Breaks apply to the entire packet scope even when separate selected
    // sessions have no predecessor link. A second consecutive gap has no
    // closure row, but is still a missing member in the scope's coverage.
    fn transitions(&mut self, inputs: &[Input], budget: &mut Budget<'_>) -> Result<()> {
        if inputs.len() < 2 {
            return Ok(());
        }
        let mut scopes = BTreeMap::new();
        for (id, span) in &self.spans {
            let scope = crate::fragments::scope_key(&span.row)?;
            scopes.insert(
                id.clone(),
                pcap_evidence_core::sha256::digest(scope.as_bytes()),
            );
        }
        let mut previous = BTreeMap::new();
        for (i, input) in inputs.iter().enumerate() {
            for choice in input.member.frames.values() {
                let id = choice
                    .sessions
                    .first()
                    .ok_or_else(|| bad("export_session_missing"))?;
                let key = scopes
                    .get(id)
                    .ok_or_else(|| bad("export_session_missing"))?;
                if let Some((last, prior)) = previous.insert(*key, (i, id)) {
                    for j in last + 1..=i {
                        let reason = match inputs[j].boundary {
                            Some(reason) => reason,
                            None if inputs[j - 1].boundary == Some("chain_gap") => continue,
                            None => "member_boundary",
                        };
                        self.mark(budget, inputs[j].member.number, 0, prior, reason)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn unassigned(
        &mut self,
        input: &mut Input,
        include: bool,
        budget: &mut Budget<'_>,
    ) -> Result<()> {
        if input.boundary == Some("chain_gap") {
            return Ok(());
        }
        let member = &mut input.member;
        let n = member.number;
        let base = input.base;
        rows(
            &member.directory.join(UNASSIGNED),
            budget.limits.max_document_bytes,
            |_, row| {
                let frame = decimal(row, "frame")?;
                if frame == 0 || frame > input.count {
                    return Err(bad("export_frame"));
                }
                let reason = row.string("reason")?;
                if !self.between.holds(n, frame) {
                    return Ok(());
                }
                if reason == "ambiguous_tcp_generation" {
                    let mut ids = Vec::new();
                    for i in 0..row.array_len("candidate_sessions")? {
                        let id = row.string(&format!("candidate_sessions.{i}"))?;
                        if self.spans.contains_key(&id) {
                            if include {
                                budget.charge(id.len())?;
                                ids.push(id);
                            } else {
                                self.mark(budget, n, frame, &id, "ambiguous_excluded")?;
                            }
                        }
                    }
                    if !ids.is_empty() {
                        budget.packet()?;
                        if member
                            .frames
                            .insert(
                                frame,
                                Choice {
                                    sessions: ids,
                                    candidate_only: true,
                                },
                            )
                            .is_some()
                        {
                            return Err(bad("export_frame_owner"));
                        }
                    }
                } else if reason.starts_with("fragment_") {
                    let mut ids = Vec::new();
                    for (id, span) in &self.spans {
                        if (span.first..=span.last).contains(&(base + frame)) {
                            if ids.is_empty() {
                                if budget.fragments >= budget.limits.max_fragment_candidates {
                                    return Err(Error::limit("export_fragment_candidates"));
                                }
                                budget.fragments += 1;
                            }
                            budget.charge(id.len())?;
                            ids.push(id.clone());
                            if !member.scopes.contains_key(id) {
                                budget.charge(span.row.len())?;
                                member.scopes.insert(id.clone(), span.row.clone());
                            }
                        }
                    }
                    if !ids.is_empty() {
                        member.fragments.insert(frame, ids);
                    }
                }
                Ok(())
            },
        )
    }
}

pub(super) fn select(
    mut inputs: Vec<Input>,
    options: &Options,
    pins: Json,
    budget: &mut Budget<'_>,
) -> Result<Selection> {
    let whole = options.with_predecessors || options.include_ambiguous;
    if options.part.is_some() && (whole || options.sessions.len() != 1) {
        return Err(bad("export_part"));
    }
    let request = requested(&inputs, options, budget)?;
    let mut scan = Scan {
        window: options.part.map(Window::new).transpose()?,
        ..Default::default()
    };
    let mut first_gap = None;
    for input in &mut inputs {
        scan.sessions(input, &request, first_gap, budget)?;
        if input.boundary == Some("chain_gap") {
            first_gap.get_or_insert(input.member.number);
        } else {
            first_gap = None;
        }
    }
    if scan.spans.len() != request.selected.len() {
        return Err(bad("export_session_missing"));
    }
    scan.narrow()?;
    for input in &mut inputs {
        scan.unassigned(input, options.include_ambiguous, budget)?;
    }
    scan.transitions(&inputs, budget)?;
    let mut sessions: Vec<_> = scan.spans.into_iter().collect();
    sessions.sort_by_key(|(_, span)| span.birth);
    scan.boundaries.sort();
    scan.boundaries.dedup();
    let excluded = scan
        .boundaries
        .iter()
        .filter(|b| b.reason == "ambiguous_excluded")
        .cloned()
        .collect();
    let members = inputs
        .into_iter()
        .map(|input| input.member)
        .filter(|m| !m.frames.is_empty() || !m.fragments.is_empty())
        .collect();
    Ok(Selection {
        members,
        sessions: sessions.into_iter().map(|(id, _)| id).collect(),
        pins,
        boundaries: scan.boundaries,
        excluded,
        window: scan.window,
    })
}
