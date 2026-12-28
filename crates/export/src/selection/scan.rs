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

/// The run of members which the selection follows from. Whatever comes after it changes
/// nothing, unless a selected session goes on there.
#[derive(Default)]
struct Basis {
    first: Option<u32>,
    last: u32,
}

impl Basis {
    fn from(&mut self, number: u32) {
        self.first = Some(self.first.map_or(number, |n| n.min(number)));
    }

    fn to(&mut self, number: u32) {
        self.last = self.last.max(number);
    }
}

/// The missing members before one.
#[derive(Clone, Default)]
struct Gaps {
    /// The first of those directly before it.
    first: Option<u32>,
    /// There are more directly before the first member that is read.
    more: bool,
    /// The last run of them, however long ago it was.
    last: Option<Members>,
    /// That run began before the first member that is read.
    cut: bool,
}

struct Scan<'a> {
    request: &'a Requested,
    spans: BTreeMap<String, Span>,
    boundaries: Vec<Boundary>,
    basis: Basis,
    /// Predecessors that are not selected themselves, once their end was read.
    ended: BTreeSet<String>,
    window: Option<Window>,
    between: Between,
    /// Whether a member is missing before the first one that is read.
    hidden: &'a dyn Fn() -> Result<bool>,
}

impl Scan<'_> {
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

    /// The session ends here, at a break. If it is the predecessor of a selected one, that
    /// one needs to know.
    fn end(&mut self, number: u32, id: &str, selected: bool) {
        if selected {
            self.basis.to(number);
        } else {
            self.basis.from(number);
            self.ended.insert(id.into());
        }
    }

    fn birth(
        &mut self,
        at: At,
        id: &str,
        row: &Receipt<'_>,
        gaps: &Gaps,
        boundary: Option<&'static str>,
        budget: &mut Budget<'_>,
    ) -> Result<()> {
        let (number, start) = at;
        if self.window.as_ref().is_some_and(Window::later) {
            // Such a part does not follow from anything before the birth. The caller may have
            // left that out.
            return Ok(());
        }
        self.basis.from(gaps.first.unwrap_or(number));
        if gaps.more {
            return Err(bad("export_members"));
        }
        let linked = row.raw("possible_predecessor")? != "null";
        if row.raw("tcp")? != "null" && row.raw("tcp.midstream")? == "true" {
            self.mark(budget, number, start, id, "midstream_start")?;
            // No session was there that a gap could end. So the connection was open in the last
            // missing members, or before the capture, and silent since. Its request can be there.
            if !linked {
                if gaps.cut {
                    return Err(bad("export_members"));
                }
                if let Some(last) = &gaps.last {
                    self.basis.from(*last.start());
                    for missing in last.clone() {
                        self.mark(budget, missing, 0, id, "chain_gap")?;
                    }
                } else if (self.hidden)()? {
                    return Err(bad("export_members"));
                }
            }
            // The same if the clock was set back before this member.
            if let Some(boundary) = boundary.filter(|_| !linked) {
                self.mark(budget, number, 0, id, boundary)?;
            }
        }
        if linked {
            let prior = row.string("possible_predecessor")?;
            if self.request.selected.contains(&prior) {
                let birth = decimal(row, "birth_frame")?;
                if self.spans.get(&prior).is_none_or(|s| s.birth >= birth) {
                    return Err(bad("export_session_link"));
                }
                self.mark(budget, number, start, id, "session_link")?;
            } else if !self.ended.contains(&prior) {
                return Err(bad("export_members"));
            }
        }
        Ok(())
    }

    fn sessions(&mut self, input: &mut Input, gaps: &Gaps, budget: &mut Budget<'_>) -> Result<()> {
        let request = self.request;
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
                    self.end(number, &id, selected);
                    return self.mark(budget, number, 0, affected, "chain_gap");
                }
                if number != 0 && decimal(row, "frame_base")? != input.base {
                    return Err(bad("export_frame_base"));
                }
                let reason = row.string("end.reason")?;
                if matches!(&*reason, "ledger_cut" | "chain_boundary") {
                    self.end(number, &id, selected);
                }
                match &*reason {
                    "ledger_cut" => {
                        let frame = decimal(row, "end.frame")?
                            .checked_sub(input.base)
                            .filter(|f| *f > 0 && *f <= input.count)
                            .ok_or_else(|| bad("export_cut"))?;
                        self.mark(budget, number, frame, affected, "cut_by_budget")?;
                    }
                    // Where the clock was set back, or where a later packet did not go on there.
                    "chain_boundary" => self.mark(budget, number, 0, affected, "time_reversal")?,
                    _ => {}
                }
                if !selected {
                    return Ok(());
                }
                let first = decimal(row, "first_frame")?;
                let last = decimal(row, "last_frame")?;
                let birth = decimal(row, "birth_frame")?;
                let count = decimal(row, "frames.count")?;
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
                    if number != 0 && row.raw("birth_member")? != number.to_string() {
                        // Only a part can do without the start of its session.
                        let before = (self.window.as_mut())
                            .zip(packets(row)?.checked_sub(count))
                            .is_some_and(|(window, before)| window.skip(before));
                        if !before {
                            return Err(bad("export_members"));
                        }
                    } else {
                        let start = first
                            .checked_sub(input.base)
                            .filter(|f| *f > 0)
                            .ok_or_else(|| bad("export_session_birth"))?;
                        self.birth((number, start), &id, row, gaps, input.boundary, budget)?;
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
                let part = match &mut self.window {
                    Some(window) => {
                        if window.passed + count != packets(row)? {
                            return Err(bad("export_session_packets"));
                        }
                        // Where a part starts, so that nothing before it counts.
                        if window.ahead() {
                            if let Some(span) = self.spans.get_mut(&id) {
                                span.row = text.into();
                            }
                        }
                        window.next(number, count)
                    }
                    None => 0..count,
                };
                if count > 0 {
                    self.basis.to(number);
                }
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

    /// What the selection follows from: the receipts of its members, from the first to the
    /// last that it needs. Each of them seals all members before it as well.
    fn pins(&self, inputs: &mut [Input], source: [(&'static str, Json); 2]) -> Result<Json> {
        let part = self.window.as_ref();
        let first = part.and_then(|w| w.members.0).or(self.basis.first);
        let last = part.and_then(|w| w.members.1).unwrap_or(self.basis.last);
        let basis = first.ok_or_else(|| bad("export_members"))?..=last;
        let receipts = inputs
            .iter_mut()
            .filter(|input| basis.contains(&input.member.number))
            .map(|input| std::mem::replace(&mut input.pin, Json::Null))
            .collect();
        let [point, epoch] = source;
        Ok(Json::object([
            point,
            epoch,
            ("receipts", Json::Array(receipts)),
        ]))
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
                            // The connection showed by its numbers that it went on.
                            Some("time_reversal") if prior == id => "member_boundary",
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
                            self.basis.to(n);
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

/// The packets of a session up to the end of this member.
pub(super) fn packets(row: &Receipt<'_>) -> Result<u64> {
    let [a, b] = ["initiator", "responder"].map(|side| decimal(row, &format!("packets.{side}")));
    a?.checked_add(b?)
        .ok_or_else(|| bad("export_session_packets"))
}

pub(super) fn select(
    mut inputs: Vec<Input>,
    options: &Options,
    source: [(&'static str, Json); 2],
    hidden: &dyn Fn() -> Result<bool>,
    budget: &mut Budget<'_>,
) -> Result<Selection> {
    let whole = options.with_predecessors || options.include_ambiguous;
    if options.part.is_some() && (whole || options.sessions.len() != 1) {
        return Err(bad("export_part"));
    }
    let request = requested(&inputs, options, budget)?;
    let mut scan = Scan {
        request: &request,
        window: options.part.clone().map(Window::new).transpose()?,
        spans: BTreeMap::new(),
        boundaries: Vec::new(),
        basis: Basis::default(),
        ended: BTreeSet::new(),
        between: Between::default(),
        hidden,
    };
    let mut gaps = Gaps::default();
    for input in &mut inputs {
        gaps.more |= input.follows_gap;
        scan.sessions(input, &gaps, budget)?;
        let number = input.member.number;
        if input.boundary == Some("chain_gap") {
            if gaps.first.is_none() {
                gaps.cut = gaps.more;
            }
            let first = *gaps.first.get_or_insert(number);
            gaps.last = Some(first..=number);
        } else {
            (gaps.first, gaps.more) = (None, false);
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
    let pins = scan.pins(&mut inputs, source)?;
    pins.encoded_len_bounded(budget.limits.max_document_bytes)?;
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
        ports: options.ports.clone(),
    })
}
