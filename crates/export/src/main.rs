#![forbid(unsafe_code)]
use pcap_evidence_core::{
    cli::{self, usage, ArgCursor},
    hex,
    json::Json,
    Result,
};
use pcap_evidence_export::{
    export_session,
    packets::{session_packets, From, Page},
    parts::{is_later, resumed_parts, session_parts, Size},
    replay_session, retrieval_plan,
    selection::{verified_source, Member, Members, Options, Part, Selection, Sessions},
    source::{self, Local},
    writer::Format,
    Digest, Limits,
};
use pcap_evidence_index::{
    chain::{declaration::Declaration, Chain},
    cli_options, IndexConfig,
};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

const HELP: &str = r#"pcap-session — verified offline extraction and replay

pcap-session plan RUN SOURCE SESSION [OPTIONS]
pcap-session export-session RUN SOURCE DIRECTORY SESSION [OPTIONS]
pcap-session parts RUN SOURCE SESSION [--session SESSION] [--part-packets N]
    [--part-payload-bytes N] [--chain ... [--resume DIR] [--checkpoint DIR]]
    [LIMITS]
pcap-session packets RUN SOURCE SESSION [--from N | --from-ns TIME] [--count N]
    [--data-bytes N] [--chain ...] [LIMITS]
pcap-session replay-session DIRECTORY [--snapshot SHA256] [LIMITS]
pcap-session audit-source RUN SOURCE [--source-bytes N]

DIRECTORY must exist. A standalone RUN is a published pcap-index run directory.
For a rotation use --chain DECLARATION --revision N [--cursor-sequence N].
RUN then names the chain root and SOURCE contains 1.pcap, 2.pcap, ...
Pass the same index profile options as pcap-index chain. --members FIRST-LAST
reads only those files, as if the rotation ended with the last of them. The
receipts in a manifest name the files that an export follows from. The same
export needs no others.

Options: --session SESSION (repeatable), --include-ambiguous, --with-predecessors
         --part FIRST-LAST selects some packets of one long session, counted
         from 1 within it, and at least 32 more on either side. The manifest
         names the frames which belong to the part
         --start START is what `parts` says of the packets before that part. The
         replay then knows where the first message begins and which requests
         have no response yet, and is as certain as one of the whole session
         --later LATER is what `parts` says of the packets after that part:
         which of its requests got a response there, and whether the connection
         ended while one waited. The manifest passes it on
Parts:   divides each session into runs of at most 4096 packets and 14000
         payload bytes, or the numbers given, with the times of each run. A
         single larger packet is its own part. For Modbus on its usual ports
         `start` is what the packets before say, or `start_unverified` is why
         nothing certain follows from them. `later` or `later_unverified` say
         the same of the packets after. Writes one line for each session.
         --checkpoint DIR also writes a file named SESSION for each one, with
         what a later run needs of the files so far. With --resume DIR such a
         run reads only the files after that, and --members can leave out the
         others. The result is the same. Only the caller can know that the
         files of the earlier run did not change. A file that is too large for
         its use, or the first after 32 MiB of them, is not written, and
         --resume needs one for each session. Divide the others without it
Packets: lists 100 packets of one session, or --count N, from the first one, from
         place N within it, or from the first one at or after TIME, in
         nanoseconds since 1970. Each with its file, time, ends, lengths, TCP
         header and its first --data-bytes N bytes (none without it). `next` is
         where the next page begins. It reads only the packets of the page, and
         on the way to a time also those before it. --members can leave out other files
Ports:   --modbus-port N[,N...], --dnp3-port, --iec104-port: where the devices of
         this network listen, instead of the usual port. The manifest names them
         for the replay. Give the same ones to `parts` and `export-session`
Export:  --format pcapng|pcap-us|pcap-ns, --snapshot SHA256
Limits:  --max-packets N, --max-ranges N, --max-bytes N, --coalesce-bytes N,
         --fragment-candidates N, --metadata-records N, --document-bytes N
Verification covers the selected records. Use audit-source for a full reread.
"#;

fn index_root(dir: &Path) -> Result<&Path> {
    dir.parent()
        .and_then(Path::parent)
        .ok_or_else(|| usage("expected an index run directory"))
}

fn unique(seen: &mut BTreeSet<String>, flag: &str) -> Result<()> {
    if !seen.insert(flag.into()) {
        return Err(usage(format!("duplicate option: {flag}")));
    }
    Ok(())
}

fn snapshot(args: &mut ArgCursor) -> Result<Digest> {
    hex::decode_array(&args.text("snapshot digest")?)
        .ok_or_else(|| usage("expected a lowercase SHA-256 digest"))
}

fn limit(flag: &str, args: &mut ArgCursor, l: &mut Limits) -> Result<bool> {
    match flag {
        "--max-packets" => l.max_packets = args.parse(flag)?,
        "--max-ranges" => l.max_ranges = args.parse(flag)?,
        "--max-bytes" => l.max_bytes = args.parse(flag)?,
        "--coalesce-bytes" => l.coalesce_bytes = args.parse(flag)?,
        "--fragment-candidates" => l.max_fragment_candidates = args.parse(flag)?,
        "--metadata-records" => l.max_metadata_records = args.parse(flag)?,
        "--document-bytes" => l.max_document_bytes = args.parse(flag)?,
        _ => return Ok(false),
    }
    Ok(true)
}

fn audit(mut args: ArgCursor, l: &Limits) -> Result<Json> {
    let dir = args.path("run directory")?.canonicalize()?;
    let source = args.path("source")?;
    let bytes = match args.next_text("option")?.as_deref() {
        Some("--source-bytes") => args.parse("source bytes")?,
        Some(_) => return Err(usage("audit-source accepts only --source-bytes")),
        None => l.max_bytes,
    };
    args.finish()?;
    let index = verified_source(&dir, l)?.range_index(l)?;
    let mut store = Local::new(index_root(&dir)?);
    store.original(index.object(), &source)?;
    source::audit(
        &store,
        index.object(),
        index.source_bytes(),
        index.source_sha256(),
        bytes,
    )
}

fn replay(mut args: ArgCursor, l: &mut Limits) -> Result<Json> {
    let dir = args.path("export directory")?;
    let mut pin = None;
    let mut seen = BTreeSet::new();
    while let Some(flag) = args.next_text("option")? {
        unique(&mut seen, &flag)?;
        if flag == "--snapshot" {
            pin = Some(snapshot(&mut args)?)
        } else if !matches!(
            flag.as_str(),
            "--max-packets" | "--max-bytes" | "--document-bytes"
        ) || !limit(&flag, &mut args, l)?
        {
            return Err(usage(format!("unknown replay option {flag}")));
        }
    }
    replay_session(&dir, pin, l)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Task {
    Plan,
    Export,
    Parts,
    Packets,
}

fn part(text: &str) -> Result<Part> {
    text.split_once('-')
        .and_then(|(first, last)| {
            Some(Part {
                first: first.parse().ok()?,
                last: last.parse().ok()?,
                start: None,
                later: None,
            })
        })
        .filter(|part| 0 < part.first && part.first <= part.last)
        .ok_or_else(|| usage("--part takes FIRST-LAST, counted from 1"))
}

fn members(text: &str) -> Result<Members> {
    text.split_once('-')
        .and_then(|(first, last)| Some(first.parse().ok()?..=last.parse().ok()?))
        .filter(|members| !members.is_empty() && *members.start() > 0)
        .ok_or_else(|| usage("--members takes FIRST-LAST, counted from 1"))
}

fn open_chain(
    dir: &Path,
    declaration: Declaration,
    profile: Vec<String>,
    metadata_records: Option<usize>,
    sequence: Option<u64>,
) -> Result<Chain> {
    let first = declaration.members.first();
    let first = first.ok_or_else(|| usage("empty chain"))?;
    let mut config = IndexConfig::new(first.object.clone());
    let mut profile = ArgCursor::new(profile);
    while let Some(flag) = profile.next_text("index option")? {
        cli_options::option(&mut config, &mut profile, &flag)?;
    }
    if let Some(records) = metadata_records {
        config.max_metadata_records = records;
    }
    Chain::open_at(dir, declaration, config, sequence)
}

fn store<'a>(
    root: &Path,
    source: &Path,
    members: impl IntoIterator<Item = &'a Member>,
) -> Result<Local> {
    let mut store = Local::new(root);
    for m in members {
        let path = if m.number == 0 {
            source.into()
        } else {
            source.join(format!("{}.pcap", m.number))
        };
        store.original(&m.object, &path)?;
    }
    Ok(store)
}

/// The most that one state may take, and all that one run writes.
const STATE_BYTES: u64 = 16 << 20;
const STATES_BYTES: usize = 32 << 20;

/// The states of an earlier run, one file for each session.
fn read_states(directory: &Path, sessions: &[String]) -> Result<Vec<Option<Vec<u8>>>> {
    let read = |session: &String| {
        let mut state = Vec::new();
        let file = File::open(directory.join(session))?;
        file.take(STATE_BYTES + 1).read_to_end(&mut state)?;
        Ok(Some(state))
    };
    sessions.iter().map(read).collect()
}

/// Divide each session, from where `resume` stopped, and leave what a later run needs.
fn divide(
    sessions: Sessions,
    store: &Local,
    size: Size,
    [resume, checkpoint]: [Option<PathBuf>; 2],
    ids: &[String],
    l: &Limits,
) -> Result<Vec<Json>> {
    let states = match resume {
        Some(directory) => read_states(&directory, ids)?,
        None => vec![None; ids.len()],
    };
    let mut left = STATES_BYTES;
    let mut documents = Vec::new();
    for (plan, id) in resumed_parts(sessions, store, size, l, &states)?
        .into_iter()
        .zip(ids)
    {
        if let (Some(directory), Some(state)) = (&checkpoint, &plan.state) {
            // Without its state a session is divided from its start the next time.
            if state.len() as u64 <= STATE_BYTES && state.len() <= left {
                left -= state.len();
                fs::write(directory.join(id), state)?;
            }
        }
        documents.push(plan.document);
    }
    Ok(documents)
}

fn select(mut args: ArgCursor, task: Task, l: &mut Limits) -> Result<Vec<Json>> {
    let dir = args.path("run directory")?.canonicalize()?;
    let source = args.path("source")?;
    let dest = (task == Task::Export)
        .then(|| args.path("export directory"))
        .transpose()?;
    let selects = matches!(task, Task::Plan | Task::Export);
    let mut options = Options {
        sessions: vec![args.text("session")?],
        ..Default::default()
    };
    let mut size = Size::default();
    let mut page = Page::default();
    let (mut revision, mut sequence, mut pin) = (None, None, None);
    let (mut start, mut later) = (None, None);
    let (mut resume, mut checkpoint) = (None, None);
    let mut format = Format::default();
    let mut chain = None;
    let mut profile = Vec::new();
    let mut seen = BTreeSet::new();
    while let Some(flag) = args.next_text("option")? {
        if flag.ends_with("-port") {
            let first = seen.insert(flag.clone());
            let ports = args.text("ports")?;
            if options.ports.option(&flag, &ports, first)? {
                continue;
            }
            return Err(usage(format!("unknown option {flag}")));
        }
        if flag != "--session" {
            unique(&mut seen, &flag)?;
        }
        match flag.as_str() {
            "--part-packets" if task == Task::Parts => size.packets = args.parse(&flag)?,
            "--part-payload-bytes" if task == Task::Parts => {
                size.payload_bytes = args.parse(&flag)?
            }
            "--resume" if task == Task::Parts => resume = Some(args.path("states")?),
            "--checkpoint" if task == Task::Parts => checkpoint = Some(args.path("states")?),
            "--from" | "--from-ns" if seen.contains("--from") && seen.contains("--from-ns") => {
                return Err(usage("--from and --from-ns exclude each other"))
            }
            "--from" if task == Task::Packets => page.from = From::Packet(args.parse(&flag)?),
            "--from-ns" if task == Task::Packets => page.from = From::Time(args.parse(&flag)?),
            "--count" if task == Task::Packets => page.count = args.parse(&flag)?,
            "--data-bytes" if task == Task::Packets => page.data_bytes = args.parse(&flag)?,
            "--session" if task != Task::Packets => options.sessions.push(args.text("session")?),
            "--with-predecessors" if selects => options.with_predecessors = true,
            "--include-ambiguous" if selects => options.include_ambiguous = true,
            "--part" if selects => options.part = Some(part(&args.text("part")?)?),
            "--start" if selects => {
                let text = args.text("start")?;
                let known = text
                    .parse()
                    .map_err(|()| usage("--start takes a start from parts"))?;
                start = Some(known);
            }
            "--later" if selects => {
                let text = args.text("later")?;
                if !is_later(&text) {
                    return Err(usage("--later takes what parts says in `later`"));
                }
                later = Some(text);
            }
            "--members" => options.members = Some(members(&args.text("members")?)?),
            "--format" if dest.is_some() => {
                format = Format::parse(&args.text("format")?)
                    .map_err(|_| usage("unknown export format"))?
            }
            "--snapshot" if dest.is_some() => pin = Some(snapshot(&mut args)?),
            "--chain" => chain = Some(Declaration::read(&args.path("chain declaration")?)?),
            "--revision" => revision = Some(args.parse("chain revision")?),
            "--cursor-sequence" => sequence = Some(args.parse("cursor sequence")?),
            _ if limit(&flag, &mut args, l)? => {}
            _ => {
                let boolean = matches!(flag.as_str(), "--strict-checksums" | "--evidence");
                profile.push(flag);
                if !boolean {
                    profile.push(args.text("index option value")?);
                }
            }
        }
    }
    match &mut options.part {
        Some(part) => (part.start, part.later) = (start, later),
        None if start.is_some() || later.is_some() => {
            return Err(usage("--start and --later belong to a --part"))
        }
        None => {}
    }
    if options.part.is_some()
        && (options.sessions.len() > 1 || options.with_predecessors || options.include_ambiguous)
    {
        return Err(usage("--part selects from one session alone"));
    }
    options.ports.config()?;
    let root = if chain.is_some() {
        dir.as_path()
    } else {
        index_root(&dir)?
    };
    let chain = if let Some(declaration) = chain {
        let revision = revision.ok_or_else(|| usage("--chain requires --revision"))?;
        let records = seen
            .contains("--metadata-records")
            .then_some(l.max_metadata_records);
        Some((
            open_chain(&dir, declaration, profile, records, sequence)?,
            revision,
        ))
    } else if revision.is_some()
        || sequence.is_some()
        || options.members.is_some()
        || resume.is_some()
        || checkpoint.is_some()
        || !profile.is_empty()
    {
        return Err(usage("unknown option or chain options without --chain"));
    } else {
        None
    };
    if !selects {
        let ids = &options.sessions;
        let sessions = match &chain {
            Some((chain, revision)) => {
                Sessions::chain(chain, *revision, sequence, options.members, ids, l)?
            }
            None => Sessions::single(&dir, ids, l)?,
        };
        let sessions = sessions.on(options.ports);
        let store = store(root, &source, sessions.members())?;
        if task == Task::Packets {
            return Ok(vec![session_packets(sessions, &store, page, l)?]);
        }
        if resume.is_none() && checkpoint.is_none() {
            return session_parts(sessions, &store, size, l);
        }
        return divide(sessions, &store, size, [resume, checkpoint], ids, l);
    }
    let selection = match &chain {
        Some((chain, revision)) => Selection::chain(chain, *revision, sequence, &options, l)?,
        None => Selection::single(&dir, &options, l)?,
    };
    let store = store(root, &source, selection.members())?;
    Ok(vec![match dest {
        Some(directory) => export_session(&selection, &store, &directory, format, pin, l)?,
        None => retrieval_plan(&selection, &store, l)?,
    }])
}

fn run() -> Result<()> {
    let args = cli::text_args()?;
    if args.is_empty() || args == ["--help"] {
        print!("{HELP}");
        return Ok(());
    }
    let mut args = ArgCursor::new(args);
    let mut limits = Limits::default();
    let lines = match args.text("command")?.as_str() {
        "plan" => select(args, Task::Plan, &mut limits)?,
        "export-session" => select(args, Task::Export, &mut limits)?,
        "parts" => select(args, Task::Parts, &mut limits)?,
        "packets" => select(args, Task::Packets, &mut limits)?,
        "replay-session" => vec![replay(args, &mut limits)?],
        "audit-source" => vec![audit(args, &limits)?],
        _ => return Err(usage("unknown command; use --help")),
    };
    let mut out = std::io::stdout().lock();
    for line in lines {
        out.write_all(
            line.encode_bounded_line(limits.max_document_bytes)?
                .as_bytes(),
        )?;
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => cli::fail(&e),
    }
}
