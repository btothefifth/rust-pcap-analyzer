#![forbid(unsafe_code)]
use pcap_evidence_core::{
    cli::{self, usage, ArgCursor},
    hex,
    json::Json,
    Result,
};
use pcap_evidence_export::{
    export_session, replay_session, retrieval_plan,
    selection::{verified_source, Options, Selection},
    source::{self, Local},
    writer::Format,
    Digest, Limits,
};
use pcap_evidence_index::{
    chain::{declaration::Declaration, Chain},
    cli_options, IndexConfig,
};
use std::{collections::BTreeSet, io::Write, path::Path, process::ExitCode};

const HELP: &str = r#"pcap-session — verified offline extraction and replay

pcap-session plan RUN SOURCE SESSION [OPTIONS]
pcap-session export-session RUN SOURCE DIRECTORY SESSION [OPTIONS]
pcap-session replay-session DIRECTORY [--snapshot SHA256] [LIMITS]
pcap-session audit-source RUN SOURCE [--source-bytes N]

DIRECTORY must exist. A standalone RUN is a published pcap-index run directory.
For a rotation use --chain DECLARATION --revision N [--cursor-sequence N].
RUN then names the chain root and SOURCE contains 1.pcap, 2.pcap, ...
Pass the same index profile options as pcap-index chain.

Options: --session SESSION (repeatable), --include-ambiguous, --with-predecessors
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

fn select(mut args: ArgCursor, export: bool, l: &mut Limits) -> Result<Json> {
    let dir = args.path("run directory")?.canonicalize()?;
    let source = args.path("source")?;
    let dest = export.then(|| args.path("export directory")).transpose()?;
    let mut options = Options {
        sessions: vec![args.text("session")?],
        ..Default::default()
    };
    let (mut revision, mut sequence, mut pin) = (None, None, None);
    let mut format = Format::default();
    let mut chain = None;
    let mut profile = Vec::new();
    let mut seen = BTreeSet::new();
    while let Some(flag) = args.next_text("option")? {
        if flag != "--session" {
            unique(&mut seen, &flag)?;
        }
        match flag.as_str() {
            "--session" => options.sessions.push(args.text("session")?),
            "--with-predecessors" => options.with_predecessors = true,
            "--include-ambiguous" => options.include_ambiguous = true,
            "--format" if export => {
                format = Format::parse(&args.text("format")?)
                    .map_err(|_| usage("unknown export format"))?
            }
            "--snapshot" if export => pin = Some(snapshot(&mut args)?),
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
    let (selection, root) = if let Some(declaration) = chain {
        let revision = revision.ok_or_else(|| usage("--chain requires --revision"))?;
        let mut config = IndexConfig::new(
            declaration
                .members
                .first()
                .ok_or_else(|| usage("empty chain"))?
                .object
                .clone(),
        );
        let mut profile = ArgCursor::new(profile);
        while let Some(flag) = profile.next_text("index option")? {
            cli_options::option(&mut config, &mut profile, &flag)?;
        }
        if seen.contains("--metadata-records") {
            config.max_metadata_records = l.max_metadata_records;
        }
        let chain = Chain::open(&dir, declaration, config)?;
        (
            Selection::chain(&chain, revision, sequence, &options, l)?,
            dir.as_path(),
        )
    } else {
        if revision.is_some() || sequence.is_some() || !profile.is_empty() {
            return Err(usage("unknown option or chain options without --chain"));
        }
        (Selection::single(&dir, &options, l)?, index_root(&dir)?)
    };
    let mut store = Local::new(root);
    for m in selection.members() {
        let path = if m.number == 0 {
            source.clone()
        } else {
            source.join(format!("{}.pcap", m.number))
        };
        store.original(&m.object, &path)?;
    }
    match dest {
        Some(directory) => export_session(&selection, &store, &directory, format, pin, l),
        None => retrieval_plan(&selection, &store, l),
    }
}

fn run() -> Result<()> {
    let args = cli::text_args()?;
    if args.is_empty() || args == ["--help"] {
        print!("{HELP}");
        return Ok(());
    }
    let mut args = ArgCursor::new(args);
    let mut limits = Limits::default();
    let result = match args.text("command")?.as_str() {
        "plan" => select(args, false, &mut limits)?,
        "export-session" => select(args, true, &mut limits)?,
        "replay-session" => replay(args, &mut limits)?,
        "audit-source" => audit(args, &limits)?,
        _ => return Err(usage("unknown command; use --help")),
    };
    std::io::stdout().lock().write_all(
        result
            .encode_bounded_line(limits.max_document_bytes)?
            .as_bytes(),
    )?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => cli::fail(&e),
    }
}
