#![forbid(unsafe_code)]
mod follow;
use pcap_evidence_core::{
    cli::{self, usage, ArgCursor},
    hex,
    json::Json as J,
    Result,
};
use pcap_evidence_export::{export_session, selection::Options, writer::Format};
use pcap_evidence_index::{
    chain::{declaration::Declaration, Chain},
    cli_options, IndexConfig, ObjectIdentity,
};
use pcap_evidence_search::{
    document::{Session, SessionFilter},
    Catalog, Limits, Manifest, Pin, View,
};
use std::{collections::BTreeSet, io::Write, path::PathBuf, process::ExitCode};

const HELP: &str = r#"pcap-search COMMAND DECLARATION CHAIN CATALOG [ARGUMENTS] [OPTIONS]

follow          SOURCES              Follow an append-only declaration until --through N
ingest          SOURCES              Register N.pcap files and ingest in cursor order
sync            SOURCES              Register available files and reconcile committed history
query                                List sessions in the visible view
manifest                             Print the visible projection manifest
compact         HORIZON              Combine members older than HORIZON positions
cleanup                              Offline only. Stop writers and readers first
migrate         MEMBER STORE KEY VERSION COPY
                                     Verify the copy and switch the locator
export-session  SESSION DIRECTORY    Export verified packets as PCAPNG

follow: --through N [--batch-members 4] [--queue-members 16] [--poll-ms 250] [--polls 600]
       Outputs recorder-progress.v1 lines with the absolute producer credit and visible pin.
ingest: --batch-members N  Only read the next N consecutive sealed files (stop at a hole)
        --committed        Leave the visible view alone and name the committed history
query: --session SHA256, --member N, --open, --scope JSON, --time-ns START END
       --tuple IP:PORT IP:PORT, --transport tcp|udp|sctp|icmp|icmpv6
       Use the complete session scope object. Time overlap is [START, END).
       Separate up to 64 queries at one pin with --next-query (one output line each).
query, manifest, export-session: --pin SEQUENCE MANIFEST_SHA256
query, manifest, export-session, sync, migrate: --cursor-sequence N
       Use the history committed at cursor N instead of the visible view. Later
       members stay invisible, and DECLARATION may end at that history's head.
       sync stages what is missing for it and publishes nothing.
cleanup: --grace-seconds N (default 86400)
Limits: --indices N, --shards N, --members N, --documents N, --projection-bytes N
Pass the same pcap-index profile flags used to create CHAIN. A source directory
contains uncompressed captures named 1.pcap, 2.pcap, ... Keep them immutable.
"#;
enum Command {
    Follow(PathBuf),
    Ingest(PathBuf),
    Sync(PathBuf),
    Query,
    Manifest,
    Compact(u32),
    Cleanup,
    Migrate(u32, ObjectIdentity, PathBuf),
    Export(String, PathBuf),
}
fn digest(args: &mut ArgCursor) -> Result<String> {
    let s = args.text("digest")?;
    if !hex::is_digest(&s) {
        return Err(usage("expected a lowercase SHA-256 digest"));
    }
    Ok(s)
}

fn result<'a>(view: &View, sessions: impl Iterator<Item = &'a Session>) -> J {
    let m = &view.manifest;
    J::object([
        ("schema", "pcap-evidence.session-search.v1".into()),
        ("visibility_sequence", J::opt_int(view.pin.visibility())),
        (
            "projection_manifest_sha256",
            hex::encode(&view.pin.manifest).into(),
        ),
        ("capture_point", m.capture_point.as_str().into()),
        ("epoch", hex::encode(&m.epoch).into()),
        ("revision", J::int(m.revision)),
        ("cursor_sequence", J::int(m.cursor_sequence)),
        ("sessions", J::array(sessions.map(Session::json))),
    ])
}
/// The digest names the history itself, whatever the visible view shows.
fn committed((pin, manifest): (Pin, Manifest)) -> J {
    J::object([
        ("schema", "pcap-evidence.committed-projection.v1".into()),
        (
            "projection_manifest_sha256",
            hex::encode(&pin.manifest).into(),
        ),
        ("manifest", manifest.json()),
    ])
}
fn run() -> Result<()> {
    let args = cli::text_args()?;
    if args.is_empty() || args == ["--help"] {
        print!("{HELP}");
        return Ok(());
    }
    let mut args = ArgCursor::new(args);
    let op = args.text("command")?;
    let declaration = args.path("declaration")?;
    let decl = Declaration::read(&declaration)?;
    let root = args.path("chain")?;
    let catalog = args.path("catalog")?;
    let cmd = match op.as_str() {
        "follow" => Command::Follow(args.path("sources")?),
        "ingest" => Command::Ingest(args.path("sources")?),
        "sync" => Command::Sync(args.path("sources")?),
        "query" => Command::Query,
        "manifest" => Command::Manifest,
        "compact" => Command::Compact(args.parse("repair horizon")?),
        "cleanup" => Command::Cleanup,
        "migrate" => Command::Migrate(
            args.parse("member")?,
            ObjectIdentity {
                store: args.text("store")?,
                key: args.text("key")?,
                version: args.text("version")?,
            },
            args.path("copy")?,
        ),
        "export-session" => Command::Export(digest(&mut args)?, args.path("destination")?),
        _ => return Err(usage("unknown command")),
    };
    let mut cfg = IndexConfig::new(
        decl.members
            .first()
            .ok_or_else(|| usage("empty chain"))?
            .object
            .clone(),
    );
    let mut limits = Limits::default();
    let mut pin = None;
    let mut sequence = None;
    let mut unpublished = false;
    let mut filter = SessionFilter::default();
    let mut follow = follow::Options {
        declaration,
        ledger: root.clone(),
        catalog: catalog.clone(),
        through: 0,
        queue: 16,
        polls: 600,
        interval_ms: 250,
    };
    let mut batch_members = None;
    let mut batch = Vec::new();
    let mut selectors = BTreeSet::new();
    let mut seen = BTreeSet::new();
    while let Some(flag) = args.next_text("option")? {
        if flag == "--next-query" && matches!(cmd, Command::Query) {
            if batch.len() == 63 {
                return Err(usage("expected at most 64 queries"));
            }
            batch.push(std::mem::take(&mut filter));
            selectors.clear();
            continue;
        }
        let options = match flag.as_str() {
            "--session" | "--member" | "--open" | "--scope" | "--time-ns" | "--tuple"
            | "--transport" => &mut selectors,
            _ => &mut seen,
        };
        if !options.insert(flag.clone()) {
            return Err(usage("duplicate option"));
        }
        match flag.as_str() {
            "--pin"
                if matches!(
                    cmd,
                    Command::Query | Command::Manifest | Command::Export(..)
                ) =>
            {
                pin = Some(Pin {
                    sequence: args.parse("visibility sequence")?,
                    manifest: hex::decode_array(&digest(&mut args)?)
                        .ok_or_else(|| usage("invalid pin"))?,
                });
            }
            "--cursor-sequence"
                if matches!(
                    cmd,
                    Command::Query
                        | Command::Manifest
                        | Command::Export(..)
                        | Command::Sync(_)
                        | Command::Migrate(..)
                ) =>
            {
                sequence = Some(args.parse("cursor sequence")?);
            }
            "--committed" if matches!(cmd, Command::Ingest(_)) => unpublished = true,
            "--session" if matches!(cmd, Command::Query) => {
                filter.session = Some(digest(&mut args)?)
            }
            "--member" if matches!(cmd, Command::Query) => {
                filter.member = Some(args.parse("member")?)
            }
            "--open" if matches!(cmd, Command::Query) => filter.open = true,
            "--scope" if matches!(cmd, Command::Query) => {
                filter.scope = Some(args.parse("session scope JSON")?);
            }
            "--time-ns" if matches!(cmd, Command::Query) => {
                let start = args.parse("window start")?;
                let end = args.parse("window end")?;
                if start >= end {
                    return Err(usage("--time-ns requires START < END"));
                }
                filter.time = Some((start, end));
            }
            "--tuple" if matches!(cmd, Command::Query) => {
                let mut tuple = [
                    args.parse("first endpoint")?,
                    args.parse("second endpoint")?,
                ];
                tuple.sort_unstable();
                filter.tuple = Some(tuple);
            }
            "--transport" if matches!(cmd, Command::Query) => {
                let transport = args.text("transport")?;
                if !matches!(
                    transport.as_str(),
                    "tcp" | "udp" | "sctp" | "icmp" | "icmpv6"
                ) {
                    return Err(usage("unknown transport"));
                }
                filter.transport = Some(transport);
            }
            "--through" if matches!(cmd, Command::Follow(_)) => {
                follow.through = args.parse("through")?
            }
            "--queue-members" if matches!(cmd, Command::Follow(_)) => {
                follow.queue = args.parse("queue members")?
            }
            "--polls" if matches!(cmd, Command::Follow(_)) => follow.polls = args.parse("polls")?,
            "--poll-ms" if matches!(cmd, Command::Follow(_)) => {
                follow.interval_ms = args.parse("poll interval")?
            }
            "--batch-members" if matches!(cmd, Command::Ingest(_) | Command::Follow(_)) => {
                batch_members = Some(args.parse::<std::num::NonZeroU32>("batch members")?)
            }
            "--grace-seconds" if matches!(cmd, Command::Cleanup) => {
                limits.grace_seconds = args.parse("grace seconds")?
            }
            "--indices" => limits.max_indices = args.parse("indices")?,
            "--shards" => limits.max_shards = args.parse("shards")?,
            "--members" => limits.max_members = args.parse("members")?,
            "--documents" => limits.max_documents = args.parse("documents")?,
            "--projection-bytes" => limits.max_projection_bytes = args.parse("projection bytes")?,
            _ => cli_options::option(&mut cfg, &mut args, &flag)?,
        }
    }
    limits.max_source_bytes = cfg.max_source_bytes;
    if let Command::Follow(spool) = cmd {
        return follow.run(
            &spool,
            decl,
            cfg,
            limits,
            batch_members.unwrap_or(std::num::NonZeroU32::new(4).unwrap()),
        );
    }
    if (pin.is_some() && sequence.is_some()) || (unpublished && batch_members.is_some()) {
        return Err(usage("choose one view"));
    }
    let bound = limits.max_projection_bytes;
    let chain = Chain::open_at(&root, decl, cfg, sequence)?;
    let db = Catalog::open(&catalog, &chain, limits)?;
    let out = match cmd {
        Command::Query if !batch.is_empty() => {
            let index = match sequence {
                Some(_) => Some(db.prepare_committed()?),
                None => db.prepare(pin)?,
            };
            let mut lines = String::new();
            for f in batch.iter().chain([&filter]) {
                let row = index
                    .as_ref()
                    .map_or(J::Null, |p| result(p.view(), p.matching(f)));
                row.append_bounded(&mut lines, bound.saturating_sub(1))?;
                lines
                    .try_reserve(1)
                    .map_err(|_| pcap_evidence_core::Error::limit("report_allocation"))?;
                lines.push('\n');
            }
            std::io::stdout().lock().write_all(lines.as_bytes())?;
            return Ok(());
        }
        Command::Cleanup => J::object([("removed_indices", J::int(db.cleanup()? as u64))]),
        Command::Migrate(n, id, path) => {
            let m = chain
                .declaration()
                .members
                .get(n.wrapping_sub(1) as usize)
                .ok_or_else(|| usage("invalid member"))?;
            db.objects().migrate(&m.object, &id, &path)?;
            db.objects().locator_json(&m.object)?
        }
        Command::Export(id, dest) => {
            let options = Options {
                sessions: vec![id],
                ..Default::default()
            };
            let caps = pcap_evidence_export::Limits {
                max_document_bytes: bound,
                max_bytes: bound as u64,
                ..Default::default()
            };
            let (pin, selection) = if sequence.is_some() {
                db.select_committed(&options, &caps)?
            } else {
                let pin = match pin {
                    Some(p) => p,
                    None => db.current()?.ok_or_else(|| usage("no visible sessions"))?,
                };
                (pin, db.selection(pin, &options, &caps)?)
            };
            export_session(
                &selection,
                db.objects(),
                &dest,
                Format::PcapNg,
                Some(pin.manifest),
                &caps,
            )?
        }
        Command::Manifest if sequence.is_some() => db.committed()?.1.json(),
        Command::Ingest(sources) if unpublished => committed(db.ingest_unpublished(&sources)?),
        Command::Sync(sources) if sequence.is_some() => committed(db.restage(&sources)?),
        Command::Manifest => match pin.or(db.current()?) {
            Some(p) => db.projection(p)?.json(),
            None => J::Null,
        },
        _ => {
            match &cmd {
                Command::Ingest(sources) | Command::Sync(sources) => {
                    if let Some(maximum) = batch_members {
                        db.ingest_batch(sources, maximum)?;
                    } else {
                        let d = chain.declaration();
                        for m in &d.members {
                            let path = sources.join(format!("{}.pcap", m.sequence));
                            if path.try_exists()? {
                                db.objects().import(
                                    &m.object,
                                    &path,
                                    Some(&d.header.capture_point),
                                )?;
                            }
                        }
                        if matches!(cmd, Command::Ingest(_)) {
                            db.ingest_available()?;
                        } else {
                            db.reconcile()?;
                        }
                    }
                }
                Command::Compact(horizon) => {
                    db.compact(*horizon)?;
                }
                _ => {}
            }
            let view = match sequence {
                Some(_) => Some(db.query_committed(&filter)?),
                None => db.query_matching(pin, &filter)?,
            };
            view.as_ref()
                .map_or(J::Null, |v| result(v, v.sessions.iter()))
        }
    };
    std::io::stdout()
        .lock()
        .write_all(out.encode_bounded_line(bound)?.as_bytes())?;
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => cli::fail(&e),
    }
}
