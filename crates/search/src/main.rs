#![forbid(unsafe_code)]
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
use pcap_evidence_search::{document::SessionScope, Catalog, Limits, Pin, View};
use std::{collections::BTreeSet, io::Write, net::SocketAddr, path::PathBuf, process::ExitCode};

const HELP: &str = r#"pcap-search COMMAND DECLARATION CHAIN CATALOG [ARGUMENTS] [OPTIONS]

ingest          SOURCES              Register N.pcap files and ingest in cursor order
sync            SOURCES              Register available files and reconcile committed history
query                                List sessions in the visible view
manifest                             Print the visible projection manifest
compact         HORIZON              Combine members older than HORIZON positions
cleanup                              Offline only. Stop writers and readers first
migrate         MEMBER STORE KEY VERSION COPY
                                     Verify the copy and switch the locator
export-session  SESSION DIRECTORY    Export verified packets as PCAPNG

query: --session SHA256, --member N, --open, --scope JSON, --time-ns START END
       --tuple IP:PORT IP:PORT, --transport tcp|udp|sctp|icmp|icmpv6
       Use the complete session scope object. Time overlap is [START, END).
query, manifest, export-session: --pin SEQUENCE MANIFEST_SHA256
cleanup: --grace-seconds N (default 86400)
Limits: --indices N, --shards N, --members N, --documents N, --projection-bytes N
Pass the same pcap-index profile flags used to create CHAIN. A source directory
contains uncompressed captures named 1.pcap, 2.pcap, ... Keep them immutable.
"#;
enum Command {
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

#[derive(Default)]
struct Filter {
    session: Option<String>,
    member: Option<u32>,
    open: bool,
    scope: Option<SessionScope>,
    time: Option<(i128, i128)>,
    tuple: Option<[SocketAddr; 2]>,
    transport: Option<String>,
}
impl Filter {
    fn result(&self, view: &View) -> J {
        let m = &view.manifest;
        let hits = view.sessions.iter().filter(|s| {
            self.session.as_ref().is_none_or(|id| *id == s.identity)
                && self.member.is_none_or(|n| s.members.contains(&n))
                && (!self.open || s.open)
                && self
                    .scope
                    .as_ref()
                    .is_none_or(|scope| *scope == s.key.scope)
                && self.time.is_none_or(|(start, end)| {
                    s.first_timestamp_ns.is_some_and(|first| first < end)
                        && s.last_timestamp_ns.is_some_and(|last| last >= start)
                })
                && self.tuple.is_none_or(|tuple| tuple == s.key.endpoints)
                && self
                    .transport
                    .as_ref()
                    .is_none_or(|t| *t == s.key.transport)
        });
        J::object([
            ("schema", "pcap-evidence.session-search.v1".into()),
            ("visibility_sequence", J::int(view.pin.sequence)),
            (
                "projection_manifest_sha256",
                hex::encode(&view.pin.manifest).into(),
            ),
            ("capture_point", m.capture_point.as_str().into()),
            ("epoch", hex::encode(&m.epoch).into()),
            ("revision", J::int(m.revision)),
            ("cursor_sequence", J::int(m.cursor_sequence)),
            ("sessions", J::array(hits.map(|s| s.json()))),
        ])
    }
}
fn run() -> Result<()> {
    let args = cli::text_args()?;
    if args.is_empty() || args == ["--help"] {
        print!("{HELP}");
        return Ok(());
    }
    let mut args = ArgCursor::new(args);
    let op = args.text("command")?;
    let decl = Declaration::read(&args.path("declaration")?)?;
    let root = args.path("chain")?;
    let catalog = args.path("catalog")?;
    let cmd = match op.as_str() {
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
    let mut filter = Filter::default();
    let mut seen = BTreeSet::new();
    while let Some(flag) = args.next_text("option")? {
        if !seen.insert(flag.clone()) {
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
    let bound = limits.max_projection_bytes;
    let chain = Chain::open(&root, decl, cfg)?;
    let db = Catalog::open(&catalog, &chain, limits)?;
    let out = match cmd {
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
            let pin = match pin {
                Some(p) => p,
                None => db.current()?.ok_or_else(|| usage("no visible sessions"))?,
            };
            let options = Options {
                sessions: vec![id],
                ..Default::default()
            };
            let caps = pcap_evidence_export::Limits {
                max_document_bytes: bound,
                max_bytes: bound as u64,
                ..Default::default()
            };
            let selection = db.selection(pin, &options, &caps)?;
            export_session(
                &selection,
                db.objects(),
                &dest,
                Format::PcapNg,
                Some(pin.manifest),
                &caps,
            )?
        }
        Command::Manifest => match pin.or(db.current()?) {
            Some(p) => db.projection(p)?.json(),
            None => J::Null,
        },
        _ => {
            match &cmd {
                Command::Ingest(sources) | Command::Sync(sources) => {
                    let d = chain.declaration();
                    for m in &d.members {
                        let path = sources.join(format!("{}.pcap", m.sequence));
                        if path.try_exists()? {
                            db.objects()
                                .import(&m.object, &path, Some(&d.header.capture_point))?;
                        }
                    }
                    if matches!(cmd, Command::Ingest(_)) {
                        db.ingest_available()?;
                    } else {
                        db.reconcile()?;
                    }
                }
                Command::Compact(horizon) => {
                    db.compact(*horizon)?;
                }
                _ => {}
            }
            let view = match pin {
                Some(p) => Some(db.query_at(p)?),
                None => db.query()?,
            };
            view.as_ref().map_or(J::Null, |v| filter.result(v))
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
