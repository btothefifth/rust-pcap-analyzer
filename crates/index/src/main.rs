#![forbid(unsafe_code)]
use pcap_evidence_core::capture::ParseMode;
use pcap_evidence_core::cli::{self, usage, ArgCursor};
use pcap_evidence_core::wire::ChecksumPolicy;
use pcap_evidence_index::range::RangeIndex;
use pcap_evidence_index::{build, IndexConfig, LedgerFull, ObjectIdentity, Result};
use std::collections::BTreeSet;
use std::process::ExitCode;

const HELP: &str = r#"pcap-index 0.1.0 — compact session records for one sealed capture

pcap-index build CAPTURE ROOT --object-key KEY --object-version VERSION [OPTIONS]
pcap-index inspect RUN_DIRECTORY [--frames FIRST..LAST] [--metadata-records N]
                   [--packet-entries N]

build publishes ROOT/runs/<run>/ and prints its receipt. A run already
published for the same object version and settings is verified against
CAPTURE and printed again; different bytes for one object version are refused.
inspect reads a run's range index, holding at most --metadata-records
non-packet records (default 65536), and prints the packet entries of the
--frames range; a range holding more than --packet-entries entries is refused
(default 65536).

  --object-store NAME       Store the object version belongs to (default local).
  --capture-point NAME      Capture point the sessions belong to (default: the object).
  --source-bytes N          Source bytes read at most (default 1073741824).
  --max-sessions N          Sessions held open at once (default 262144).
  --ledger-full fail|cut    A full ledger fails the run (default) or ends the
                            least recently seen session, marked ledger_cut.
  --idle-ns N               Packet-time idle limit (default 120000000000).
  --idle-frames N           Frame idle limit (default 100000).
  --stream-span N           Bytes a TCP segment may sit outside the sequence
                            extent its direction has covered; further is
                            unassigned (default 4194304, below 1073741824).
  --probe-bytes N         Contiguous probe prefix per direction (1 to 292, default 292).
  --tunnel-depth N          GRE/VXLAN/Geneve nesting limit (default 4).
  --tunnel-contexts N       Fragment reassembly contexts (default 32).
  --fragment-bytes N        Fragment bytes held across contexts (default 8388608).
  --community-id-seed N     Community ID seed (default 0).
  --sort-memory N           Bytes the external sorts buffer (default 67108864).
  --work-bytes N            Bytes the run may write, outputs included (default 4294967296).
  --metadata-records N      Non-packet records indexed (default 65536).
  --tcp-provisional-fins N  Distinct FIN positions a TCP generation may hold
                            before its SYN; more fails the run (default 64).
  --strict-checksums        Refuse units whose checksums do not verify.
  --evidence                Keep structurally readable container anomalies.

Session records are capture-derived observations, not endpoint truth. A
Community ID is for correlation only; it repeats when a tuple is reused.
Exit: 0 completed; 2 usage; 3 I/O or publication; 4 rejected input.
"#;

fn number<T: std::str::FromStr>(cursor: &mut ArgCursor, flag: &str) -> Result<T> {
    cursor.parse(&format!("value for {flag}"))
}

fn build_command(mut cursor: ArgCursor) -> Result<()> {
    let capture = cursor.path("capture path")?;
    let root = cursor.path("index root")?;
    let mut store = "local".to_owned();
    let (mut key, mut version) = (None, None);
    let mut c = IndexConfig::new(ObjectIdentity {
        store: String::new(),
        key: String::new(),
        version: String::new(),
    });
    let mut seen = BTreeSet::new();
    while let Some(flag) = cursor.next_text("option")? {
        if !seen.insert(flag.clone()) {
            return Err(usage(format!("{flag} given twice")));
        }
        match flag.as_str() {
            "--object-store" => store = cursor.text("value for --object-store")?,
            "--object-key" => key = Some(cursor.text("value for --object-key")?),
            "--object-version" => version = Some(cursor.text("value for --object-version")?),
            "--capture-point" => c.capture_point = Some(cursor.text("value for --capture-point")?),
            "--source-bytes" => c.max_source_bytes = number(&mut cursor, &flag)?,
            "--max-sessions" => c.max_sessions = number(&mut cursor, &flag)?,
            "--ledger-full" => {
                c.ledger_full = match cursor.text("value for --ledger-full")?.as_str() {
                    "fail" => LedgerFull::Fail,
                    "cut" => LedgerFull::Cut,
                    _ => return Err(usage("--ledger-full takes fail or cut")),
                }
            }
            "--idle-ns" => c.idle_timeout_ns = number(&mut cursor, &flag)?,
            "--idle-frames" => c.idle_frames = number(&mut cursor, &flag)?,
            "--probe-bytes" => c.max_probe_bytes = number(&mut cursor, &flag)?,
            "--stream-span" => c.max_stream_span = number(&mut cursor, &flag)?,
            "--tunnel-depth" => c.max_tunnel_depth = number(&mut cursor, &flag)?,
            "--tunnel-contexts" => c.max_fragment_contexts = number(&mut cursor, &flag)?,
            "--fragment-bytes" => c.max_fragment_bytes = number(&mut cursor, &flag)?,
            "--community-id-seed" => c.community_id_seed = number(&mut cursor, &flag)?,
            "--sort-memory" => c.sort_memory_bytes = number(&mut cursor, &flag)?,
            "--work-bytes" => c.max_work_bytes = number(&mut cursor, &flag)?,
            "--metadata-records" => c.max_metadata_records = number(&mut cursor, &flag)?,
            "--tcp-provisional-fins" => c.max_tcp_provisional_fins = number(&mut cursor, &flag)?,
            "--strict-checksums" => c.checksum_policy = ChecksumPolicy::RequireValid,
            "--evidence" => c.parse_mode = ParseMode::Evidence,
            _ => return Err(usage(format!("unknown option {flag}"))),
        }
    }
    c.object = ObjectIdentity {
        store,
        key: key.ok_or_else(|| usage("--object-key is required"))?,
        version: version.ok_or_else(|| usage("--object-version is required"))?,
    };
    let built = build(&capture, &root, &c)?;
    println!("{}", built.receipt);
    Ok(())
}

fn inspect_command(mut cursor: ArgCursor) -> Result<()> {
    let directory = cursor.path("run directory")?;
    let mut frames = None;
    let mut max_metadata = None;
    let mut packet_entries = None;
    while let Some(flag) = cursor.next_text("option")? {
        match flag.as_str() {
            "--metadata-records" if max_metadata.is_none() => {
                max_metadata = Some(number(&mut cursor, &flag)?);
            }
            "--packet-entries" if packet_entries.is_none() => {
                packet_entries = Some(number(&mut cursor, &flag)?);
            }
            "--frames" if frames.is_none() => {
                let text = cursor.text("value for --frames")?;
                let (first, last) = text
                    .split_once("..")
                    .ok_or_else(|| usage("--frames takes FIRST..LAST"))?;
                let parse = |s: &str| s.parse::<u64>().map_err(|_| usage("invalid --frames"));
                frames = Some((parse(first)?, parse(last)?));
            }
            _ => return Err(usage(format!("unexpected option {flag}"))),
        }
    }
    let max_metadata = max_metadata.unwrap_or(IndexConfig::DEFAULT_METADATA_RECORDS);
    let packet_entries =
        packet_entries.unwrap_or(pcap_evidence_index::range::DEFAULT_PACKET_ENTRIES);
    let mut index = RangeIndex::open(
        &directory.join(pcap_evidence_index::build::RANGE_INDEX),
        max_metadata,
    )?;
    println!("{}", index.json(frames, packet_entries)?.encode());
    Ok(())
}

fn run() -> Result<()> {
    let args = cli::text_args()?;
    if args.is_empty() || args == ["--help"] {
        print!("{HELP}");
        return Ok(());
    }
    let mut cursor = ArgCursor::new(args);
    match cursor.text("command")?.as_str() {
        "build" => build_command(cursor),
        "inspect" => inspect_command(cursor),
        _ => Err(usage("expected build or inspect; use --help")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => cli::fail(&error),
    }
}
