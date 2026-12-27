#![forbid(unsafe_code)]
use pcap_evidence_core::cli::{self, usage, ArgCursor};
use pcap_evidence_core::json::Json;
use pcap_evidence_index::cli_options::option;

use pcap_evidence_index::chain::{
    cursor::RepairLimits,
    declaration::{Declaration, Member},
    Chain, RepairResult,
};
use pcap_evidence_index::range::RangeIndex;
use pcap_evidence_index::survey::survey;
use pcap_evidence_index::{build, IndexConfig, ObjectIdentity, Result};
use std::collections::BTreeSet;
use std::process::ExitCode;

const HELP: &str = r#"pcap-index 0.1.0 — index a sealed capture or a declared rotation

pcap-index build CAPTURE ROOT --object-key KEY --object-version VERSION [OPTIONS]
pcap-index inspect RUN_DIRECTORY [--frames FIRST..LAST] [--metadata-records N]
                   [--packet-entries N]
pcap-index survey CAPTURE [--source-bytes N] [--metadata-records N] [--evidence]
pcap-index chain DECLARATION ROOT SOURCES [OPTIONS]
pcap-index chain-gap DECLARATION ROOT MEMBER WAITED LIMIT [OPTIONS]
pcap-index repair-chain DECLARATION ROOT SOURCES MEMBER [OPTIONS]
pcap-index verify-chain DECLARATION ROOT SOURCES [OPTIONS]

chain reads SOURCES/1.pcap, 2.pcap, ... in order until the next file is absent.
chain-gap records a missing member when WAITED >= LIMIT (same units).
repair-chain accepts --repair-horizon-members N, --repair-drain-members N
and --repair-switch-attempts N. All chain commands take build budgets and
get the capture point and object identities from the declaration.

build publishes ROOT/runs/<run>/ and prints its receipt. A run already
published for the same object version and settings is verified against
CAPTURE and printed again; different bytes for one object version are refused.
inspect reads a run's range index, holding at most --metadata-records
non-packet records (default 65536), and prints the packet entries of the
--frames range; a range holding more than --packet-entries entries is refused
(default 65536).
survey reads CAPTURE once and prints its digest, interfaces, packet counts and
time range, which is what a declaration has to say about the file.

  --measure-work            Print peak and per-sort spill bytes to stderr (build only).
  --object-store NAME       Store the object version belongs to (default local).
  --capture-point NAME      Capture point the sessions belong to (default: the object).
  --source-bytes N          Source bytes read at most (default 1073741824).
  --max-sessions N          Sessions held at once: those of the last --idle-ns
                            of packet time, and connections that are open and
                            were silent for longer (default 262144).
  --ledger-full fail|cut    A full ledger fails the run (default) or ends the
                            least recently seen session, marked ledger_cut.
  --tcp-policy POLICY       frontier (default) or tracker. Tracker keeps TCP
                            generations across idle sweeps, uses a fixed span
                            and requires --ledger-full fail.
  --idle-ns N               Packet-time idle limit (default 120000000000).
  --idle-frames N           Idle limit in frames for packets without a time
                            (default 100000).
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
    let mut measured = false;
    let mut seen = BTreeSet::new();
    while let Some(flag) = cursor.next_text("option")? {
        if !seen.insert(flag.clone()) {
            return Err(usage(format!("{flag} given twice")));
        }
        match flag.as_str() {
            "--measure-work" => measured = true,
            "--object-store" => store = cursor.text("value for --object-store")?,
            "--object-key" => key = Some(cursor.text("value for --object-key")?),
            "--object-version" => version = Some(cursor.text("value for --object-version")?),
            "--capture-point" => c.capture_point = Some(cursor.text("value for --capture-point")?),
            _ => option(&mut c, &mut cursor, &flag)?,
        }
    }
    c.object = ObjectIdentity {
        store,
        key: key.ok_or_else(|| usage("--object-key is required"))?,
        version: version.ok_or_else(|| usage("--object-version is required"))?,
    };
    let built = if measured {
        let (built, work) = build::measure(&capture, &root, &c)?;
        let spills = Json::object(
            work.spill_bytes
                .into_iter()
                .map(|(label, bytes)| (label, Json::int(bytes))),
        );
        let usage = Json::object([
            ("peak_work_bytes", Json::int(work.peak_bytes)),
            ("spill_bytes", spills),
        ]);
        eprintln!("{}", usage.encode());
        built
    } else {
        build(&capture, &root, &c)?
    };
    println!("{}", built.receipt);
    Ok(())
}

fn survey_command(mut cursor: ArgCursor) -> Result<()> {
    let capture = cursor.path("capture path")?;
    let mut c = IndexConfig::new(ObjectIdentity {
        store: String::new(),
        key: String::new(),
        version: String::new(),
    });
    while let Some(flag) = cursor.next_text("option")? {
        match flag.as_str() {
            "--source-bytes" | "--metadata-records" | "--evidence" => {
                option(&mut c, &mut cursor, &flag)?;
            }
            _ => return Err(usage(format!("unexpected option {flag}"))),
        }
    }
    println!("{}", survey(&capture, &c)?.encode());
    Ok(())
}

fn chain_command(command: &str, mut cursor: ArgCursor) -> Result<()> {
    let declaration = Declaration::read(&cursor.path("declaration")?)?;
    let root = cursor.path("index root")?;
    let sources = if command == "chain-gap" {
        None
    } else {
        Some(cursor.path("sources directory")?)
    };
    let mut repair = RepairLimits::default();
    let mut config = IndexConfig::new(
        declaration
            .members
            .first()
            .ok_or_else(|| usage("empty chain"))?
            .object
            .clone(),
    );
    let member = if matches!(command, "repair-chain" | "chain-gap") {
        cursor.parse::<u32>("member")?
    } else {
        0
    };
    let wait = if command == "chain-gap" {
        Some((
            cursor.parse::<u64>("waited")?,
            cursor.parse::<u64>("wait limit")?,
        ))
    } else {
        None
    };
    let mut seen = BTreeSet::new();
    while let Some(flag) = cursor.next_text("option")? {
        if !seen.insert(flag.clone()) {
            return Err(usage(format!("{flag} given twice")));
        }
        match (command, flag.as_str()) {
            ("repair-chain", "--repair-horizon-members") => {
                repair.horizon_members = number(&mut cursor, &flag)?
            }
            ("repair-chain", "--repair-drain-members") => {
                repair.drain_members = number(&mut cursor, &flag)?
            }
            ("repair-chain", "--repair-switch-attempts") => {
                repair.switch_attempts = number(&mut cursor, &flag)?
            }
            _ => option(&mut config, &mut cursor, &flag)?,
        }
    }
    let path = |m: &Member| {
        sources
            .as_ref()
            .expect("source command")
            .join(format!("{}.pcap", m.sequence))
    };
    if command == "verify-chain" {
        let count = Chain::audit(&root, declaration, config, |m| Ok(path(m)))?;
        println!("{{\"verified_members\":{count}}}");
        return Ok(());
    }
    let chain = Chain::open(&root, declaration, config)?;
    let locate = |m: &Member| {
        let file = path(m);
        Ok(file.try_exists()?.then_some(file))
    };
    if let Some((waited, limit)) = wait {
        if !chain.prepare_gap(member, waited, limit)?.commit()? {
            return Err(usage("cursor changed before gap commit"));
        }
    } else if command == "repair-chain" {
        match chain.repair(member, repair, locate)? {
            RepairResult::LateMemberOutsideHorizon(built) => {
                println!(
                    "{{\"reason\":\"late_member_outside_horizon\",\"standalone\":{}}}",
                    built.receipt
                );
                return Ok(());
            }
            RepairResult::Contended => return Err(usage("cursor changed during repair")),
            RepairResult::Switched(_) => {}
        }
    } else {
        chain.ingest_available(locate)?;
    }
    println!("{}", chain.snapshot()?.json().encode());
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
        "survey" => survey_command(cursor),
        cmd @ ("chain" | "verify-chain" | "chain-gap" | "repair-chain") => {
            chain_command(cmd, cursor)
        }
        _ => Err(usage("unknown command; use --help")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => cli::fail(&error),
    }
}
