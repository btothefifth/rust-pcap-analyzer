//! Common index profile options for index creation and pinned readers.
use crate::{IndexConfig, LedgerFull, Result, TcpPolicy};
use pcap_evidence_core::{
    capture::ParseMode,
    cli::{usage, ArgCursor},
    wire::ChecksumPolicy,
};
fn number<T: std::str::FromStr>(cursor: &mut ArgCursor, flag: &str) -> Result<T> {
    cursor.parse(&format!("value for {flag}"))
}

/// Apply one index option, consuming its value when required.
pub fn option(c: &mut IndexConfig, cursor: &mut ArgCursor, flag: &str) -> Result<()> {
    match flag {
        "--source-bytes" => c.max_source_bytes = number(cursor, flag)?,
        "--max-sessions" => c.max_sessions = number(cursor, flag)?,
        "--ledger-full" => {
            c.ledger_full = match cursor.text("value for --ledger-full")?.as_str() {
                "fail" => LedgerFull::Fail,
                "cut" => LedgerFull::Cut,
                _ => return Err(usage("--ledger-full takes fail or cut")),
            }
        }
        "--tcp-policy" => {
            c.tcp_policy = match cursor.text("value for --tcp-policy")?.as_str() {
                "frontier" => TcpPolicy::Frontier,
                "tracker" => TcpPolicy::Tracker,
                _ => return Err(usage("--tcp-policy takes frontier or tracker")),
            }
        }
        "--idle-ns" => c.idle_timeout_ns = number(cursor, flag)?,
        "--idle-frames" => c.idle_frames = number(cursor, flag)?,
        "--probe-bytes" => c.max_probe_bytes = number(cursor, flag)?,
        "--stream-span" => c.max_stream_span = number(cursor, flag)?,
        "--tunnel-depth" => c.max_tunnel_depth = number(cursor, flag)?,
        "--tunnel-contexts" => c.max_fragment_contexts = number(cursor, flag)?,
        "--fragment-bytes" => c.max_fragment_bytes = number(cursor, flag)?,
        "--community-id-seed" => c.community_id_seed = number(cursor, flag)?,
        "--sort-memory" => c.sort_memory_bytes = number(cursor, flag)?,
        "--work-bytes" => c.max_work_bytes = number(cursor, flag)?,
        "--metadata-records" => c.max_metadata_records = number(cursor, flag)?,
        "--tcp-provisional-fins" => c.max_tcp_provisional_fins = number(cursor, flag)?,
        "--strict-checksums" => c.checksum_policy = ChecksumPolicy::RequireValid,
        "--evidence" => c.parse_mode = ParseMode::Evidence,
        _ => return Err(usage(format!("unknown option {flag}"))),
    }
    Ok(())
}
