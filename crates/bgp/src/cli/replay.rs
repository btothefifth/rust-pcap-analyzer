//! `bgp replay|state|export STORE --output NEW_FILE` and
//! `bgp query STORE --session ID --output NEW_FILE`: replay any sealed store
//! in a fresh process and write the replay document, one session, or the
//! export, through [`crate::store::open`] and [`crate::store::SourceReplay`].
use super::publish::publish;
use super::stored::{bounded_usize, StoreArgs};
use crate::budget::Profile;
use crate::store::mrt_blob::MrtReplayOptions;
use crate::store::open::{self, Output, ReplayLimits, Sniffed, StoreKind};
use pcap_evidence_core::{Error, ErrorCode, Result};

pub(super) fn run(args: &StoreArgs) -> Result<()> {
    let usage = args.usage;
    let kind = match open::sniff(&args.store, args.maximum)? {
        Sniffed::Kind(kind) => kind,
        Sniffed::Short(_) => {
            return Err(Error::new(
                ErrorCode::Truncated,
                0,
                "bgp_store_magic",
                "persisted BGP store is truncated",
            ))
        }
        Sniffed::Unknown => {
            return Err(Error::new(
                ErrorCode::BadMagic,
                0,
                "bgp_store_magic",
                "not a recognized persisted BGP store",
            ))
        }
    };
    // A captured journal has no imported peer relationship to override.
    if kind == StoreKind::Captured && args.peer_relationship.is_some() {
        return Err(usage());
    }
    // Only MRT BGP4MP replay has a session context to choose.
    if kind != StoreKind::Mrt && args.session_context != crate::wire::SessionContext::Observed {
        return Err(usage());
    }
    let limits = ReplayLimits::of(&Profile::default())?;
    let replayed = open::open_kind(
        kind,
        &args.store,
        args.maximum,
        &limits,
        MrtReplayOptions {
            peer_relationship: args.peer_relationship,
            session_context: args.session_context,
            ..MrtReplayOptions::default()
        },
    )?;
    let source = replayed.source();
    let line = limits.state.output_bytes;
    // Captured output is bounded per line only; imported output also by the
    // caller's --max-output-bytes.
    let document = if kind == StoreKind::Captured {
        line
    } else {
        bounded_usize(args.max_output, "bgp_output_bytes")?.min(line)
    };
    let output = Output {
        line,
        document,
        total: args.max_output,
    };
    publish(&args.output, args.max_output, |writer| {
        match args.command.as_str() {
            "query" => {
                let session = args.session.as_deref().expect("validated query session");
                if kind == StoreKind::Captured && session.parse::<u64>().is_err() {
                    return Err(usage());
                }
                source.write_session_query(session, writer, output)
            }
            "export" => source.write_export(writer, output),
            _ => source.write_replay(writer, output),
        }
    })
}
