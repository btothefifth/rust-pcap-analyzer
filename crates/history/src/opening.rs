//! Opening evidence also needs control-only TCP records, which have no
//! placements in the payload index. Fold a fresh, bounded strict replay.
use pcap_evidence_core::{json::Json, sha256, ErrorCode};
use pcap_evidence_history::{
    analyze_file,
    journal::{self, Reader},
    pipeline::decode_tcp_record,
    state::Reason,
    workspace::JOURNAL,
    Cancellation, Config, Error, Result,
};
use std::path::Path;

pub(super) fn summary(source: &Path, target: &Path, cancel: &Cancellation) -> Result<Json> {
    let config = Config {
        max_source_bytes: 16 << 20,
        max_disk_bytes: 32 << 20,
        max_records: 65_536,
        sort_entries: 4096,
        ..Config::default()
    };
    let built = analyze_file(source, target, config.clone(), cancel)?;
    let mut reader = Reader::open(&target.join(JOURNAL))?;
    let mut first = Json::Null;
    let mut count = 0_u64;
    let mut generation = None;
    let mut single = true;
    let mut simultaneous = false;
    while let Some(record) = reader.next_record()? {
        cancel.check()?;
        if record.kind != journal::TCP {
            continue;
        }
        let (input, decision) = decode_tcp_record(&record.body, &config)?;
        if count == 0 {
            let key = input.key();
            let sender = if input.direction() == 0 { key.a } else { key.b };
            first = Json::object([
                ("frame", Json::int(input.frame())),
                ("address", sender.address.to_string().into()),
                ("port", sender.port.into()),
                (
                    "observed_syn_generation_boundary",
                    decision.reasons.contains(&Reason::ObservedSyn).into(),
                ),
            ]);
        }
        count += 1;
        simultaneous |= decision.reasons.contains(&Reason::SimultaneousOpen);
        match decision.placements.as_slice() {
            [p] if p.selected => {
                single &= *generation.get_or_insert(p.generation) == p.generation;
            }
            _ => single = false,
        }
    }
    if !reader.sealed || reader.header.source != built.source || count != built.tcp_records {
        return Err(Error::new(
            ErrorCode::Invariant,
            0,
            "history_opening",
            "changed replay journal",
        ));
    }
    Ok(Json::object([
        ("schema", "pcap-evidence.history-opening.v1".into()),
        ("source_sha256", sha256::hex(&built.source.sha256).into()),
        ("packets", Json::int(built.packets)),
        ("tcp_records", Json::int(count)),
        ("first_tcp", first),
        ("one_selected_generation", (single && count > 0).into()),
        ("simultaneous_open_candidate", simultaneous.into()),
    ]))
}
