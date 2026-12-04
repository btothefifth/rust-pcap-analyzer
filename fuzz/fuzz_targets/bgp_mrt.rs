#![no_main]
//! MRT container parsing (TABLE_DUMP_V2 and BGP4MP): never panics; same result twice; every
//! UPDATE it replays to has the same observation built from its typed record
//! as from its rendered envelope.
use libfuzzer_sys::fuzz_target;
use pcap_evidence_bgp::import::mrt::container::{MrtBatch, MrtLimits, MrtSource};

fuzz_target!(|data: &[u8]| {
    if data.len() > 65536 {
        return;
    }
    let source = || MrtSource { source_id: "fuzz".into(), checkpoint_id: "0".into() };
    let limits = MrtLimits::default();
    let first = MrtBatch::parse(data, source(), &limits).map(|_| ()).map_err(|e| e.to_string());
    let second = MrtBatch::parse(data, source(), &limits).map(|_| ()).map_err(|e| e.to_string());
    assert_eq!(first, second, "nondeterministic MRT parse outcome");
    pcap_evidence_bgp::fuzzing::imported_mrt_updates_agree(data);
});
