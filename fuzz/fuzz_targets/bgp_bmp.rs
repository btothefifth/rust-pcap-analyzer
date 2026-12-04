#![no_main]
//! BMP v3 container parsing: never panics; same result twice.
use libfuzzer_sys::fuzz_target;
use pcap_evidence_bgp::import::bmp::container::{BmpBatch, BmpLimits, BmpSource};

fuzz_target!(|data: &[u8]| {
    if data.len() > 65536 {
        return;
    }
    let source = || BmpSource { source_id: "fuzz".into(), checkpoint_id: "0".into() };
    let limits = BmpLimits::default();
    let first = BmpBatch::parse(data, source(), &limits).map(|_| ()).map_err(|e| e.to_string());
    let second = BmpBatch::parse(data, source(), &limits).map(|_| ()).map_err(|e| e.to_string());
    assert_eq!(first, second, "nondeterministic BMP parse outcome");
});
