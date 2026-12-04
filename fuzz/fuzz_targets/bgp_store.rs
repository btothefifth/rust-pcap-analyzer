#![no_main]
//! Sealed BGP store readers (captured journal, MRT and BMP blobs): hostile store
//! bytes are refused with an error, never a panic. The first input byte picks the
//! magic so the fuzzer reaches each reader past its magic check.
use libfuzzer_sys::fuzz_target;
use pcap_evidence_bgp::budget::Profile;
use pcap_evidence_bgp::store::{captured, mrt_blob, bmp_blob, open, ReplayLimits};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else { return };
    if body.len() > 65536 {
        return;
    }
    let magic: &[u8; 8] = match selector % 3 {
        0 => captured::MAGIC,
        1 => mrt_blob::MAGIC,
        _ => bmp_blob::MAGIC,
    };
    let path = std::env::temp_dir().join(format!(
        "pcap-evidence-fuzz-bgp-store-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut file = std::fs::File::create(&path).expect("scratch file");
        file.write_all(magic).and_then(|()| file.write_all(body)).expect("scratch write");
    }
    let limits = ReplayLimits::of(&Profile::default()).expect("default profile is valid");
    let _ = open(&path, 1 << 20, &limits, Default::default());
    let _ = std::fs::remove_file(&path);
});
