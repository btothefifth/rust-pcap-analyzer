//! A build killed or failed at any step leaves a state the next build of the
//! same source recovers from, publishing the same run.
//!
//! The killed builds run in a child process: this test binary again, running
//! only [`child`], which exits at the named step without unwinding, so no
//! destructor removes its scratch space.
use crate::support::*;
use pcap_evidence_core::{codec::Decoder, hex};
use pcap_evidence_index::build::{build_with_hook, Step, RANGE_INDEX};
use pcap_evidence_index::config::IndexCodec;
use pcap_evidence_index::{build, Error, ErrorCode};
use pcap_evidence_testkit::{json, scratch, sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const AT: &str = "PCAP_INDEX_CRASH_AT";
const SOURCE: &str = "PCAP_INDEX_CRASH_SOURCE";
const ROOT: &str = "PCAP_INDEX_CRASH_ROOT";
const KILLED: i32 = 86;

const STEPS: [(&str, Step); 7] = [
    ("before-finalize", Step::BeforeFinalize),
    ("written", Step::Written),
    ("linked", Step::Linked),
    ("bound", Step::Bound),
    ("synced", Step::Synced),
    ("renamed", Step::Renamed),
    ("published", Step::Published),
];

/// Builds under the environment's root and exits at its step. Does nothing
/// when the environment names no step, as in an ordinary test run.
#[test]
fn child() {
    let Ok(at) = std::env::var(AT) else {
        return;
    };
    let step = STEPS.iter().find(|(name, _)| *name == at).unwrap().1;
    let source = PathBuf::from(std::env::var(SOURCE).unwrap());
    let root = PathBuf::from(std::env::var(ROOT).unwrap());
    let result = build_with_hook(&source, &root, &config("v1"), &mut |s| {
        if s == step {
            std::process::exit(KILLED);
        }
        Ok(())
    });
    panic!("the build did not stop at {at}: {result:?}");
}

fn count(dir: &Path) -> usize {
    fs::read_dir(dir).map_or(0, |d| d.count())
}

fn capture(root: &Path) -> PathBuf {
    let source = root.join("capture.pcap");
    let mut frames = connection((A, 40_000), (B, 80), 7, 3);
    frames.push(udp((A, 1), (B, 2), b"x"));
    fs::write(&source, pcap(&frames)).unwrap();
    source
}

/// Neither representation of the final digest belongs in the work files.
fn assert_absent(files: &[Vec<u8>], digest: &str) {
    let raw = hex::decode_array::<32>(digest).unwrap();
    for bytes in files {
        assert!(!bytes.windows(raw.len()).any(|w| w == raw));
        assert!(!bytes.windows(digest.len()).any(|w| w == digest.as_bytes()));
    }
}

/// Inspect actual sort runs while the source hash is still unfinished. Each
/// UDP session owns ten consecutive frames, so most frames differ from birth.
#[test]
fn spills_use_local_birth_keys_until_the_source_digest_is_final() {
    let root = scratch!("before-finalize");
    let source = root.join("capture.pcap");
    let out = root.join("index");
    let frames: Vec<_> = (0..160)
        .map(|i| udp((A, 1_000 + i / 10), (B, 53), b"q"))
        .collect();
    let capture = pcap(&frames);
    fs::write(&source, &capture).unwrap();
    let mut cfg = config("v1");
    cfg.max_source_bytes = capture.len() as u64;
    cfg.max_sessions = 16;
    cfg.max_work_bytes = 1 << 20;
    cfg.sort_memory_bytes = 3 * 6_144;
    let mut intermediate = Vec::new();
    let built = build_with_hook(&source, &out, &cfg, &mut |step| {
        if step != Step::BeforeFinalize {
            return Ok(());
        }
        assert_eq!(count(&out.join("runs")), 0);
        assert_eq!(count(&out.join("versions")), 0);
        let work = fs::read_dir(out.join("work"))?.next().unwrap()?.path();
        assert_eq!(count(&work.join("out")), 1);
        intermediate.push(fs::read(work.join("out").join(RANGE_INDEX))?);
        let (mut rows, mut sessions) = (0, 0);
        for entry in fs::read_dir(work.join("sort"))? {
            let path = entry?.path();
            let name = path.file_name().unwrap().to_str().unwrap();
            let bytes = fs::read(&path)?;
            let mut run = Decoder::<IndexCodec>::new(&bytes);
            while run.position() < bytes.len() {
                // Sort items are a little-endian u128 key and a sized payload.
                let low = run.u64()?;
                let high = run.u64()?;
                let payload = run.bytes(bytes.len())?;
                if name.starts_with("rows-run-") {
                    assert!(payload.is_empty());
                    assert_eq!(high, 1 + 10 * ((low - 1) / 10));
                    rows += 1;
                } else {
                    assert!(name.starts_with("sessions-run-"));
                    assert_eq!(high, 0);
                    let mut record = Decoder::<IndexCodec>::new(payload);
                    let scope = record.bytes(payload.len())?;
                    assert_eq!(scope.first(), Some(&17)); // UDP
                    assert!(!record.boolean()?); // no predecessor
                    let body = std::str::from_utf8(&payload[record.position()..]).unwrap();
                    let fields = json::document(format!("{{{body}}}"));
                    assert_eq!(fields.dec_at("birth_frame"), low);
                    assert!(fields.get("identity").is_none());
                    sessions += 1;
                }
            }
            intermediate.push(bytes);
        }
        assert!(rows > 1 && sessions > 1);
        Ok(())
    })
    .unwrap();
    assert!(!intermediate.is_empty());
    let indexed = read(built);
    let digest = indexed.receipt.str_at("source.sha256");
    assert_eq!(digest, sha256::hex(&capture));
    assert_absent(&intermediate, digest);
    assert_eq!(indexed.sessions.len(), 16);
    for (i, session) in indexed.sessions.iter().enumerate() {
        let birth = 1 + 10 * i as u64;
        assert_eq!(session.dec_at("birth_frame"), birth);
        assert_eq!(
            indexed.frames_of(session),
            (birth..birth + 10).collect::<Vec<_>>()
        );
        assert_absent(&intermediate, session.str_at("identity"));
    }
}

#[test]
fn a_build_killed_at_any_step_is_recovered_by_the_next() {
    let root = scratch!("crash-killed");
    let source = capture(&root);
    let clean = build(&source, &root.join("clean"), &config("v1")).unwrap();
    for (name, step) in STEPS {
        let out = root.join(name);
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "crash::child", "--nocapture", "--test-threads=1"])
            .env(AT, name)
            .env(SOURCE, &source)
            .env(ROOT, &out)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(KILLED), "{name}");
        // The binding is in place from Linked on (durable from Bound on), the
        // run from Renamed on, and the killed build's scratch space is left
        // behind. A process exit loses nothing the kernel holds, so this
        // shows recovery from each step, not durability across power loss.
        assert_eq!(
            count(&out.join("versions")),
            usize::from(!matches!(step, Step::BeforeFinalize | Step::Written))
        );
        let published = matches!(step, Step::Renamed | Step::Published);
        assert_eq!(count(&out.join("runs")), usize::from(published), "{name}");
        assert_eq!(count(&out.join("work")), 1, "{name}");

        let again = build(&source, &out, &config("v1")).unwrap();
        assert_eq!(again.reused, published, "{name}");
        assert_eq!(again.receipt, clean.receipt, "{name}");
        // The next build never reads the stale scratch space; it stays
        // until removed, and removing it changes nothing.
        assert_eq!(count(&out.join("work")), 1, "{name}");
        fs::remove_dir_all(out.join("work")).unwrap();
        assert!(build(&source, &out, &config("v1")).unwrap().reused);
    }
}

#[test]
fn a_build_that_fails_at_any_step_is_recovered_by_the_next() {
    let root = scratch!("crash-failed");
    let source = capture(&root);
    let clean = build(&source, &root.join("clean"), &config("v1")).unwrap();
    for (name, step) in STEPS {
        let out = root.join(name);
        // The failure stands for the I/O error a real step could meet, such
        // as the sync after the rename.
        let error = build_with_hook(&source, &out, &config("v1"), &mut |s| {
            if s == step {
                return Err(Error::new(ErrorCode::Io, 0, "injected", name));
            }
            Ok(())
        })
        .unwrap_err();
        assert_eq!(error.field, "injected");
        // A failed build removes its scratch space; what it made durable
        // stays.
        assert_eq!(count(&out.join("work")), 0, "{name}");
        let published = matches!(step, Step::Renamed | Step::Published);
        assert_eq!(count(&out.join("runs")), usize::from(published), "{name}");
        let again = build(&source, &out, &config("v1")).unwrap();
        assert_eq!(
            (again.reused, again.receipt),
            (published, clean.receipt.clone())
        );
    }
}

/// A binding left by a killed build holds the next build of other bytes for
/// the same object version to the first bytes, as a published run would.
#[test]
fn a_binding_left_by_a_killed_build_still_binds_the_version() {
    let root = scratch!("crash-binding");
    let source = capture(&root);
    let out = root.join("index");
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash::child", "--nocapture", "--test-threads=1"])
        .env(AT, "bound")
        .env(SOURCE, &source)
        .env(ROOT, &out)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(KILLED));
    fs::write(&source, pcap(&connection((A, 40_000), (B, 80), 8, 3))).unwrap();
    let error = build(&source, &out, &config("v1")).unwrap_err();
    assert_eq!(
        (error.code.as_str(), error.field),
        ("source_mismatch", "object_version")
    );
}
