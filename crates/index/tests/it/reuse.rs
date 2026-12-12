//! A published run is reused only while every file still matches its receipt,
//! and a run that does not is refused, never rebuilt over.
use crate::support::*;
use pcap_evidence_index::build::{
    build_with_hook, Step, RANGE_INDEX, RECEIPT, SESSIONS, SESSION_FRAMES, UNASSIGNED,
};
use pcap_evidence_index::{build, Built, Error};
use pcap_evidence_testkit::packet::Ethernet;
use pcap_evidence_testkit::scratch;
use std::fs;
use std::path::{Path, PathBuf};

const C: End = (A, 40_000);
const S: End = (B, 80);
const FILES: [&str; 5] = [RANGE_INDEX, SESSIONS, SESSION_FRAMES, UNASSIGNED, RECEIPT];

/// A capture whose every output holds bytes: a session of `data` segments
/// and an unassigned frame.
fn capture(isn: u32, data: usize) -> Vec<u8> {
    let mut frames = connection(C, S, isn, data);
    frames.push(Ethernet::new(0x0806).frame(&[0u8; 28]));
    pcap(&frames)
}

/// A published run of `capture` under `root/index`, as object version `version`.
fn published(root: &Path, version: &str, isn: u32, data: usize) -> (PathBuf, Built) {
    let source = root.join(format!("{version}.pcap"));
    fs::write(&source, capture(isn, data)).unwrap();
    let built = build(&source, &root.join("index"), &config(version)).unwrap();
    (source, built)
}

fn rebuild(root: &Path, source: &Path, version: &str) -> Result<Built, Error> {
    build(source, &root.join("index"), &config(version))
}

fn refused(result: Result<Built, Error>, why: &str) -> Error {
    match result {
        Ok(built) => panic!("{why}: reused {}", built.directory.display()),
        Err(error) => error,
    }
}

#[test]
fn an_unchanged_run_is_reused_with_its_receipt() {
    let root = scratch!("reuse-unchanged");
    let (source, first) = published(&root, "v1", 7, 2);
    let again = rebuild(&root, &source, "v1").unwrap();
    assert!(!first.reused && again.reused);
    assert_eq!(first.receipt, again.receipt);
    assert_eq!(first.directory, again.directory);
}

#[test]
fn a_damaged_truncated_or_missing_file_refuses_reuse() {
    for name in FILES {
        for damage in ["flip", "truncate", "delete"] {
            let root = scratch!(&format!("reuse-{damage}-{}", name.replace('.', "_")));
            let (source, built) = published(&root, "v1", 7, 2);
            let path = built.directory.join(name);
            let mut bytes = fs::read(&path).unwrap();
            match damage {
                "flip" => {
                    // In the receipt, a digit of the run key, which the
                    // receipt must hold; elsewhere, a byte two thirds in.
                    let at = match name {
                        RECEIPT => find(&bytes, b"\"run\":\"") + 7,
                        _ => bytes.len() * 2 / 3,
                    };
                    bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
                    fs::write(&path, bytes).unwrap();
                }
                "truncate" => fs::write(&path, &bytes[..bytes.len() - 1]).unwrap(),
                _ => fs::remove_file(&path).unwrap(),
            }
            let error = refused(rebuild(&root, &source, "v1"), &format!("{damage} {name}"));
            assert_eq!(
                error.code.as_str(),
                "invalid_index",
                "{damage} {name}: {error}"
            );
            // The damaged run stays as it was found.
            assert_eq!(path.exists(), damage != "delete");
        }
    }
}

#[test]
fn a_file_from_another_run_refuses_reuse() {
    for name in FILES {
        let root = scratch!(&format!("reuse-swap-{}", name.replace('.', "_")));
        let (source, one) = published(&root, "v1", 7, 2);
        let (_, other) = published(&root, "v2", 9, 3);
        fs::copy(other.directory.join(name), one.directory.join(name)).unwrap();
        let error = refused(rebuild(&root, &source, "v1"), name);
        assert_eq!(error.code.as_str(), "invalid_index", "{name}: {error}");
    }
}

#[test]
fn an_altered_receipt_refuses_reuse() {
    let root = scratch!("reuse-receipt");
    let (source, built) = published(&root, "v1", 7, 2);
    let path = built.directory.join(RECEIPT);
    let original = fs::read_to_string(&path).unwrap();
    let receipt = json(&original);
    let source_sha = receipt.str_at("source.sha256").to_owned();
    let output_sha = receipt.str_at("outputs[1].sha256").to_owned();
    let idle = format!(
        "\"idle_frames\":\"{}\"",
        receipt.dec_at("profile.idle_frames")
    );
    let other_sha = "ab".repeat(32);
    let alterations = [
        ("profile", idle, "\"idle_frames\":\"1\"".to_owned()),
        ("source", source_sha, other_sha.clone()),
        ("output digest", output_sha, other_sha),
        (
            "frame count",
            format!("\"assigned\":\"{}\"", receipt.dec_at("frames.assigned")),
            "\"assigned\":\"0\"".to_owned(),
        ),
        (
            "member name",
            "\"limitations\"".into(),
            "\"limitation\"".into(),
        ),
        (
            "session count name",
            "\"peak_open\":".into(),
            "\"peak_opened\":".into(),
        ),
        (
            "session count type",
            "\"ledger_cuts\":\"0\"".into(),
            "\"ledger_cuts\":{}".into(),
        ),
        (
            "session count leading zero",
            "\"ledger_cuts\":\"0\"".into(),
            "\"ledger_cuts\":\"00\"".into(),
        ),
        (
            "session count explicit sign",
            "\"ledger_cuts\":\"0\"".into(),
            "\"ledger_cuts\":\"+0\"".into(),
        ),
        (
            "session count overflow",
            "\"ledger_cuts\":\"0\"".into(),
            "\"ledger_cuts\":\"18446744073709551616\"".into(),
        ),
        (
            "extra session count",
            "\"tcp_late_syn_after_data\":".into(),
            "\"extra\":\"1\",\"tcp_late_syn_after_data\":".into(),
        ),
        ("spacing", "\"schema\":".into(), "\"schema\": ".into()),
        ("trailing text", "}\n".into(), "}{}\n".into()),
        ("no final newline", "}\n".into(), "}".into()),
    ];
    for (what, from, to) in alterations {
        assert!(original.contains(&from), "{what}");
        fs::write(&path, original.replacen(&from, &to, 1)).unwrap();
        let error = refused(rebuild(&root, &source, "v1"), what);
        assert_eq!(error.code.as_str(), "invalid_index", "{what}: {error}");
    }
    fs::write(&path, &original).unwrap();
    assert!(rebuild(&root, &source, "v1").unwrap().reused);
}

#[test]
fn an_extra_entry_or_a_missing_binding_refuses_reuse() {
    let root = scratch!("reuse-entries");
    let (source, built) = published(&root, "v1", 7, 2);
    fs::write(built.directory.join("notes.txt"), b"x").unwrap();
    let error = refused(rebuild(&root, &source, "v1"), "an extra file");
    assert_eq!(error.field, "run_directory");
    fs::remove_file(built.directory.join("notes.txt")).unwrap();
    fs::create_dir(built.directory.join("sub")).unwrap();
    let error = refused(rebuild(&root, &source, "v1"), "a subdirectory");
    assert_eq!(error.field, "run_directory");
    fs::remove_dir(built.directory.join("sub")).unwrap();
    assert!(rebuild(&root, &source, "v1").unwrap().reused);

    for binding in fs::read_dir(root.join("index/versions")).unwrap() {
        fs::remove_file(binding.unwrap().path()).unwrap();
    }
    let error = refused(rebuild(&root, &source, "v1"), "no binding");
    assert_eq!(
        (error.code.as_str(), error.field),
        ("invalid_index", "object_version_binding")
    );
}

/// A binding that is not a source length and SHA-256 is a damaged binding,
/// not evidence that the source changed: it is refused as `invalid_index`,
/// while a well-formed binding to other bytes is `source_mismatch`.
#[test]
fn a_damaged_binding_is_not_a_source_mismatch() {
    let root = scratch!("reuse-damaged-binding");
    let (source, _) = published(&root, "v1", 7, 2);
    let binding = fs::read_dir(root.join("index/versions"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = fs::read(&binding).unwrap();
    assert_eq!(bytes.len(), 40);
    for damaged in [&bytes[..39], &[bytes.as_slice(), b"x"].concat()[..]] {
        fs::write(&binding, damaged).unwrap();
        let error = refused(rebuild(&root, &source, "v1"), "a damaged binding");
        assert_eq!(
            (error.code.as_str(), error.field),
            ("invalid_index", "object_version_binding"),
            "{} bytes",
            damaged.len()
        );
    }
    let mut other = bytes.clone();
    other[39] ^= 1;
    fs::write(&binding, &other).unwrap();
    let error = refused(rebuild(&root, &source, "v1"), "another binding");
    assert_eq!(
        (error.code.as_str(), error.field),
        ("source_mismatch", "object_version")
    );
    fs::write(&binding, &bytes).unwrap();
    assert!(rebuild(&root, &source, "v1").unwrap().reused);
}

/// With its binding removed, an object version that a published run indexes
/// is not bound again to other bytes under another profile; nor is any
/// version while a run's receipt cannot be read to show which it indexes.
#[test]
fn a_published_version_whose_binding_is_missing_is_not_bound_again() {
    let root = scratch!("reuse-rebind");
    let (source, _) = published(&root, "v1", 7, 2);
    for binding in fs::read_dir(root.join("index/versions")).unwrap() {
        fs::remove_file(binding.unwrap().path()).unwrap();
    }
    fs::write(&source, capture(9, 3)).unwrap();
    let mut other = config("v1");
    other.community_id_seed = 7;
    let error = refused(build(&source, &root.join("index"), &other), "a rebinding");
    assert_eq!(
        (error.code.as_str(), error.field),
        ("invalid_index", "object_version_binding")
    );
    assert_eq!(
        fs::read_dir(root.join("index/versions")).unwrap().count(),
        0
    );

    // Another version builds, unless a run cannot show what it indexes.
    let stray = root.join("index/runs/stray");
    fs::create_dir(&stray).unwrap();
    let error = refused(
        build(&source, &root.join("index"), &config("v2")),
        "a stray run",
    );
    assert_eq!(error.field, "object_version_binding");
    fs::remove_dir(&stray).unwrap();
    assert!(
        !build(&source, &root.join("index"), &config("v2"))
            .unwrap()
            .reused
    );
}

/// A reuse holds the range index's non-packet records under the current
/// budget, as a build of the same source would: a run with more is refused.
#[test]
fn a_reuse_holds_no_more_metadata_records_than_its_budget() {
    let root = scratch!("reuse-metadata");
    let source = root.join("capture.pcapng");
    let frame = udp((A, 1), (B, 2), b"x");
    let capture = pcap_evidence_testkit::capture::PcapNg::new()
        .interface(1, 0)
        .packet(0, 1, &frame)
        .bytes();
    fs::write(&source, capture).unwrap();
    rebuild(&root, &source, "v1").unwrap();
    let mut c = config("v1");
    c.max_metadata_records = 1;
    let error = refused(build(&source, &root.join("index"), &c), "over budget");
    assert_eq!(error.field, "range_index_metadata_records");
    c.max_metadata_records = 2;
    assert!(build(&source, &root.join("index"), &c).unwrap().reused);
}

/// A build that loses the race to publish verifies the winner's run as a
/// reuse does, so a damaged winner is refused rather than returned.
#[test]
fn a_build_that_loses_the_race_verifies_the_winner() {
    let root = scratch!("reuse-race");
    let (source, built) = published(&root, "v1", 7, 2);
    let sessions = built.directory.join(SESSIONS);
    let mut bytes = fs::read(&sessions).unwrap();
    bytes.pop();
    fs::write(&sessions, bytes).unwrap();
    let aside = built.directory.with_extension("aside");
    fs::rename(&built.directory, &aside).unwrap();
    // The damaged run reappears after this build has looked for it and
    // before it renames its own into place.
    let mut hook = |step| {
        if step == Step::Synced {
            fs::rename(&aside, &built.directory).unwrap();
        }
        Ok(())
    };
    let error = refused(
        build_with_hook(&source, &root.join("index"), &config("v1"), &mut hook),
        "a damaged winner",
    );
    assert_eq!(error.code.as_str(), "invalid_index", "{error}");
    assert_eq!(fs::read_dir(root.join("index/work")).unwrap().count(), 0);
}

fn find(bytes: &[u8], needle: &[u8]) -> usize {
    bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap()
}

fn json(text: &str) -> pcap_evidence_testkit::json::Value {
    pcap_evidence_testkit::json::document(text)
}
