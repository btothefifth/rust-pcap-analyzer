//! The rows that a search keeps of a result, without the result. This makes the evidence in
//! memory, as the two programs would write it, and tells what digests their files would have.
//! So a row names exactly one result, and whoever opens it gets that or a refusal.
mod findings;
mod outline;
mod points;
mod project;
mod tree;

use crate::{bad, build, model::Maps, name, Digest, MAX_BYTES, MAX_OUTPUT};
use pcap_evidence_core::{hex, json::Json as J, sha256, Error, Result};
use pcap_evidence_export::{replay_input, replay_session, Limits};
use pcap_evidence_index::receipt::Receipt;
use std::{collections::BTreeMap, path::Path, path::PathBuf};

/// What a program may read of an export for a replay.
const MAX_PACKETS: usize = 16_384;
const MAX_CAPTURE: u64 = 16 << 20;

/// What all rows of a result have in common.
pub struct Base {
    key: J,
    members: Vec<(&'static str, J)>,
}

fn number(value: i64) -> Result<J> {
    u64::try_from(value)
        .map(J::Number)
        .map_err(|_| bad("rows_number"))
}

fn canonical(value: &J) -> String {
    value.canonical()
}

impl Base {
    /// Read a declaration of the entry in the snapshot, the session and the part of it.
    pub fn parse(text: &str, key: &Digest) -> Result<Self> {
        let row = Receipt::declaration_with_width(text, 64, 8)?;
        let scalar = |path: &str| -> Result<J> {
            match row.raw(path)?.parse() {
                Ok(n) => Ok(J::Number(n)),
                Err(_) => row.string(path).map(J::String),
            }
        };
        let object = |path: &str, names: &[&'static str]| -> Result<J> {
            let given = row.keys(path)?;
            if given.iter().any(|k| !names.contains(k)) {
                return Err(bad("rows_declaration"));
            }
            let given = names.iter().filter(|k| given.contains(k));
            let member = |k: &&'static str| Ok((*k, scalar(&format!("{path}.{k}"))?));
            Ok(J::Object(given.map(member).collect::<Result<_>>()?))
        };
        let point = match row.raw("capture_point")?.starts_with('{') {
            true => object("capture_point", &["store", "key", "version"])?,
            false => scalar("capture_point")?,
        };
        let key = J::from(name(key));
        let mut members = vec![
            ("capture_point", point),
            ("epoch", scalar("epoch")?),
            ("revision", scalar("revision")?),
            ("session", scalar("session")?),
            ("analysis_key", key.clone()),
        ];
        if row.keys("")?.contains(&"part") {
            let names = ["first", "last", "start", "later"];
            members.push(("part", object("part", &names)?));
        }
        Ok(Self { key, members })
    }
}

/// The size and the digest of the file that `write` would make.
fn file(path: &'static str, write: impl FnOnce(&mut dyn FnMut(&str))) -> Result<(usize, J)> {
    let mut sha = sha256::Sha256::new();
    let mut size = 0;
    write(&mut |chunk| {
        size += chunk.len();
        sha.update(chunk.as_bytes());
    });
    if size > MAX_OUTPUT {
        return Err(Error::limit("rendered_output_bytes"));
    }
    let row = J::object([
        ("path", path.into()),
        ("bytes", J::Number(size as u64)),
        ("sha256", hex::encode(&sha.finalize()).into()),
    ]);
    Ok((size, row))
}

pub fn rows(
    dir: &Path,
    ranges: &BTreeMap<u32, PathBuf>,
    key: Digest,
    omit: bool,
    model: Option<(&Maps, &str)>,
    base: &Base,
) -> Result<J> {
    let limits = Limits {
        max_packets: MAX_PACKETS,
        max_bytes: MAX_CAPTURE.min(MAX_BYTES as u64),
        max_document_bytes: MAX_OUTPUT,
        ..Limits::default()
    };
    let input = replay_input::read(dir, Some(key), &limits)?;
    let replay = replay_session(dir, Some(key), &limits)?;
    let bundles = match model {
        Some((maps, point)) => build::mapped_replay(dir, ranges, Some(key), omit, maps, point),
        None => build::replay(dir, ranges, Some(key), omit),
    }?;
    // The array of all bundles, without a copy of them.
    let documents = |put: &mut dyn FnMut(&str)| {
        put("[");
        for (n, bundle) in bundles.iter().enumerate() {
            if n > 0 {
                put(",");
            }
            bundle.json().canonical_chunks(&mut *put);
        }
        put("]");
    };
    let files = [
        file("bundles.json", documents)?,
        file("replay.json", |put| replay.canonical_chunks(put))?,
    ];
    // The program that makes the bundles also counts what is around them.
    if files[0].0 + r#"{"bundles":}"#.len() + 1 > MAX_OUTPUT {
        return Err(Error::limit("rendered_output_bytes"));
    }
    let mut projection = project::build(&input, &replay, &bundles, base)?;
    let units = std::mem::take(&mut projection.units);
    let findings = findings::build(&input, &replay, &bundles, units)?;
    let outline = outline::build(&projection)?;
    Ok(J::object([
        ("schema", "pcap-evidence.transaction-rows.v1".into()),
        ("key", base.key.clone()),
        ("manifest_sha256", input.manifest.into()),
        ("files", J::array(files.into_iter().map(|(_, row)| row))),
        (
            "projection",
            J::object([
                ("rows", J::Array(projection.rows)),
                ("exchanges", J::Array(projection.exchanges)),
                ("replied", J::Array(projection.replied)),
                ("maps", J::Array(projection.maps)),
                ("gaps", J::Array(projection.gaps)),
                ("undecoded", J::Array(projection.undecoded)),
                ("points", J::Array(projection.points)),
                ("unread", J::Array(projection.unread)),
            ]),
        ),
        ("findings", findings.unwrap_or(J::Null)),
        ("outline", outline),
    ]))
}
