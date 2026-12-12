#![forbid(unsafe_code)]
use pcap_evidence_bundle::{
    capture, render, replay, verify, Digest, MAX_BYTES, MAX_OUTPUT, MAX_REQUEST,
};
use pcap_evidence_core::{
    cli::{self, usage, ArgCursor},
    hex, publish, sha256, Error, ErrorCode, Result,
};
use std::{collections::BTreeMap, io::Write, process::ExitCode};

fn digest(args: &mut ArgCursor) -> Result<Digest> {
    hex::decode_array(&args.text("SHA-256")?).ok_or_else(|| usage("expected SHA-256"))
}
fn run() -> Result<()> {
    let mut args = ArgCursor::new(std::env::args_os().skip(1));
    let check = match args.text("operation")?.as_str() {
        "build" => false,
        "check" => true,
        _ => {
            return Err(usage(
                "pcap-bundle build|check CAPTURE [--omit-payload] [--request FILE]",
            ))
        }
    };
    let path = args.path("capture or export directory")?;
    let (mut snapshot, mut expected, mut request) = (None, None, None);
    let (mut omit, mut exported) = (false, false);
    let (mut sources, mut indexes) = (BTreeMap::new(), BTreeMap::new());
    while let Some(flag) = args.next_text("option")? {
        match flag.as_str() {
            "--snapshot" if snapshot.is_none() => snapshot = Some(digest(&mut args)?),
            "--source-sha256" if expected.is_none() => expected = Some(digest(&mut args)?),
            "--request" if check && request.is_none() => request = Some(args.path("request")?),
            "--omit-payload" if !omit => omit = true,
            "--export" if !exported => exported = true,
            "--index" | "--source" => {
                let dest = if flag == "--index" {
                    &mut indexes
                } else {
                    &mut sources
                };
                if dest.len() >= 256 {
                    return Err(Error::limit("members"));
                }
                if dest
                    .insert(args.parse::<u32>("member")?, args.path("member path")?)
                    .is_some()
                {
                    return Err(usage("duplicate member"));
                }
            }
            _ => return Err(usage("unsupported or repeated argument")),
        }
    }
    if exported == indexes.is_empty()
        || exported && expected.is_some()
        || check != request.is_some()
        || !check && !sources.is_empty()
    {
        return Err(usage(
            "check needs --request FILE. --export needs --index MEMBER PATH for every source.",
        ));
    }
    let bytes = if exported {
        None
    } else {
        let bytes = publish::read_bounded(&path, MAX_BYTES)?;
        if expected.is_some_and(|sha| sha != sha256::digest(&bytes)) {
            return Err(Error::new(
                ErrorCode::SourceMismatch,
                0,
                "source_sha256",
                "capture changed",
            ));
        }
        sources.entry(0).or_insert(path.clone());
        Some(bytes)
    };
    let build = || match bytes.as_deref() {
        Some(b) => capture(b, snapshot, omit),
        None => replay(&path, &indexes, snapshot, omit),
    };
    let bundles = build()?;
    let out = if let Some(file) = request {
        let raw = publish::read_bounded(&file, MAX_REQUEST)?;
        let request = std::str::from_utf8(&raw).map_err(|_| usage("request encoding"))?;
        let id = verify::requested_bundle(request)?;
        let bundle = bundles
            .iter()
            .find(|b| b.digest() == id)
            .ok_or_else(|| usage("unknown bundle"))?;
        let cost = bytes.as_ref().map_or(MAX_BYTES, Vec::len);
        verify::check(bundle, request, &sources, cost as u64, build)?
            .encode_bounded_line(MAX_OUTPUT)
            .map_err(|_| Error::limit("rendered_output_bytes"))?
    } else {
        render(bundles)?
    };
    std::io::stdout().lock().write_all(out.as_bytes())?;
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => cli::fail(&e),
    }
}
