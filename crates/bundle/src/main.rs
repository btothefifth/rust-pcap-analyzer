#![forbid(unsafe_code)]
use pcap_evidence_bundle::{
    capture, mapped_capture, mapped_replay,
    model::{Maps, MAX_MODEL_BYTES},
    render, replay,
    rows::{rows, Base},
    verify, Digest, MAX_BYTES, MAX_OUTPUT, MAX_REQUEST,
};
use pcap_evidence_core::{
    cli::{self, usage, ArgCursor},
    hex, publish, sha256, Error, ErrorCode, Result,
};
use pcap_evidence_index::receipt::Receipt;
use std::{collections::BTreeMap, io::Write, path::PathBuf, process::ExitCode};

/// How many files a rotation can have here.
const MAX_FILES: usize = 16_384;
const MAX_LIST: usize = 16 << 20;

fn digest(args: &mut ArgCursor) -> Result<Digest> {
    hex::decode_array(&args.text("SHA-256")?).ok_or_else(|| usage("expected SHA-256"))
}
/// The files of each member, for more of them than a command line can hold.
#[derive(Default)]
struct Files {
    indexes: BTreeMap<u32, PathBuf>,
    sources: BTreeMap<u32, PathBuf>,
}

impl Files {
    fn add(&mut self, option: &str, member: u32, path: PathBuf) -> Result<()> {
        let files = match option {
            "--index" => &mut self.indexes,
            _ => &mut self.sources,
        };
        if files.len() >= MAX_FILES {
            return Err(Error::limit("members"));
        }
        match files.insert(member, path) {
            None => Ok(()),
            Some(_) => Err(usage("duplicate member")),
        }
    }

    fn read(&mut self, list: &std::path::Path) -> Result<()> {
        let raw = publish::read_bounded(list, MAX_LIST)?;
        let text = std::str::from_utf8(&raw).map_err(|_| usage("file list encoding"))?;
        let list = Receipt::declaration(text, 8 * MAX_FILES)?;
        for i in 0..list.array_len("files")? {
            let row = format!("files.{i}");
            let member = list.raw(&format!("{row}.member"))?;
            let member = member.parse().map_err(|_| usage("file list member"))?;
            for name in list.keys(&row)? {
                let path = || Ok::<_, Error>(list.string(&format!("{row}.{name}"))?.into());
                match name {
                    "member" => {}
                    "index" => self.add("--index", member, path()?)?,
                    "source" => self.add("--source", member, path()?)?,
                    _ => return Err(usage("file list row")),
                }
            }
        }
        Ok(())
    }
}

fn run() -> Result<()> {
    let mut args = ArgCursor::new(std::env::args_os().skip(1));
    if args.peek() == Some(std::ffi::OsStr::new("validate-map")) {
        args.next_os();
        let path = args.path("model")?;
        args.finish()?;
        let bytes = publish::read_bounded(&path, MAX_MODEL_BYTES)?;
        Maps::parse(std::str::from_utf8(&bytes).map_err(|_| usage("register map encoding"))?)?;
        let mut out = std::io::stdout().lock();
        out.write_all(&bytes)?;
        if !bytes.ends_with(b"\n") {
            out.write_all(b"\n")?;
        }
        return Ok(());
    }
    let (check, listing) = match args.text("operation")?.as_str() {
        "build" => (false, false),
        "check" => (true, false),
        "rows" => (false, true),
        _ => return Err(usage(
            "pcap-bundle build|check|rows CAPTURE [--omit-payload] [--request FILE] [--base FILE]",
        )),
    };
    let path = args.path("capture or export directory")?;
    let (mut snapshot, mut expected, mut request, mut base) = (None, None, None, None);
    let (mut map, mut pin, mut point) = (None, None, None);
    let (mut omit, mut exported) = (false, false);
    let mut files = Files::default();
    while let Some(flag) = args.next_text("option")? {
        match flag.as_str() {
            "--snapshot" if snapshot.is_none() => snapshot = Some(digest(&mut args)?),
            "--source-sha256" if expected.is_none() => expected = Some(digest(&mut args)?),
            "--request" if check && request.is_none() => request = Some(args.path("request")?),
            "--base" if listing && base.is_none() => base = Some(args.path("base")?),
            "--register-map" if map.is_none() => map = Some(args.path("register map")?),
            "--register-map-sha256" if pin.is_none() => pin = Some(digest(&mut args)?),
            "--capture-point" if point.is_none() => point = Some(args.text("capture point")?),
            "--omit-payload" if !omit => omit = true,
            "--export" if !exported => exported = true,
            "--index" | "--source" => {
                files.add(&flag, args.parse("member")?, args.path("member path")?)?;
            }
            "--files" => files.read(&args.path("file list")?)?,
            _ => return Err(usage("unsupported or repeated argument")),
        }
    }
    let Files {
        indexes,
        mut sources,
    } = files;
    if map.is_none() && (pin.is_some() || point.is_some()) {
        return Err(usage("expected --register-map"));
    }
    let maps = map
        .map(|path| -> Result<Maps> {
            let raw = publish::read_bounded(&path, MAX_MODEL_BYTES)?;
            if pin.is_some_and(|digest| digest != sha256::digest(&raw)) {
                return Err(Error::new(
                    ErrorCode::SourceMismatch,
                    0,
                    "register_map_sha256",
                    "model file changed",
                ));
            }
            Maps::parse(std::str::from_utf8(&raw).map_err(|_| usage("register map encoding"))?)
        })
        .transpose()?;
    let point = point.as_deref().unwrap_or("local");
    if exported == indexes.is_empty()
        || exported && expected.is_some()
        || check != request.is_some()
        || listing != (base.is_some() && exported && snapshot.is_some())
        || !check && !sources.is_empty()
    {
        return Err(usage(
            "check needs --request FILE. rows needs --base FILE, --export and --snapshot. --export needs --index MEMBER PATH for every source, or --files LIST.",
        ));
    }
    if let (Some(file), Some(key)) = (base, snapshot) {
        let raw = publish::read_bounded(&file, MAX_REQUEST)?;
        let text = std::str::from_utf8(&raw).map_err(|_| usage("base encoding"))?;
        let base = Base::parse(text, &key)?;
        let model = maps.as_ref().map(|maps| (maps, point));
        let out = rows(&path, &indexes, key, omit, model, &base)?
            .encode_bounded_line(MAX_OUTPUT)
            .map_err(|_| Error::limit("rendered_output_bytes"))?;
        std::io::stdout().lock().write_all(out.as_bytes())?;
        return Ok(());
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
    let build = || match (bytes.as_deref(), maps.as_ref()) {
        (Some(b), None) => capture(b, snapshot, omit),
        (None, None) => replay(&path, &indexes, snapshot, omit),
        (Some(b), Some(m)) => mapped_capture(b, snapshot, omit, m, point),
        (None, Some(m)) => mapped_replay(&path, &indexes, snapshot, omit, m, point),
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
