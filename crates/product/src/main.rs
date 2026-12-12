#![forbid(unsafe_code)]
use pcap_evidence::cli_options;
use pcap_evidence_core::{
    cli::{self, usage},
    json::Json,
    publish::{write_new, write_new_with, ByteBudget},
};
use pcap_evidence_product::{
    output::{EventFormat, ProductSink},
    overlay,
    protocols::Protocol,
    registry, Result,
};
use pcap_evidence_stream::StreamConfig;
use std::{
    fs::File,
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
const HELP:&str="pcap-product 0.2.0\nUSAGE: pcap-product analyze CAPTURE [--profile it-light|it-full|ics-core|ics-full]\n [--format ndjson|tlv] [-o NEW_FILE] [--max-packets N] [--max-output-bytes N]\n [--max-source-bytes N] [--run-id ID] [--window-bytes N] [--include-payload] [--evidence]\n [--strict-checksums] [--overlap reject|first|last] [--allow-port-hints]\n [--dnp3-port N[,N...]] [--modbus-port N[,N...]] [--iec104-port N[,N...]]\n [--register-map FILE [--capture-point NAME] --interpretations NEW_FILE]\n pcap-product registry\n pcap-product --version\nOffline local files only. Full-history reconstruction is NOT claimed.\n";
struct Args {
    input: PathBuf,
    output: Option<PathBuf>,
    profile: String,
    format: EventFormat,
    run: String,
    max_packets: u64,
    max_output: u64,
    c: StreamConfig,
    overlay: overlay::Options,
    interpretations: Option<PathBuf>,
}
fn args(v: &[String]) -> Result<Args> {
    if v.len() < 2 || v[0] != "analyze" {
        return Err(usage("expected analyze CAPTURE; see --help"));
    }
    let mut a = Args {
        input: PathBuf::from(&v[1]),
        output: None,
        profile: "ics-full".into(),
        format: EventFormat::Ndjson,
        run: "analysis".into(),
        max_packets: u64::MAX,
        // AD-9: no default above 1 GiB; `--max-output-bytes` raises it.
        max_output: 1024 * 1024 * 1024,
        c: StreamConfig::default(),
        overlay: Default::default(),
        interpretations: None,
    };
    a.c.max_detectors = 64;
    let mut i = 2;
    let mut seen = std::collections::BTreeSet::new();
    while i < v.len() {
        let flag = if v[i] == "-o" {
            "--output"
        } else {
            v[i].as_str()
        };
        let first = seen.insert(flag.to_owned());
        if !first && !cli_options::REPEATABLE.contains(&flag) {
            return Err(usage("duplicate option"));
        }
        let switch = matches!(
            flag,
            "--include-payload" | "--evidence" | "--strict-checksums" | "--allow-port-hints"
        );
        let value = if switch {
            ""
        } else {
            i += 1;
            v.get(i)
                .ok_or_else(|| usage("missing option value"))?
                .as_str()
        };
        i += 1;
        if cli_options::apply(&mut a.c.base, flag, value, first)? {
            continue;
        }
        match flag {
            "--include-payload" => a.c.include_payload = true,
            "--allow-port-hints" => a.c.allow_port_hints = true,
            "--output" => a.output = Some(value.into()),
            "--register-map" => a.overlay.register_map = Some(value.into()),
            "--capture-point" => a.overlay.capture_point = Some(value.into()),
            "--interpretations" => a.interpretations = Some(value.into()),
            "--profile" => a.profile = value.into(),
            "--format" => {
                a.format = EventFormat::from_name(value).ok_or_else(|| usage("invalid format"))?
            }
            "--run-id" => a.run = value.into(),
            "--max-packets" => {
                a.max_packets = value.parse().map_err(|_| usage("invalid packet budget"))?
            }
            "--max-output-bytes" => {
                a.max_output = value.parse().map_err(|_| usage("invalid output budget"))?
            }
            "--max-source-bytes" => {
                a.c.max_source_bytes = value.parse().map_err(|_| usage("invalid source budget"))?
            }
            "--window-bytes" => {
                a.c.window_payload = value.parse().map_err(|_| usage("invalid window budget"))?
            }
            _ => return Err(usage("unknown option")),
        }
    }
    if a.max_packets == 0 || a.max_output == 0 {
        return Err(usage("invalid budget"));
    }
    a.c.validate()?;
    if a.overlay.register_map.is_some() != a.interpretations.is_some() {
        return Err(usage(
            "--register-map and --interpretations must be used together",
        ));
    }
    a.overlay.validate(&a.c)?;
    Ok(a)
}
fn analyze(a: &Args, w: &mut dyn Write) -> Result<Option<String>> {
    let input = File::open(&a.input)?;
    if !input.metadata()?.is_file() {
        return Err(usage("capture must be a regular file"));
    }
    let r = registry::registry(&a.c, &a.profile)?;
    let mut document = None;
    let mut writer = ByteBudget {
        inner: w,
        remaining: a.max_output,
    };
    a.format
        .write(&mut writer, a.run.clone(), a.c.max_event_bytes, |sink| {
            let mut product = ProductSink {
                inner: sink,
                packets: 0,
                maximum: a.max_packets,
                profile: a.profile.clone(),
                emitted: 0,
            };
            let (_, report) = a.overlay.analyze(input, a.c.clone(), &r, &mut product)?;
            document = report;
            Ok(())
        })?;
    if let Some(doc) = &document {
        overlay::check_budget(doc, writer.remaining)?;
    }
    Ok(document)
}

fn target(path: &Path) -> Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(parent.canonicalize()?.join(
        path.file_name()
            .ok_or_else(|| usage("expected a file name"))?,
    ))
}

/// Refuse known conflicts before stream output. The sidecar may live on a
/// different filesystem, so publish it last. A late sidecar publication
/// failure leaves the already completed wire output intact.
fn publish(a: &Args) -> Result<()> {
    if let Some(sidecar) = &a.interpretations {
        let path = target(sidecar)?;
        if a.output.as_deref().map(target).transpose()?.as_ref() == Some(&path) {
            return Err(usage("wire events and interpretations need distinct files"));
        }
        match path.symlink_metadata() {
            Ok(_) => {
                return Err(pcap_evidence_core::Error::new(
                    pcap_evidence_core::ErrorCode::OutputExists,
                    0,
                    "output",
                    "interpretations destination already exists",
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let document = if let Some(path) = &a.output {
        let mut doc = None;
        write_new_with(path, a.max_output, |out| {
            doc = analyze(a, out)?;
            Ok(())
        })?;
        doc
    } else {
        let mut writer = BufWriter::with_capacity(256 * 1024, io::stdout().lock());
        let result = analyze(a, &mut writer);
        writer.flush()?;
        result?
    };
    if let Some((path, doc)) = a.interpretations.as_ref().zip(document) {
        write_new(path, doc.as_bytes())?;
    }
    Ok(())
}
fn main() -> ExitCode {
    let v = match cli::text_args() {
        Ok(v) => v,
        Err(e) => return cli::fail(&e),
    };
    if v == ["--version"] {
        println!("pcap-product 0.2.0");
        return ExitCode::SUCCESS;
    }
    if v.is_empty() || v == ["--help"] || v == ["-h"] {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if v == ["registry"] {
        println!(
            "{}",
            Json::array(Protocol::ALL.iter().map(|p| Json::object([
                ("protocol", p.name().into()),
                ("feature", p.feature().into()),
                ("enabled", p.compiled().into()),
                ("transport", p.transport().into()),
                ("support", "metadata-only".into())
            ])))
            .encode()
        );
        return ExitCode::SUCCESS;
    }
    let result = args(&v).and_then(|a| publish(&a));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => cli::fail(&e),
    }
}
