#![forbid(unsafe_code)]
mod live;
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
use pcap_evidence_stream::{EventSink, StreamConfig};
use std::{
    fs::File,
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
const HELP: &str = "pcap-product 0.2.0
USAGE: pcap-product analyze CAPTURE [--profile it-light|it-full|ics-core|ics-full]
 [--format ndjson|tlv] [-o NEW_FILE] [--max-packets N] [--max-output-bytes N]
 [--max-source-bytes N] [--run-id ID]
 [--window-packets N] [--window-bytes N] [--idle-frames N] [--idle-ns N]
 [--include-payload] [--evidence]
 [--strict-checksums] [--overlap reject|first|last] [--allow-port-hints]
 [--dnp3-port N[,N...]] [--modbus-port N[,N...]] [--iec104-port N[,N...]]
 [--register-map FILE [--capture-point NAME] --interpretations NEW_FILE]
 pcap-product live NEW_DIR --allow-live-capture --interface NAME --duration SECONDS
   (--filter BPF | --all-packets) [--snaplen BYTES] [--buffer-mib N]
   [--profile PROFILE] [--max-packets N] [--max-source-bytes N] [--max-output-bytes N]
   [--window-packets N] [--window-bytes N] [--idle-frames N] [--idle-ns N]
   [--strict-checksums] [--flush-records]
 pcap-product preview LIVE_DIR [--profile PROFILE] [--max-packets N]
   [--max-source-bytes N] [--max-output-bytes N] [analysis window and protocol options]
 pcap-product registry
 pcap-product --version
For prompt preview of quiet sessions, start live with --flush-records.
Repeat the analysis options for each preview. All rows, including preview.end, are provisional.
Live mode requires a local dumpcap installation. Full-history reconstruction is NOT claimed.
";
struct Args {
    path: PathBuf,
    live: Option<live::Options>,
    preview: bool,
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
impl Args {
    fn product<'a>(&self, inner: &'a mut dyn EventSink) -> ProductSink<'a> {
        ProductSink {
            inner,
            packets: 0,
            maximum: self.max_packets,
            profile: self.profile.clone(),
            emitted: 0,
        }
    }
}
fn args(v: &[String]) -> Result<Args> {
    if v.len() < 2 || !matches!(v[0].as_str(), "analyze" | "live" | "preview") {
        return Err(usage(
            "expected analyze CAPTURE, live NEW_DIR or preview LIVE_DIR; see --help",
        ));
    }
    let mut a = Args {
        path: PathBuf::from(&v[1]),
        live: (v[0] == "live").then(live::Options::default),
        preview: v[0] == "preview",
        output: None,
        profile: "ics-full".into(),
        format: EventFormat::Ndjson,
        run: "analysis".into(),
        max_packets: if v[0] == "analyze" { u64::MAX } else { 100_000 },
        // AD-9: no default above 1 GiB; `--max-output-bytes` raises it.
        max_output: 1024 * 1024 * 1024,
        c: StreamConfig::default(),
        overlay: Default::default(),
        interpretations: None,
    };
    if a.preview {
        a.c.max_source_bytes = 16 * 1024 * 1024;
        a.max_output = 64 * 1024 * 1024;
    }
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
        let switch = (a.live.is_some()
            && matches!(
                flag,
                "--allow-live-capture" | "--all-packets" | "--flush-records"
            ))
            || matches!(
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
            "--window-packets" => {
                a.c.window_packets = value
                    .parse()
                    .map_err(|_| usage("invalid window packet budget"))?
            }
            "--idle-frames" => {
                a.c.idle_frames = value
                    .parse()
                    .map_err(|_| usage("invalid idle frame budget"))?
            }
            "--idle-ns" => {
                a.c.base.idle_timeout_ns =
                    value.parse().map_err(|_| usage("invalid idle timeout"))?
            }
            _ => a
                .live
                .as_mut()
                .ok_or_else(|| usage("unknown option"))?
                .set(flag, value)?,
        }
    }
    if a.max_packets == 0 || a.max_output == 0 {
        return Err(usage("invalid budget"));
    }
    a.c.validate()?;
    if let Some(live) = &a.live {
        live.validate(&a)?;
    }
    if a.overlay.register_map.is_some() != a.interpretations.is_some() {
        return Err(usage(
            "--register-map and --interpretations must be used together",
        ));
    }
    a.overlay.validate(&a.c)?;
    Ok(a)
}
fn analyze(a: &Args, w: &mut dyn Write) -> Result<Option<String>> {
    let input = File::open(&a.path)?;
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
            let mut product = a.product(sink);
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
                ("support", p.support().into()),
                ("framing_version", p.decoder_version().into())
            ])))
            .encode()
        );
        return ExitCode::SUCCESS;
    }
    let result = args(&v).and_then(|a| match &a.live {
        Some(live) => live.capture(&a),
        None if a.preview => live::preview::show(&a),
        None => publish(&a),
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => cli::fail(&e),
    }
}
