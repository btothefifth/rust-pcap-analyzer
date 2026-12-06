//! Actual opt-in pipeline. Does not change the established pcap-product default.
#![forbid(unsafe_code)]
use pcap_evidence_core::{
    json::Json,
    provenance::{EvidenceBytes, PacketId},
    sha256, Error, ErrorCode, Result,
};
use pcap_evidence_product::{
    deep::{self, sink::DeepSink, Context, Limits},
    output::{ByteBudget, ProductSink},
    registry,
};
use pcap_evidence_stream::{analyze_reader, NdjsonSink, StreamConfig};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, Read, Write},
    path::Path,
};
fn usage() -> Error {
    Error::new(ErrorCode::Usage,0,"arguments","pcap-depth bgp import-mrt-stream MRT --workspace NEW_DIR --source-id ID --checkpoint ID [STREAM_LIMITS] | bgp chronology STORE [--with-store STORE] --workspace NEW_DIR [--peer-relationship unknown|internal|external] [--session-context observed|mrt-subtype] [--comparison-fields legacy-v1|per-field-v2] [--evidence-format shared-v3|legacy-v2] [STREAM_LIMITS] | bgp window STORE [--with-store STORE] --workspace NEW_DIR --asn N --asn-role origin|path-member --time-basis mrt-record|rib-originated|observation (--clock-source SOURCE_ID|--clock-scope SOURCE_ID|all-source-clocks) --start-ns I --end-ns I [--peer-relationship unknown|internal|external] [--session-context observed|mrt-subtype] [--comparison-fields legacy-v1|per-field-v2] [--evidence-format shared-v3|legacy-v2] [STREAM_LIMITS] | analyze CAPTURE --workspace NEW_DIR [--format ndjson|tlv] [--ua-security-none] [--max-source-bytes N] [--max-output-bytes N] [--max-bgp-journal-bytes N] | decode PROTOCOL UNIT [--function N] [--fcs] [--ua-security-none] | bgp import-mrt MRT --workspace NEW_DIR --source-id ID --checkpoint ID [--peer-relationship unknown|internal|external] [--max-mrt-bytes N] [--max-journal-bytes N] | bgp import-bmp BMP --workspace NEW_DIR --source-id ID --checkpoint ID [--peer-relationship unknown|internal|external] [--max-bmp-bytes N] [--max-journal-bytes N] | bgp changes STORE --output NEW_FILE [FILTERS] | bgp expectations STORE --profile PROFILE --output NEW_FILE | bgp policy STORE --policy-profile PROFILE --output NEW_FILE [FILTERS] [--peer-relationship unknown|internal|external] [--session-context observed|mrt-subtype] | bgp associate STORE --with-store STORE --comparison-namespace ID --clock-policy same-clock|ignore [--clock-basis BASIS] [--peer-relationship unknown|internal|external] [--other-peer-relationship unknown|internal|external] [--session-context observed|mrt-subtype] [--other-session-context observed|mrt-subtype] --output NEW_FILE | bgp replay|state|export STORE --output NEW_FILE [--peer-relationship unknown|internal|external] [--session-context observed|mrt-subtype] [--max-journal-bytes N] [--max-output-bytes N] | bgp query STORE --output NEW_FILE [--session ID] [--prefix CIDR] [--afi N] [--safi N] [--peer ID] [--source ID] [--checkpoint ID] [--status active|withdrawn|unresolved|collector_candidate] [--evidence legacy|full] [RICH_SELECTORS] [--peer-relationship unknown|internal|external] [--session-context observed|mrt-subtype] [--max-journal-bytes N] [--max-output-bytes N] | STREAM_LIMITS: --max-source-bytes N --max-store-bytes N --max-record-bytes N --max-records N --max-work N (exports also --max-output-bytes N, --max-rows N and --max-record-fields N, at most 65536) | RICH_SELECTORS: --prefix-mode exact|contains|contained-by --asn N --asn-role origin|path-member --community U16:U16 --large-community U32:U32:U32 --extended-community HEX16 --next-hop IP --partition ID --generation N --direction 0|1 --path-id absent|unknown|N --lifecycle N --attribute-scope current-effective|any-retained-version|observation-event --version-index N --occurrence-id ID --reported-clock-policy source-label|ingestion-label --reported-clock-id ID --reported-clock-source ID --reported-start-ns I --reported-end-ns I")
}

fn run(v: &[String]) -> Result<()> {
    if v.len() < 3 {
        return Err(usage());
    }
    let mut context = Context::default();
    let mut i = 3;
    let mut seen = std::collections::BTreeSet::new();
    while i < v.len() {
        if !seen.insert(v[i].as_str()) {
            return Err(usage());
        }
        match v[i].as_str() {
            "--function" => {
                i += 1;
                context.function = v.get(i).ok_or_else(usage)?.parse().map_err(|_| usage())?;
            }
            "--fcs" => context.fcs_present = true,
            "--ua-security-none" => context.ua_security_none = true,
            _ => return Err(usage()),
        }
        i += 1;
    }
    if v[0] == "decode" {
        let file = File::open(&v[2])?;
        if !file.metadata()?.is_file() {
            return Err(usage());
        }
        let l = Limits::default();
        let mut bytes = Vec::new();
        file.take(l.input_bytes as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > l.input_bytes {
            return Err(Error::limit("protocol_unit"));
        }
        let raw = EvidenceBytes::from_packet(
            &bytes,
            PacketId {
                capture: sha256::digest(&bytes),
                frame: 1,
                record_offset: 0,
            },
            0,
        );
        let result = deep::decode(&v[1], &raw, &context, &l)?;
        let output = Json::object([
            ("input_domain", "standalone_protocol_unit_not_pcap".into()),
            ("source_sha256", sha256::hex(&sha256::digest(&bytes)).into()),
            ("report", result.json()),
        ]);
        std::io::stdout()
            .lock()
            .write_all(output.encode_bounded_line(l.output_bytes)?.as_bytes())?;
        return Ok(());
    }
    Err(usage())
}
fn analyze(v: &[String]) -> Result<()> {
    if v.len() < 4 || v[0] != "analyze" || v[2] != "--workspace" {
        return Err(usage());
    }
    let workspace = Path::new(&v[3]);
    let input = Path::new(&v[1]);
    let mut context = Context::default();
    let mut format = "ndjson";
    let mut max_index = 1024u64 * 1024 * 1024;
    // AD-9: no default above 1 GiB; the `--max-*-bytes` flags raise them.
    let mut max_output = 1024u64 * 1024 * 1024;
    let mut max_bgp_journal = 1024u64 * 1024 * 1024;
    let mut max_source = StreamConfig::default().max_source_bytes;
    let mut i = 4;
    let mut seen = std::collections::BTreeSet::new();
    while i < v.len() {
        let flag = v[i].as_str();
        if !seen.insert(flag) {
            return Err(usage());
        }
        match flag {
            "--format" => {
                i += 1;
                format = v.get(i).ok_or_else(usage)?.as_str();
            }
            "--ua-security-none" => context.ua_security_none = true,
            "--max-index-bytes" => {
                i += 1;
                max_index = v.get(i).ok_or_else(usage)?.parse().map_err(|_| usage())?;
            }
            "--max-output-bytes" => {
                i += 1;
                max_output = v.get(i).ok_or_else(usage)?.parse().map_err(|_| usage())?;
            }
            "--max-source-bytes" => {
                i += 1;
                max_source = v.get(i).ok_or_else(usage)?.parse().map_err(|_| usage())?;
            }
            "--max-bgp-journal-bytes" => {
                i += 1;
                max_bgp_journal = v.get(i).ok_or_else(usage)?.parse().map_err(|_| usage())?;
            }
            _ => return Err(usage()),
        }
        i += 1;
    }
    if !["ndjson", "tlv"].contains(&format)
        || max_index < 64
        || max_output == 0
        || max_bgp_journal < 128
    {
        return Err(usage());
    }
    let f = File::open(input)?;
    if !f.metadata()?.is_file() {
        return Err(usage());
    }
    fs::create_dir(workspace)?;
    let out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(workspace.join(if format == "tlv" {
            "events.tlv.partial"
        } else {
            "events.ndjson.partial"
        }))?;
    let mut writer = ByteBudget {
        inner: BufWriter::with_capacity(256 * 1024, out),
        remaining: max_output,
    };
    let config = StreamConfig {
        max_detectors: 64,
        max_source_bytes: max_source,
        ..StreamConfig::default()
    };
    let registry = registry::registry(&config, "ics-full")?;
    let mut bgp_receipt = None;
    let result = (|| -> Result<()> {
        if format == "ndjson" {
            let mut output = NdjsonSink::new(&mut writer, "depth", config.max_event_bytes)?;
            {
                let mut sink = DeepSink::new(
                    &mut output,
                    File::open(input)?,
                    &workspace.join("packets.map"),
                    max_index,
                    max_source,
                    Limits::default(),
                    context.clone(),
                )?;
                sink.enable_bgp_journal(&workspace.join("bgp.journal.partial"), max_bgp_journal)?;
                let mut product = ProductSink {
                    inner: &mut sink,
                    packets: 0,
                    maximum: u64::MAX,
                    profile: "ics-full".into(),
                    emitted: 0,
                };
                let summary =
                    analyze_reader(BufReader::new(f), config.clone(), &registry, &mut product)?;
                bgp_receipt = sink.finish(&summary.source_sha256)?;
            }
            output.finish()?;
        } else {
            #[cfg(feature = "binary")]
            {
                let mut output = pcap_evidence_product::tlv::TlvSink::new(
                    &mut writer,
                    "depth".to_string(),
                    config.max_event_bytes,
                )?;
                {
                    let mut sink = DeepSink::new(
                        &mut output,
                        File::open(input)?,
                        &workspace.join("packets.map"),
                        max_index,
                        max_source,
                        Limits::default(),
                        context.clone(),
                    )?;
                    sink.enable_bgp_journal(
                        &workspace.join("bgp.journal.partial"),
                        max_bgp_journal,
                    )?;
                    let mut product = ProductSink {
                        inner: &mut sink,
                        packets: 0,
                        maximum: u64::MAX,
                        profile: "ics-full".into(),
                        emitted: 0,
                    };
                    let summary =
                        analyze_reader(BufReader::new(f), config.clone(), &registry, &mut product)?;
                    bgp_receipt = sink.finish(&summary.source_sha256)?;
                }
                output.finish()?;
            }
            #[cfg(not(feature = "binary"))]
            {
                return Err(Error::new(
                    ErrorCode::Usage,
                    0,
                    "feature",
                    "binary feature disabled",
                ));
            }
        }
        writer.flush()?;
        writer.inner.get_ref().sync_all()?;
        Ok(())
    })();
    let status = Json::object([
        ("schema", "pcap-evidence.depth-run.v1".into()),
        (
            "status",
            if result.is_ok() {
                "complete_source_read"
            } else {
                "incomplete"
            }
            .into(),
        ),
        ("all_protocol_gaps_closed", false.into()),
        (
            "source_binding",
            "requires_terminal_event_and_source_verification".into(),
        ),
        (
            "bgp_journal",
            bgp_receipt.as_ref().map_or(
                Json::Null,
                pcap_evidence_bgp::store::captured::JournalReceipt::json,
            ),
        ),
    ]);
    let receipt_partial = workspace.join("receipt.json.partial");
    let mut manifest = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&receipt_partial)?;
    manifest.write_all(status.encode().as_bytes())?;
    manifest.sync_all()?;
    if result.is_ok() {
        let name = if format == "tlv" {
            "events.tlv"
        } else {
            "events.ndjson"
        };
        fs::hard_link(
            workspace.join(format!("{name}.partial")),
            workspace.join(name),
        )?;
        fs::remove_file(workspace.join(format!("{name}.partial")))?;
        fs::hard_link(
            workspace.join("bgp.journal.partial"),
            workspace.join("bgp.journal"),
        )?;
        fs::remove_file(workspace.join("bgp.journal.partial"))?;
    }
    fs::hard_link(&receipt_partial, workspace.join("receipt.json"))?;
    fs::remove_file(receipt_partial)?;
    result
}

fn main() {
    let v: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|value| value.into_string())
        .collect()
    {
        Ok(values) => values,
        Err(_) => {
            eprintln!(
                "{}",
                Json::object([
                    ("error", "usage".into()),
                    ("field", "arguments".into()),
                    ("detail", "command arguments must be valid UTF-8".into()),
                ])
                .encode()
            );
            std::process::exit(2);
        }
    };
    if v.is_empty() || v == ["--help"] {
        println!("{}", usage().detail);
        return;
    }
    let result = if v[0] == "analyze" {
        analyze(&v)
    } else if v[0] == "bgp" {
        pcap_evidence_bgp::cli::run(&v, usage)
    } else {
        run(&v)
    };
    if let Err(e) = result {
        eprintln!(
            "{}",
            Json::object([
                ("error", e.code.as_str().into()),
                ("field", e.field.into()),
                ("detail", e.detail.into())
            ])
            .encode()
        );
        std::process::exit(4);
    }
}
