#![forbid(unsafe_code)]
use pcap_evidence_core::cli::{self, usage};
use pcap_evidence_history::application::{analyze, Request};
use pcap_evidence_history::query::History;
use pcap_evidence_history::{Error, ErrorCode, GenerationId, Result};
use pcap_evidence_protocols::depth::Limits;
use std::{io::Write, path::Path, process::ExitCode};
/// The default output budget: 1 GiB (AD-9). A larger budget is explicit.
const DEFAULT_MAX_OUTPUT_BYTES: u64 = 1024 * 1024 * 1024;

/// Trailing options: `--ua-security-none` and `--max-output-bytes N`, each
/// at most once.
fn options(rest: &[String]) -> Result<(bool, u64)> {
    let (mut ua_security_none, mut max_output) = (false, None);
    let mut rest = rest.iter();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--ua-security-none" if !ua_security_none => ua_security_none = true,
            "--max-output-bytes" if max_output.is_none() => {
                let n: u64 = rest
                    .next()
                    .ok_or_else(|| usage("--max-output-bytes needs a value"))?
                    .parse()
                    .map_err(|_| usage("invalid --max-output-bytes"))?;
                if n == 0 {
                    return Err(usage("--max-output-bytes must be positive"));
                }
                max_output = Some(n);
            }
            _ => return Err(usage("unknown option")),
        }
    }
    Ok((
        ua_security_none,
        max_output.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES),
    ))
}

fn run() -> Result<()> {
    let args = cli::text_args()?;
    if args.len() < 6 {
        return Err(usage("USAGE: pcap-evidence-history-app CAPTURE HISTORY_DIR GENERATION_HEX DIRECTION PROTOCOL NEW_OUTPUT [--ua-security-none] [--max-output-bytes N]"));
    }
    let generation = args[2]
        .parse::<GenerationId>()
        .map_err(|e| usage(format!("invalid generation: {e}")))?;
    let (ua_security_none, max_output_bytes) = options(&args[6..])?;
    let direction = args[3]
        .parse::<u8>()
        .map_err(|_| usage("invalid direction"))?;
    let mut history = History::open(Path::new(&args[0]), Path::new(&args[1]))?;
    let (start, end) = history
        .extent(generation, direction, 1_000_000_000)?
        .ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidOption,
                0,
                "generation",
                "generation/direction has no intervals",
            )
        })?;
    let request = Request {
        generation,
        direction,
        start,
        end,
        page_bytes: history.config.max_query_bytes.min(65536),
        max_output_bytes,
        protocol: args[4].clone(),
        ua_security_none,
    };
    let out = Path::new(&args[5]);
    let partial = out.with_extension("history-app.partial");
    if out.exists() {
        return Err(Error::new(
            ErrorCode::OutputExists,
            0,
            "output",
            "output exists",
        ));
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)?;
    let mut writer = std::io::BufWriter::new(file);
    let cancel = std::sync::atomic::AtomicBool::new(false);
    analyze(
        &mut history,
        &request,
        Limits::default(),
        &mut writer,
        &cancel,
    )?;
    writer.flush()?;
    writer.get_ref().sync_all()?;
    std::fs::hard_link(&partial, out)?;
    std::fs::remove_file(partial)?;
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => cli::fail(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(v: &[&str]) -> Result<(bool, u64)> {
        options(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn output_budget_defaults_to_one_gib_and_larger_is_explicit() {
        assert_eq!(parse(&[]).unwrap(), (false, 1 << 30));
        assert_eq!(
            parse(&["--max-output-bytes", "8589934592", "--ua-security-none"]).unwrap(),
            (true, 1 << 33)
        );
        for bad in [
            &["--max-output-bytes"][..],
            &["--max-output-bytes", "0"],
            &["--max-output-bytes", "x"],
            &["--ua-security-none", "--ua-security-none"],
            &["--max-output-bytes", "1", "--max-output-bytes", "2"],
            &["--other"],
        ] {
            assert_eq!(parse(bad).unwrap_err().code, ErrorCode::Usage, "{bad:?}");
        }
    }
}
