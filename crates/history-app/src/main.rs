#![forbid(unsafe_code)]
use pcap_evidence_history::query::History;
use pcap_evidence_history_app::{analyze, Request};
use pcap_evidence_product::deep::Limits;
use std::{io::Write, path::Path};
fn generation(s: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("generation must be 64 hexadecimal characters".into());
    }
    let mut id = [0; 32];
    for (n, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[n * 2..n * 2 + 2], 16)?;
    }
    Ok(id)
}
/// The default output budget: 1 GiB (AD-9). A larger budget is explicit.
const DEFAULT_MAX_OUTPUT_BYTES: u64 = 1024 * 1024 * 1024;

/// Trailing options: `--ua-security-none` and `--max-output-bytes N`, each
/// at most once.
fn options(rest: &[String]) -> Result<(bool, u64), Box<dyn std::error::Error>> {
    let (mut ua_security_none, mut max_output) = (false, None);
    let mut rest = rest.iter();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--ua-security-none" if !ua_security_none => ua_security_none = true,
            "--max-output-bytes" if max_output.is_none() => {
                let n: u64 = rest
                    .next()
                    .ok_or("--max-output-bytes needs a value")?
                    .parse()?;
                if n == 0 {
                    return Err("--max-output-bytes must be positive".into());
                }
                max_output = Some(n);
            }
            _ => return Err("unknown option".into()),
        }
    }
    Ok((
        ua_security_none,
        max_output.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES),
    ))
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 6 {
        return Err("USAGE: pcap-evidence-history-app CAPTURE HISTORY_DIR GENERATION_HEX DIRECTION PROTOCOL NEW_OUTPUT [--ua-security-none] [--max-output-bytes N]".into());
    }
    let generation = generation(&args[2])?;
    let (ua_security_none, max_output_bytes) = options(&args[6..])?;
    let direction = args[3].parse::<u8>()?;
    let mut history = History::open(Path::new(&args[0]), Path::new(&args[1]))?;
    let (start, end) = history
        .extent(generation, direction, 1_000_000_000)?
        .ok_or("generation/direction has no intervals")?;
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
        return Err("output exists".into());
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
fn main() {
    if let Err(e) = run() {
        eprintln!("history application analysis: {e}");
        std::process::exit(4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(v: &[&str]) -> Result<(bool, u64), String> {
        options(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>()).map_err(|e| e.to_string())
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
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
