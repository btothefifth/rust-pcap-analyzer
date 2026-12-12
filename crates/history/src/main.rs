#![forbid(unsafe_code)]
mod opening;
use pcap_evidence_core::cli::{self, usage};
use pcap_evidence_core::json::Json;
use pcap_evidence_history::query::History;
use pcap_evidence_history::GenerationId;
use pcap_evidence_history::{
    analyze_file, recover_file, verify_file, Cancellation, Config, EpochPolicy, Result,
};
use std::{collections::BTreeSet, path::Path, process::ExitCode, str::FromStr};
const HELP:&str="pcap-history build SOURCE NEW_WORKSPACE [OPTIONS]\npcap-history opening SOURCE NEW_WORKSPACE\npcap-history verify SOURCE WORKSPACE NEW_REPLAY_WORKSPACE\npcap-history recover SOURCE OLD_WORKSPACE NEW_WORKSPACE [--allow-torn-tail]\npcap-history generations SOURCE WORKSPACE [--after GENERATION_HEX]\npcap-history range SOURCE WORKSPACE GENERATION_HEX DIRECTION START END\n\nBuild options: --nearest-frontier (explicit epoch hypothesis; default strict)\n--max-disk-bytes N --max-source-bytes N --hot-tuples N --sort-entries N\n--max-generations N\nAll query bytes are capture-derived hypotheses, never endpoint truth.\nGeneration pages include payload-bearing hypotheses only. No live acquisition.\nAn interrupted build is unsealed; use explicit recovery to a NEW workspace.";
/// `value` parsed as `what`; a value that does not parse is a usage error.
fn parse<T: FromStr>(value: &str, what: &str) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    value
        .parse()
        .map_err(|e| usage(format!("invalid {what}: {e}")))
}
fn build_config(options: &[String]) -> Result<Config> {
    let mut c = Config::default();
    let mut i = 0;
    let mut seen = BTreeSet::new();
    while i < options.len() {
        let flag = options[i].as_str();
        if !seen.insert(flag) {
            return Err(usage("duplicate history option"));
        }
        i += 1;
        if flag == "--nearest-frontier" {
            c.epoch_policy = EpochPolicy::NearestFrontier;
            continue;
        }
        let value = options
            .get(i)
            .ok_or_else(|| usage("history option needs a value"))?;
        i += 1;
        match flag {
            "--max-disk-bytes" => c.max_disk_bytes = parse(value, "--max-disk-bytes")?,
            "--max-source-bytes" => c.max_source_bytes = parse(value, "--max-source-bytes")?,
            "--hot-tuples" => c.hot_tuples = parse(value, "--hot-tuples")?,
            "--sort-entries" => c.sort_entries = parse(value, "--sort-entries")?,
            "--max-generations" => c.max_generations = parse(value, "--max-generations")?,
            _ => return Err(usage("unknown history option")),
        }
    }
    c.validate()?;
    Ok(c)
}
fn run() -> Result<()> {
    let a = cli::text_args()?;
    if a.is_empty() || (a.len() == 1 && a[0] == "--help") {
        println!("{HELP}");
        return Ok(());
    }
    let cancel = Cancellation::default();
    let value = match a[0].as_str() {
        "opening" if a.len() == 3 => opening::summary(Path::new(&a[1]), Path::new(&a[2]), &cancel)?,
        "build" if a.len() >= 3 => analyze_file(
            Path::new(&a[1]),
            Path::new(&a[2]),
            build_config(&a[3..])?,
            &cancel,
        )?
        .json(),
        "verify" if a.len() == 4 => {
            let s = verify_file(
                Path::new(&a[1]),
                Path::new(&a[2]),
                Path::new(&a[3]),
                &cancel,
            )?;
            Json::object([
                ("semantic_replay_verified", true.into()),
                ("summary", s.json()),
            ])
        }
        "recover" if a.len() == 4 || (a.len() == 5 && a[4] == "--allow-torn-tail") => recover_file(
            Path::new(&a[1]),
            Path::new(&a[2]),
            Path::new(&a[3]),
            a.len() == 5,
            &cancel,
        )?
        .json(),
        "generations" if a.len() == 3 || (a.len() == 5 && a[3] == "--after") => {
            let mut h = History::open(Path::new(&a[1]), Path::new(&a[2]))?;
            let after = if a.len() == 5 {
                Some(parse::<GenerationId>(&a[4], "generation")?)
            } else {
                None
            };
            let ids = h.generations(after, 200)?;
            let last = ids.last().copied();
            let more = if last.is_some() {
                !h.generations(last, 1)?.is_empty()
            } else {
                false
            };
            Json::object([
                ("schema", "pcap-evidence.history-generations.v2".into()),
                (
                    "generations",
                    Json::array(ids.iter().map(|g| g.to_string().into())),
                ),
                ("next", last.map_or(Json::Null, |g| g.to_string().into())),
                ("has_more", more.into()),
                ("scope", "payload_bearing_generation_hypotheses".into()),
            ])
        }
        "range" if a.len() == 7 => {
            let id = parse::<GenerationId>(&a[3], "generation")?;
            let mut h = History::open(Path::new(&a[1]), Path::new(&a[2]))?;
            h.range(
                id,
                parse(&a[4], "direction")?,
                parse(&a[5], "start")?,
                parse(&a[6], "end")?,
            )?
            .json()
        }
        _ => return Err(usage("invalid command; use --help")),
    };
    println!("{}", value.encode_bounded(16 * 1024 * 1024)?);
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
    fn options(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }
    #[test]
    fn configured_budgets_are_not_hidden_defaults() {
        let c = build_config(&options(&[
            "--max-disk-bytes",
            "1048576",
            "--hot-tuples",
            "2",
        ]))
        .unwrap();
        assert_eq!(c.max_disk_bytes, 1048576);
        assert_eq!(c.hot_tuples, 2);
    }
    #[test]
    fn malformed_cli_options_are_rejected() {
        for v in [
            vec!["--sort-entries", "0"],
            vec!["--hot-tuples"],
            vec!["--nearest-frontier", "--nearest-frontier"],
            vec!["--unknown", "1"],
        ] {
            assert!(build_config(&options(&v)).is_err());
        }
    }
}
