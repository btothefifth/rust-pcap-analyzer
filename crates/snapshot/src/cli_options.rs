//! Analysis options that `pcap-evidence analyze`, `pcap-stream` and
//! `pcap-product` parse the same way.
use crate::engine::Config;
use pcap_evidence_core::capture::ParseMode;
use pcap_evidence_core::cli::usage;
use pcap_evidence_core::tcp::OverlapPolicy;
use pcap_evidence_core::wire::ChecksumPolicy;
use pcap_evidence_core::{Error, ErrorCode, Result};

/// The options that may be given more than once; repeats append ports.
pub const REPEATABLE: [&str; 3] = ["--dnp3-port", "--modbus-port", "--iec104-port"];

/// Apply one shared analysis option to `config`. `value` is ignored for the
/// switches, and `first` says whether this is the option's first occurrence.
/// Returns `Ok(false)`, leaving `config` unchanged, for any other flag.
pub fn apply(config: &mut Config, flag: &str, value: &str, first: bool) -> Result<bool> {
    match flag {
        "--evidence" => config.parse_mode = ParseMode::Evidence,
        "--strict-checksums" => config.checksum_policy = ChecksumPolicy::RequireValid,
        "--overlap" => {
            config.overlap_policy = match value {
                "reject" => OverlapPolicy::RejectConflict,
                "first" => OverlapPolicy::FirstObserved,
                "last" => OverlapPolicy::LastObserved,
                _ => return Err(usage("overlap must be reject, first or last")),
            }
        }
        "--dnp3-port" => extend_ports(&mut config.dnp3_ports, value, first)?,
        "--modbus-port" => extend_ports(&mut config.modbus_ports, value, first)?,
        "--iec104-port" => extend_ports(&mut config.iec104_ports, value, first)?,
        _ => return Ok(false),
    }
    Ok(true)
}

/// Port-list semantics shared by the CLIs and the library. The first option
/// replaces the defaults; later options append distinct values. Invalid input
/// leaves `current` unchanged.
pub fn extend_ports(current: &mut Vec<u16>, value: &str, replace: bool) -> Result<()> {
    let mut next = if replace { Vec::new() } else { current.clone() };
    for item in value.split(',') {
        let token = item.trim();
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::new(
                ErrorCode::Usage,
                0,
                "ports",
                "expected comma-separated unsigned port numbers",
            ));
        }
        let port = token
            .parse::<u16>()
            .map_err(|_| Error::new(ErrorCode::Usage, 0, "ports", "port must fit u16"))?;
        if !next.contains(&port) {
            next.push(port);
        }
        if next.len() > 128 {
            return Err(Error::limit("protocol_ports"));
        }
    }
    *current = next;
    Ok(())
}
