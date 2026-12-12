//! `docs/PROTOCOL_MATRIX.md` holds a table generated from the analyzers'
//! registries: the stream engine's built-in plugins (with `ProtocolId`, the
//! protocols the snapshot engine also decodes), the product registry's
//! `Protocol` (framed by `pcap-product`) and the history continuation framers.
//! This test fails when the table and the registries disagree; run it with
//! `UPDATE_PROTOCOL_MATRIX=1` to rewrite the table.
use pcap_evidence_product::protocols::Protocol;
use pcap_evidence_protocols::depth::{self, continuation};
use pcap_evidence_protocols::ProtocolId;
use pcap_evidence_stream::plugin::{AnalyzerLimits, Registry};
use pcap_evidence_stream::StreamConfig;
use std::path::Path;

const BEGIN: &str = "<!-- BEGIN GENERATED: protocol matrix -->\n";
const END: &str = "<!-- END GENERATED: protocol matrix -->\n";

/// The depth decoders for a protocol row: its own name or `name.<view>`.
fn depth(name: &str) -> String {
    let own: Vec<String> = depth::decoders()
        .filter(|d| *d == name || d.split_once('.').is_some_and(|(base, _)| base == name))
        .map(|d| format!("`{d}`"))
        .collect();
    if own.is_empty() {
        "no".into()
    } else {
        own.join(", ")
    }
}

fn history(name: &str) -> &'static str {
    if continuation::PROTOCOLS.contains(&name) {
        "yes"
    } else {
        "no"
    }
}

fn table() -> String {
    let mut out = String::from(BEGIN);
    out.push_str(
        "\n| Protocol | Decoded by | Transport | Depth decoder | History continuation | Cargo feature |\n",
    );
    out.push_str("| --- | --- | --- | --- | --- | --- |\n");
    let mut rows: Vec<&str> = Vec::new();
    let config = StreamConfig::default();
    let stream = Registry::builtins(&config)
        .unwrap()
        .transports(&AnalyzerLimits::from_config(&config));
    for id in ProtocolId::ALL {
        assert!(
            stream.iter().any(|(name, _, _)| *name == id.as_str()),
            "{id} is not a stream built-in"
        );
    }
    for (name, tcp, udp) in &stream {
        let engines = if ProtocolId::from_name(name).is_some() {
            "snapshot, stream"
        } else {
            "stream"
        };
        let transport = match (tcp, udp) {
            (true, true) => "tcp, udp",
            (true, false) => "tcp",
            (false, true) => "udp",
            (false, false) => panic!("{name} analyzes neither streams nor datagrams"),
        };
        out.push_str(&format!(
            "| `{name}` | {engines} | {transport} | {} | {} | always |\n",
            depth(name),
            history(name)
        ));
        rows.push(name);
    }
    for protocol in Protocol::ALL {
        let name = protocol.name();
        assert!(!rows.contains(&name), "{name} has two rows");
        out.push_str(&format!(
            "| `{name}` | product | {} | {} | {} | `{}` |\n",
            protocol.transport(),
            depth(name),
            history(name),
            protocol.feature()
        ));
        rows.push(name);
    }
    // Depth decoders and continuation framers for a protocol no engine
    // registers (`iso_cotp`, `zigbee`) still get a row.
    let bases = depth::decoders().map(|d| d.split_once('.').map_or(d, |(base, _)| base));
    let mut others: Vec<&str> = bases.chain(continuation::PROTOCOLS).collect();
    others.dedup();
    for name in others {
        if rows.contains(&name) {
            continue;
        }
        let continued = continuation::PROTOCOLS.contains(&name);
        let engines = if continued { "depth, history" } else { "depth" };
        let transport = if continued { "tcp" } else { "framed unit" };
        out.push_str(&format!(
            "| `{name}` | {engines} | {transport} | {} | {} | always |\n",
            depth(name),
            history(name)
        ));
        rows.push(name);
    }
    out.push('\n');
    out.push_str(END);
    out
}

#[test]
fn the_protocol_matrix_is_generated_from_the_enums() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/PROTOCOL_MATRIX.md");
    // A checkout with `core.autocrlf` has CRLF line ends; compare in LF.
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\r\n", "\n");
    let start = text.find(BEGIN).expect("matrix start marker");
    let end = text.find(END).expect("matrix end marker") + END.len();
    let expected = table();
    if std::env::var("UPDATE_PROTOCOL_MATRIX").as_deref() == Ok("1") {
        let updated = format!("{}{}{}", &text[..start], expected, &text[end..]);
        std::fs::write(&path, updated).unwrap();
        return;
    }
    assert_eq!(
        &text[start..end],
        expected,
        "docs/PROTOCOL_MATRIX.md is stale; rerun with UPDATE_PROTOCOL_MATRIX=1"
    );
}

/// A new `Protocol` variant fails to compile here until it is listed; list it in
/// `Protocol::ALL` too, or the count check fails.
#[test]
fn protocol_all_lists_every_variant() {
    use Protocol::*;
    let listed = |protocol: Protocol| match protocol {
        Netflow9 | Ipfix | Bgp | Snmp | Mqtt | Lldp | Ftp | Tftp | Pop3 | Imap | Telnet | Sip
        | Rtp | Pptp | BacnetIp | BacnetMstp | Enip | Goose | SampledValues | Mms | S7 | HartIp
        | FinsUdp | FinsTcp | Ads | OpcUa | Melsec | Synchrophasor | Ethercat | Profinet
        | Powerlink | Stp | Ieee802154 | Ptp | SocketCan | Smtp => {
            Protocol::ALL.contains(&protocol)
        }
    };
    assert_eq!(Protocol::ALL.len(), 36);
    assert!(Protocol::ALL.iter().all(|p| listed(*p)));
    let mut seen = std::collections::BTreeSet::new();
    assert!(Protocol::ALL.iter().all(|p| seen.insert(p.name())));
}
