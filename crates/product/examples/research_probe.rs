//! Offline protocol research adapter. No network, capture repair, or external parser.
#![forbid(unsafe_code)]
use pcap_evidence_core::{json::Json, sha256};
use pcap_evidence_product::protocols::Protocol;
use std::{
    fs::File,
    io::{self, Read, Write},
};

fn run(args: &[String]) -> Result<(), String> {
    if args == ["--version"] {
        println!("pcap-evidence-research-probe {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.len() != 2 {
        return Err("usage: research_probe PROTOCOL PAYLOAD_FILE".into());
    }
    let mut bytes = Vec::new();
    File::open(&args[1])
        .map_err(|_| "cannot open selected payload")?
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| "payload read failed")?;
    if bytes.len() > 65536 {
        return Err("research payload exceeds 65536 bytes".into());
    }
    let (compiled, parsed) = if args[0] == "iec104" {
        // The stream registry owns IEC 104. Its standalone framer returns
        // the same fields without wrapping them in a product observation.
        let framed = pcap_evidence_protocols::iec104::frame::iec104(&bytes).map(|frame| {
            let fields = Json::object(frame.fields.into_iter().map(|f| (f.name, f.value)));
            (frame.consumed, Json::object([("fields", fields)]))
        });
        (true, framed)
    } else {
        let protocol = Protocol::ALL
            .iter()
            .copied()
            .find(|p| p.name() == args[0])
            .ok_or_else(|| "unknown research protocol".to_string())?;
        (
            protocol.compiled(),
            protocol.decode(&bytes).map(|d| (d.consumed, d.json())),
        )
    };
    let result = match parsed {
        Ok((consumed, decoded)) => Json::object([
            ("result", "decoded".into()),
            ("consumed", consumed.to_string().into()),
            ("decoded", decoded),
        ]),
        Err(error) => Json::object([
            ("result", "error".into()),
            ("code", error.code.as_str().into()),
            ("detail", error.to_string().into()),
        ]),
    };
    let output = Json::object([
        ("schema", "pcap-evidence.research-probe.v1".into()),
        ("producer", "independent-native-decoder".into()),
        ("protocol", args[0].as_str().into()),
        ("compiled", compiled.into()),
        (
            "payload_sha256",
            sha256::hex(&sha256::digest(&bytes)).into(),
        ),
        ("observation", result),
    ])
    .encode_bounded_line(2 * 1024 * 1024)
    .map_err(|e| e.to_string())?;
    io::stdout()
        .lock()
        .write_all(output.as_bytes())
        .map_err(|_| "output write failed")?;
    Ok(())
}
fn main() {
    let args = std::env::args_os()
        .skip(1)
        .map(|x| x.into_string())
        .collect::<Result<Vec<_>, _>>();
    let result = args
        .map_err(|_| "arguments must be UTF-8".to_string())
        .and_then(|args| run(&args));
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(2);
    }
}
