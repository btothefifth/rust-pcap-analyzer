//! `docs/PROTOCOL_MATRIX.md` holds a table generated from the protocol enums:
//! `ProtocolId` (decoded with semantics by the snapshot and stream engines) and
//! the product registry's `Protocol` (framed by `pcap-product`). This test
//! fails when the table and the enums disagree; run it with
//! `UPDATE_PROTOCOL_MATRIX=1` to rewrite the table.
use pcap_evidence_product::protocols::Protocol;
use pcap_evidence_protocols::{depth::continuation, ProtocolId};
use std::path::Path;

const BEGIN: &str = "<!-- BEGIN GENERATED: protocol matrix -->\n";
const END: &str = "<!-- END GENERATED: protocol matrix -->\n";

fn table() -> String {
    let mut out = String::from(BEGIN);
    let history = |name: &str| {
        if continuation::PROTOCOLS.contains(&name) {
            "yes"
        } else {
            "no"
        }
    };
    out.push_str(
        "\n| Protocol | Decoded by | Transport | History continuation | Cargo feature |\n",
    );
    out.push_str("| --- | --- | --- | --- | --- |\n");
    for id in ProtocolId::ALL {
        out.push_str(&format!(
            "| `{}` | snapshot, stream | tcp | {} | always |\n",
            id.as_str(),
            history(id.as_str())
        ));
    }
    for protocol in Protocol::ALL {
        out.push_str(&format!(
            "| `{}` | product | {} | {} | `{}` |\n",
            protocol.name(),
            protocol.transport(),
            history(protocol.name()),
            protocol.feature()
        ));
    }
    // A continuation framer that is in neither enum (`iso_cotp`) still gets
    // a row.
    for name in continuation::PROTOCOLS {
        let known = ProtocolId::ALL.iter().any(|id| id.as_str() == name)
            || Protocol::ALL.iter().any(|p| p.name() == name);
        if !known {
            out.push_str(&format!(
                "| `{name}` | history only | tcp | yes | always |\n"
            ));
        }
    }
    out.push('\n');
    out.push_str(END);
    out
}

#[test]
fn the_protocol_matrix_is_generated_from_the_enums() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/PROTOCOL_MATRIX.md");
    let text = std::fs::read_to_string(&path).unwrap();
    let start = text.find(BEGIN).expect("matrix start marker");
    let end = text.find(END).expect("matrix end marker") + END.len();
    let expected = table();
    if std::env::var_os("UPDATE_PROTOCOL_MATRIX").is_some() {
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
