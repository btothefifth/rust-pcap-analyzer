use pcap_evidence_core::{
    json::Json,
    provenance::{EvidenceBytes, PacketId},
    sha256,
};
use pcap_evidence_product::deep::{self, Limits, Report};
use pcap_evidence_protocols::{
    iec104::depth as iec104, iso::depth::CotpSession, opcua::depth as opcua,
};

fn evidence(bytes: &[u8], frame: u64) -> EvidenceBytes {
    EvidenceBytes::from_packet(
        bytes,
        PacketId {
            capture: sha256::digest(b"nonbgp-feedback"),
            frame,
            record_offset: frame * 100,
        },
        0,
    )
}

fn dt(payload: &[u8], final_segment: bool, frame: u64) -> EvidenceBytes {
    let mut unit = vec![3, 0];
    unit.extend_from_slice(&((7 + payload.len()) as u16).to_be_bytes());
    unit.extend_from_slice(&[2, 0xf0, if final_segment { 0x80 } else { 0 }]);
    unit.extend_from_slice(payload);
    evidence(&unit, frame)
}

fn member<'a>(json: &'a Json, name: &str) -> Option<&'a Json> {
    let Json::Object(fields) = json else {
        panic!("expected object")
    };
    fields
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
}

fn field<'a>(report: &'a Report, name: &str) -> &'a Json {
    &report
        .fields
        .iter()
        .find(|field| field.name == name)
        .unwrap()
        .value
}

fn write_response(header_diagnostic: &[u8], result_diagnostic: Option<&[u8]>) -> Vec<u8> {
    let mut body = vec![1, 0, 0xa4, 2]; // namespace 0, WriteResponse encoding 676
    body.extend_from_slice(&[0; 16]); // timestamp, request handle, status
    body.extend_from_slice(header_diagnostic);
    body.extend_from_slice(&2i32.to_le_bytes());
    for text in [b"en".as_slice(), b"text".as_slice()] {
        body.extend_from_slice(&(text.len() as i32).to_le_bytes());
        body.extend_from_slice(text);
    }
    body.extend_from_slice(&[0, 0, 0]); // null additional ExtensionObject
    body.extend_from_slice(&0i32.to_le_bytes()); // no result statuses
    body.extend_from_slice(&i32::from(result_diagnostic.is_some()).to_le_bytes());
    if let Some(diagnostic) = result_diagnostic {
        body.extend_from_slice(diagnostic);
    }
    body
}

fn routed_bacnet(
    source: (u16, &[u8]),
    destination: (u16, &[u8]),
    origin: Option<[u8; 6]>,
    last: bool,
) -> Vec<u8> {
    let mut b = vec![0x81, if origin.is_some() { 4 } else { 10 }, 0, 0];
    if let Some(origin) = origin {
        b.extend(origin);
    }
    b.extend([1, 0x28]);
    for (net, address) in [destination, source] {
        b.extend(net.to_be_bytes());
        b.push(address.len() as u8);
        b.extend(address);
    }
    b.push(255);
    b.extend([if last { 0x38 } else { 0x3c }, 42, u8::from(last), 1, 12]);
    b.extend(if last {
        &[0x2a, 0x3f][..]
    } else {
        &[0x0c, 2, 0, 0, 1, 0x19, 85, 0x3e, 0x21][..]
    });
    let len = b.len() as u16;
    b[2..4].copy_from_slice(&len.to_be_bytes());
    b
}

mod bacnet;
mod cip;
mod cotp;
mod iec104_state;
mod opcua_diagnostics;
