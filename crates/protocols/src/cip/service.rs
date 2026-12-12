//! Encapsulation commands and CPF data shared by the framing and depth readers.
//! A handle or command describes the captured unit only.
use super::{frame, message::Decoder};
use crate::depth::model::{bad, be16, le16, le32, Limits};
use crate::framing::{
    service::{add, n, take},
    Frame,
};
use crate::report::digest;
use pcap_evidence_core::{json::Json, ErrorCode, Result};
use std::ops::Range;

pub(super) struct Observation {
    pub type_id: u16,
    pub range: Range<usize>,
    pub data: Json,
}

fn command_name(command: u16) -> Option<&'static str> {
    Some(match command {
        0x04 => "ListServices",
        0x63 => "ListIdentity",
        0x64 => "ListInterfaces",
        0x65 => "RegisterSession",
        0x66 => "UnregisterSession",
        0x6f => "SendRRData",
        0x70 => "SendUnitData",
        _ => return None,
    })
}

fn status_name(status: u32) -> Option<&'static str> {
    Some(match status {
        0 => "success",
        1 => "invalid_command",
        2 => "insufficient_memory",
        3 => "incorrect_data",
        0x64 => "invalid_session_handle",
        0x65 => "invalid_length",
        0x69 => "unsupported_protocol_revision",
        _ => return None,
    })
}

fn opaque(bytes: &[u8]) -> Json {
    Json::object([
        ("opaque", true.into()),
        ("octets", bytes.len().to_string().into()),
        ("raw_sha256", digest(bytes)),
    ])
}

/// sockaddr_in is in network order, unlike adjacent encapsulation fields.
fn socket(b: &[u8], base: usize) -> Result<Json> {
    if b.len() != 16 || be16(b, 0)? != 2 || b[8..] != [0; 8] {
        return Err(bad(
            "enip_ipv4_socket",
            base,
            "expected a padded IPv4 socket",
        ));
    }
    Ok(Json::object([
        ("family", be16(b, 0)?.into()),
        ("port", be16(b, 2)?.into()),
        ("address_sha256", digest(&b[4..8])),
        ("start", base.to_string().into()),
        ("end", (base + 16).to_string().into()),
    ]))
}

fn identity(b: &[u8], base: usize) -> Result<Json> {
    if b.len() < 34 || b.len() != 34 + usize::from(b[32]) {
        return Err(bad(
            "enip_identity",
            base,
            "CIP Identity item extent mismatch",
        ));
    }
    let end = b.len() - 1;
    Ok(Json::object([
        ("protocol_version", le16(b, 0)?.into()),
        ("socket", socket(&b[2..18], base + 2)?),
        ("vendor_id", le16(b, 18)?.into()),
        ("device_type", le16(b, 20)?.into()),
        ("product_code", le16(b, 22)?.into()),
        ("revision_major", b[24].into()),
        ("revision_minor", b[25].into()),
        ("device_status", le16(b, 26)?.into()),
        ("serial_number_sha256", digest(&b[28..32])),
        ("product_name_octets", b[32].into()),
        ("product_name_sha256", digest(&b[33..end])),
        ("state", b[end].into()),
    ]))
}

fn services(b: &[u8], base: usize) -> Result<Json> {
    if b.len() != 20 {
        return Err(bad(
            "enip_services",
            base,
            "expected twenty service information octets",
        ));
    }
    let flags = le16(b, 2)?;
    Ok(Json::object([
        ("protocol_version", le16(b, 0)?.into()),
        ("capability_flags", flags.into()),
        ("tcp_encapsulation", (flags & 0x20 != 0).into()),
        ("udp_class_0_or_1", (flags & 0x100 != 0).into()),
        ("service_name_sha256", digest(&b[4..20])),
    ]))
}

fn discovery(b: &[u8], d: &mut Frame, command: u16, decoder: &mut Decoder) -> Result<()> {
    if b.len() == 24 {
        add(d, "discovery_role", "request".into(), 0, 4);
        return Ok(());
    }
    let table = frame::items(b, 24)?;
    decoder.spend(table.len(), "enip_discovery_items")?;
    add(d, "discovery_role", "response".into(), 0, 4);
    n(d, "item_count", table.len() as u64, 24, 26);
    let mut items = Vec::with_capacity(table.len());
    for item in table {
        let at = item.data.start;
        let data = &b[item.data.clone()];
        let value = match (command, item.type_id) {
            (0x63, 0x0c) => identity(data, at)?,
            (0x04, 0x100) => services(data, at)?,
            _ => {
                decoder.opaque_data = true;
                opaque(data)
            }
        };
        items.push(Json::object([
            ("type", item.type_id.into()),
            ("start", (at - 4).to_string().into()),
            ("data_start", at.to_string().into()),
            ("end", item.data.end.to_string().into()),
            ("data", value),
        ]));
    }
    if decoder.opaque_data {
        d.issues.push("enip_discovery_item_opaque");
    }
    add(d, "encapsulation_items", Json::Array(items), 26, b.len());
    Ok(())
}

fn cpf(b: &[u8], d: &mut Frame, decoder: &mut Decoder, product: bool) -> Result<Vec<Observation>> {
    let interface = le32(b, 24)?;
    n(d, "interface_handle", u64::from(interface), 24, 28);
    n(d, "timeout", u64::from(le16(b, 28)?), 28, 30);
    if interface != 0 {
        d.issues.push("unsupported_enip_interface");
        add(d, "interface_data_sha256", digest(&b[30..]), 30, b.len());
        return Ok(Vec::new());
    }
    let table = frame::items(b, 30)?;
    decoder.spend(table.len(), "cpf_items")?;
    let mut result = Vec::with_capacity(table.len());
    let mut connected = false;
    let mut unknown = false;
    let mut address = false;
    let mut payload = false;
    for (i, item) in table.into_iter().enumerate() {
        let at = item.data.start;
        let bytes = &b[item.data.clone()];
        let n = bytes.len();
        let type_id = item.type_id;
        let data = match type_id {
            0x0000 if n == 0 => {
                address = true;
                Json::object([("null_address", true.into())])
            }
            0xa1 if n == 4 => {
                address = true;
                Json::object([("connection_id", le32(bytes, 0)?.into())])
            }
            0x8002 if n == 8 => {
                address = true;
                Json::object([
                    ("connection_id", le32(bytes, 0)?.into()),
                    ("sequence", le32(bytes, 4)?.into()),
                ])
            }
            0x0000 | 0xa1 | 0x8002 => {
                return Err(bad("cpf_address", at, "wrong address item length"))
            }
            0x8000 | 0x8001 => socket(bytes, at)?,
            0xb2 => {
                payload = true;
                decoder.message(bytes, at, product.then_some(i as u16), 0)?
            }
            0xb1 => {
                // Without an attributed connection, neither a two-byte sequence
                // prefix nor a message-router interpretation is established.
                connected = true;
                payload = true;
                Json::object(
                    [
                        ("opaque", true.into()),
                        ("raw_sha256", digest(bytes)),
                        ("octets", n.to_string().into()),
                    ]
                    .into_iter()
                    .chain(crate::claims::members(crate::claims::CONNECTION_CONTEXT)),
                )
            }
            _ => {
                unknown = true;
                opaque(bytes)
            }
        };
        result.push(Observation {
            type_id,
            range: at - 4..item.data.end,
            data,
        });
    }
    if connected {
        d.issues.push("connected_cip_requires_connection_semantics");
    }
    if !address || !payload {
        d.issues.push("cpf_address_or_data_missing");
    }
    if unknown {
        d.issues.push("unknown_cpf_item_opaque");
    }
    if decoder.opaque_path {
        d.issues.push("unsupported_cip_path_segments_retained");
    }
    if decoder.opaque_data {
        d.issues.push("cip_service_data_semantics_opaque");
    }
    Ok(result)
}

/// A complete unit has already passed the encapsulation framer. A short field
/// inside it is a malformed unit, never a request for another TCP chunk.
pub(super) fn observe(
    b: &[u8],
    d: &mut Frame,
    limits: &Limits,
    product: bool,
) -> Result<Vec<Observation>> {
    command(b, d, limits, product).map_err(|mut e| {
        if e.code == ErrorCode::Truncated {
            e.code = ErrorCode::ProtocolFraming;
        }
        e
    })
}

fn command(b: &[u8], d: &mut Frame, l: &Limits, product: bool) -> Result<Vec<Observation>> {
    let mut decoder = Decoder::new(b, 0, l)?;
    let cmd = le16(b, 0)?;
    let status = le32(b, 8)?;
    if let Some(name) = command_name(cmd) {
        add(d, "command_name", name.into(), 0, 2);
    }
    if let Some(name) = status_name(status) {
        add(d, "encapsulation_status_name", name.into(), 8, 12);
    }
    add(d, "sender_context_sha256", digest(take(b, 12, 8)?), 12, 20);
    d.issues.retain(|issue| {
        !matches!(
            *issue,
            "encapsulation_command_body_opaque"
                | "cip_paths_objects_and_connection_semantics_opaque"
                | "unsupported_enip_interface"
        )
    });
    if status != 0 {
        if b.len() > 24 {
            add(d, "error_data_sha256", digest(&b[24..]), 24, b.len());
            d.issues.push("encapsulation_error_data_opaque");
        }
        return Ok(Vec::new());
    }
    match cmd {
        0x04 | 0x63 | 0x64 => discovery(b, d, cmd, &mut decoder)?,
        0x65 => {
            if b.len() != 28 {
                return Err(bad(
                    "register_session",
                    24,
                    "expected protocol version and options",
                ));
            }
            let version = le16(b, 24)?;
            let options = le16(b, 26)?;
            let role = if le32(b, 4)? == 0 {
                "register_request"
            } else {
                "register_response"
            };
            add(d, "session_role", role.into(), 0, 8);
            n(d, "protocol_version", u64::from(version), 24, 26);
            n(d, "options", u64::from(options), 26, 28);
            if version != 1 || options != 0 {
                d.issues
                    .push("register_session_version_or_options_unsupported");
            }
        }
        0x66 => {
            if b.len() != 24 {
                return Err(bad("unregister_session", 24, "unexpected command data"));
            }
            add(d, "session_role", "unregister_request".into(), 0, 8);
        }
        0x6f | 0x70 => return cpf(b, d, &mut decoder, product),
        _ => d.issues.push("encapsulation_command_body_opaque"),
    }
    Ok(Vec::new())
}

/// Extend a framed EtherNet/IP unit before the facade checks field extents.
pub fn extend_enip(bytes: &[u8], decoded: &mut Frame) -> Result<()> {
    let b = take(bytes, 0, decoded.consumed)?;
    // The product resets these fixed bounds for every unit. Only the depth
    // caller can supply a resource budget to the shared decoder.
    let table = observe(b, decoded, &Limits::default(), true).map_err(|e| {
        if e.code == ErrorCode::LimitExceeded {
            crate::framing::bad(e.field, "unit exceeds fixed CIP decoder bounds")
        } else {
            e
        }
    })?;
    let mut messages = Vec::new();
    let mut items = Vec::new();
    for item in table {
        let mut fields = vec![
            ("type", item.type_id.into()),
            ("start", item.range.start.to_string().into()),
            ("data_start", (item.range.start + 4).to_string().into()),
            ("end", item.range.end.to_string().into()),
        ];
        if item.type_id == 0xb2 {
            messages.push(item.data);
        } else {
            fields.push(("data", item.data));
        }
        items.push(Json::object(fields));
    }
    if !items.is_empty() {
        add(
            decoded,
            "cpf_item_observations",
            Json::Array(items),
            32,
            b.len(),
        );
    }
    if !messages.is_empty() {
        add(
            decoded,
            "cip_service_observations",
            Json::Array(messages),
            32,
            b.len(),
        );
        decoded.support = "implemented-partial";
        decoded
            .issues
            .push("cip_connection_state_and_device_effects_unknown");
    }
    Ok(())
}
