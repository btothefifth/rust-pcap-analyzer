//! CIP service and path fields over a framed EtherNet/IP envelope, not device
//! execution or conformance. Public contract: docs/product/SERVICE_FIELDS.md.
use super::cpf_item;
use crate::framing::service::*;
use crate::framing::Frame;
use pcap_evidence_core::{json::Json, sha256, Error, Result};
fn le16(b: &[u8], at: usize) -> Result<u16> {
    let x = take(b, at, 2)?;
    Ok(u16::from_le_bytes([x[0], x[1]]))
}
fn epath(b: &[u8], base: usize) -> Result<(Vec<Json>, bool)> {
    let mut at = 0;
    let mut segments = Vec::new();
    while at < b.len() {
        if segments.len() >= 128 {
            return Err(Error::limit("cip_path_segments"));
        }
        let start = at;
        let code = b[at];
        at += 1;
        let logical = match code & 0xfc {
            0x20 => Some("class"),
            0x24 => Some("instance"),
            0x28 => Some("member"),
            0x2c => Some("connection_point"),
            0x30 => Some("attribute"),
            _ => None,
        };
        if let Some(kind) = logical {
            let width = match code & 3 {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => return Err(invalid("cip_path", "reserved logical segment format")),
            };
            if width > 1 {
                if take(b, at, 1)?[0] != 0 {
                    return Err(invalid("cip_path", "nonzero logical segment padding"));
                }
                at += 1;
            }
            let raw = take(b, at, width)?;
            let value = raw
                .iter()
                .enumerate()
                .fold(0u64, |v, (i, n)| v | (u64::from(*n) << (8 * i)));
            at += width;
            segments.push(Json::object([
                ("kind", kind.into()),
                ("value", value.to_string().into()),
                ("start", (base + start).to_string().into()),
                ("end", (base + at).to_string().into()),
            ]));
        } else if code == 0x91 {
            let length = usize::from(take(b, at, 1)?[0]);
            at += 1;
            if length == 0 {
                return Err(invalid("cip_symbol", "empty ANSI extended symbol"));
            }
            let raw = take(b, at, length)?;
            at += length;
            if length % 2 == 1 {
                if take(b, at, 1)?[0] != 0 {
                    return Err(invalid("cip_symbol", "nonzero symbol padding"));
                }
                at += 1;
            }
            segments.push(Json::object([
                ("kind", "ansi_extended_symbol".into()),
                ("symbol_hex", sha256::hex(raw).into()),
                ("start", (base + start).to_string().into()),
                ("end", (base + at).to_string().into()),
            ]));
        } else {
            segments.push(Json::object([
                ("kind", "unsupported_path_tail".into()),
                ("type_octet", code.into()),
                ("start", (base + start).to_string().into()),
                ("end", (base + b.len()).to_string().into()),
                ("sha256", sha256::hex(&sha256::digest(&b[start..])).into()),
            ]));
            return Ok((segments, false));
        }
    }
    Ok((segments, true))
}
fn cip(b: &[u8], d: &mut Frame) -> Result<()> {
    let command = le16(b, 0)?;
    if ![0x6f, 0x70].contains(&command) {
        return Ok(());
    }
    let count = usize::from(le16(b, 30)?);
    if count > 64 {
        return Err(Error::limit("cpf_items"));
    }
    let mut at = 32;
    let mut messages = Vec::new();
    let mut all_paths = true;
    for ordinal in 0..count {
        let item = cpf_item(b, at)
            .map_err(|_| invalid("service_extent", "field extends beyond framed message"))?;
        let (ty, length) = (item.type_id, item.data.len());
        at = item.data.start;
        let end = item.data.end;
        // Connected data item 0xB1 may contain implicit I/O, not a CIP message
        // router payload. Do not interpret it without captured connection state.
        if ty == 0xb1 {
            d.issues.push("connected_cip_requires_connection_semantics");
        }
        if ty == 0xb2 {
            let c = take(b, at, length)?;
            let service = take(c, 0, 2)?[0];
            let mut fields = vec![
                ("item_ordinal", Json::from(ordinal)),
                ("service", Json::from(service & 0x7f)),
                ("response", Json::from(service & 0x80 != 0)),
                ("start", Json::from(at.to_string())),
                ("end", Json::from(end.to_string())),
            ];
            let body;
            if service & 0x80 != 0 {
                take(c, 0, 4)?;
                if c[1] != 0 {
                    return Err(invalid("cip_response", "reserved response octet"));
                }
                body = 4 + usize::from(c[3]) * 2;
                take(c, 0, body)?;
                fields.push(("general_status", c[2].into()));
                fields.push((
                    "additional_status",
                    Json::array(
                        (0..usize::from(c[3]))
                            .map(|i| Json::from(u16::from_le_bytes([c[4 + i * 2], c[5 + i * 2]]))),
                    ),
                ));
            } else {
                body = 2 + usize::from(c[1]) * 2;
                let path = take(c, 2, body - 2)?;
                let (segments, complete) = epath(path, at + 2)?;
                all_paths &= complete;
                fields.push(("path_segments", Json::Array(segments)));
                fields.push(("path_semantics_complete", complete.into()));
            }
            fields.push(("service_data_start", (at + body).to_string().into()));
            fields.push((
                "service_data_sha256",
                sha256::hex(&sha256::digest(&c[body..])).into(),
            ));
            fields.extend(crate::claims::members(crate::claims::DEVICE_EFFECT));
            messages.push(Json::Object(fields));
        }
        at = end;
    }
    if at != b.len() {
        return Err(invalid("cip_cpf", "trailing CPF data"));
    }
    if !messages.is_empty() {
        add(
            d,
            "cip_service_observations",
            Json::Array(messages),
            32,
            b.len(),
        );
        d.support = "implemented-partial";
        d.issues
            .retain(|issue| *issue != "cip_paths_objects_and_connection_semantics_opaque");
        d.issues
            .push("cip_service_values_connections_and_device_effects_opaque");
        if !all_paths {
            d.issues.push("unsupported_cip_path_segments_retained");
        }
    }
    Ok(())
}
/// CIP service and path fields over a framed EtherNet/IP envelope.
pub fn extend_enip(bytes: &[u8], decoded: &mut Frame) -> Result<()> {
    let b = take(bytes, 0, decoded.consumed)?;
    cip(b, decoded)
}
