//! EtherNet/IP envelopes, ordered CIP paths and explicit connected-I/O bindings.
use super::{cpf_item, CpfDefect, EncapsulationFramer};
use crate::depth::model::*;
use crate::{Framer, Framing};
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, sha256, Error, Result};
use std::collections::BTreeMap;

pub fn path(b: &[u8], base: usize, l: &Limits) -> Result<Json> {
    let mut p = 0;
    let mut out = Vec::new();
    while p < b.len() {
        if out.len() >= l.elements {
            return Err(Error::limit("cip_path_segments"));
        }
        let start = p;
        let tag = b[p];
        p += 1;
        let (kind, value) = if tag & 0xe0 == 0x20 {
            let logical = (tag >> 2) & 7;
            let format = tag & 3;
            let width = match format {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => return Err(bad("cip_path", base + start, "reserved logical format")),
            };
            if width > 1 {
                need(b, p + 1, "cip_path_pad")?;
                if b[p] != 0 {
                    return Err(bad("cip_path", base + p, "nonzero logical reserved byte"));
                }
                p += 1;
            }
            need(b, p + width, "cip_logical")?;
            let v = uint(&b[p..p + width], true)?;
            p += width;
            (
                match logical {
                    0 => "class",
                    1 => "instance",
                    2 => "member",
                    3 => "connection_point",
                    4 => "attribute",
                    5 => "special",
                    6 => "service",
                    _ => "extended_logical",
                },
                v.to_string().into(),
            )
        } else if tag == 0x91 {
            need(b, p + 1, "cip_symbol")?;
            let n = usize::from(b[p]);
            p += 1;
            need(b, p + n, "cip_symbol")?;
            let v = hex(&b[p..p + n]);
            p += n;
            if n % 2 == 1 {
                need(b, p + 1, "cip_symbol_padding")?;
                if b[p] != 0 {
                    return Err(bad("cip_path", base + p, "nonzero symbol padding"));
                }
                p += 1;
            }
            ("ansi_symbol_bytes", v)
        } else if tag & 0xe0 == 0 {
            let extended_link = tag & 16 != 0;
            let mut port = u64::from(tag & 15);
            let n = if extended_link {
                need(b, p + 1, "cip_port_link")?;
                let n = usize::from(b[p]);
                p += 1;
                n
            } else {
                1
            };
            if port == 15 {
                port = u64::from(le16(b, p)?);
                p += 2;
            }
            need(b, p + n, "cip_port_link")?;
            let link = hex(&b[p..p + n]);
            p += n;
            if (p - start) % 2 == 1 {
                need(b, p + 1, "cip_port_padding")?;
                p += 1;
            }
            (
                "port",
                Json::object([("port", port.to_string().into()), ("link", link)]),
            )
        } else {
            out.push(Json::object([
                ("kind", "unsupported_path_tail".into()),
                ("start", (base + start).to_string().into()),
                ("end", (base + b.len()).to_string().into()),
                ("raw", hex(&b[start..])),
            ]));
            break;
        };
        out.push(Json::object([
            ("kind", kind.into()),
            ("value", value),
            ("start", (base + start).to_string().into()),
            ("end", (base + p).to_string().into()),
        ]));
    }
    Ok(Json::Array(out))
}
/// Whether a request path is exactly the Connection Manager (class 0x06,
/// instance 1) in 8-, 16- or 32-bit logical segments. Service 0x52 is
/// Unconnected Send only there; on other objects it is object-specific (on a
/// Logix tag, Read Tag Fragmented).
fn connection_manager(path: &[u8]) -> bool {
    let mut at = 0;
    let mut logical = |segment: u8| -> Option<u32> {
        let format = path.get(at)?.checked_sub(segment).filter(|f| *f < 3)?;
        let (start, width) = match format {
            0 => (at + 1, 1),
            1 => (at + 2, 2),
            _ => (at + 2, 4),
        };
        let bytes = path.get(start..start + width)?;
        at = start + width;
        Some(bytes.iter().rev().fold(0, |n, b| (n << 8) | u32::from(*b)))
    };
    logical(0x20) == Some(6) && logical(0x24) == Some(1) && at == path.len()
}

pub fn message(b: &[u8], base: usize, l: &Limits) -> Result<Json> {
    need(b, 2, "cip_message")?;
    let response = b[0] & 128 != 0;
    let service = b[0] & 127;
    let mut fields = vec![("service", service.into()), ("response", response.into())];
    let at = if response {
        need(b, 4, "cip_response")?;
        if b[1] != 0 {
            return Err(bad("cip_response", base + 1, "reserved byte"));
        }
        let count = usize::from(b[3]);
        if count > l.elements {
            return Err(Error::limit("cip_status"));
        }
        need(b, 4 + 2 * count, "cip_additional_status")?;
        fields.push(("general_status", b[2].into()));
        fields.push((
            "additional_status",
            Json::array(
                (0..count)
                    .map(|i| le16(b, 4 + 2 * i).map(Json::from))
                    .collect::<Result<Vec<_>>>()?,
            ),
        ));
        4 + 2 * count
    } else {
        let n = usize::from(b[1]) * 2;
        need(b, 2 + n, "cip_path")?;
        fields.push(("path", path(&b[2..2 + n], base + 2, l)?));
        2 + n
    };
    // Ordinary service rejections need no MSP body. Embedded-service errors
    // still carry the offset table and individual responses.
    if service == 0x0a && (!response || matches!(b[2], 0 | 0x1e)) {
        let body = &b[at..];
        let count = usize::from(le16(body, 0)?);
        if count > l.elements {
            return Err(Error::limit("cip_multi_service"));
        }
        need(body, 2 + count * 2, "cip_multi_offsets")?;
        let mut offsets = Vec::new();
        for i in 0..count {
            let p = usize::from(le16(body, 2 + i * 2)?);
            if p < 2 + count * 2 || p >= body.len() || offsets.last().is_some_and(|last| *last >= p)
            {
                return Err(bad(
                    "cip_multi_offsets",
                    base + at,
                    "invalid ordered offset",
                ));
            }
            offsets.push(p);
        }
        let mut items = Vec::new();
        for (i, &p) in offsets.iter().enumerate() {
            let end = offsets.get(i + 1).copied().unwrap_or(body.len());
            let child = &body[p..end];
            // Recursive multiple-service packets consume a reduced explicit depth.
            if l.depth <= 1 {
                return Err(Error::limit("cip_service_depth"));
            }
            let mut next = l.clone();
            next.depth -= 1;
            next.elements = l.elements.saturating_sub(count).max(1);
            items.push(message(child, base + at + p, &next)?);
        }
        fields.push(("services", Json::Array(items)));
    } else if !response && service == 0x52 && connection_manager(&b[2..at]) {
        let body = &b[at..];
        need(body, 6, "unconnected_send")?;
        let msg_len = usize::from(le16(body, 2)?);
        let pad = msg_len % 2;
        let route_hdr = 4usize
            .checked_add(msg_len)
            .and_then(|v| v.checked_add(pad))
            .ok_or_else(|| Error::limit("unconnected_send"))?;
        need(body, route_hdr + 2, "unconnected_send_route")?;
        let route_len = usize::from(body[route_hdr]) * 2;
        need(body, route_hdr + 2 + route_len, "unconnected_send_route")?;
        if l.depth <= 1 {
            return Err(Error::limit("cip_service_depth"));
        }
        let mut next = l.clone();
        next.depth -= 1;
        let embedded = message(&body[4..4 + msg_len], base + at + 4, &next)?;
        let route_path = path(
            &body[route_hdr + 2..route_hdr + 2 + route_len],
            base + at + route_hdr + 2,
            &next,
        )?;
        fields.push((
            "unconnected_send",
            Json::object([
                ("priority_time_tick", body[0].into()),
                ("timeout_ticks", body[1].into()),
                ("embedded_message", embedded),
                ("route_path", route_path),
            ]),
        ));
    } else if !response && matches!(service, 0x54 | 0x5b) {
        let body = &b[at..];
        let large = service == 0x5b;
        let min = if large { 40 } else { 36 };
        need(body, min, "forward_open")?;
        let params = if large { 4 } else { 2 };
        let ot = 26;
        let to = ot + params + 4;
        let tt = to + params;
        let pathlen = usize::from(body[tt + 1]) * 2;
        need(body, tt + 2 + pathlen, "forward_open_path")?;
        fields.push((
            "forward_open",
            Json::object([
                ("ot_connection_id", le32(body, 2)?.into()),
                ("to_connection_id", le32(body, 6)?.into()),
                ("connection_serial", le16(body, 10)?.into()),
                ("originator_vendor", le16(body, 12)?.into()),
                ("originator_serial", le32(body, 14)?.into()),
                ("timeout_multiplier", body[18].into()),
                ("ot_rpi_us", le32(body, 22)?.into()),
                (
                    "ot_parameters",
                    uint(&body[ot..ot + params], true)?.to_string().into(),
                ),
                ("to_rpi_us", le32(body, ot + params)?.into()),
                (
                    "to_parameters",
                    uint(&body[to..to + params], true)?.to_string().into(),
                ),
                ("transport_trigger", body[tt].into()),
                (
                    "connection_path",
                    path(&body[tt + 2..tt + 2 + pathlen], base + at + tt + 2, l)?,
                ),
            ]),
        ));
    } else if response && matches!(service, 0x54 | 0x5b) && b[2] == 0 {
        need(b, at + 26, "forward_open_reply")?;
        fields.push((
            "forward_open_reply",
            Json::object([
                ("ot_connection_id", le32(b, at)?.into()),
                ("to_connection_id", le32(b, at + 4)?.into()),
                ("connection_serial", le16(b, at + 8)?.into()),
                ("originator_vendor", le16(b, at + 10)?.into()),
                ("originator_serial", le32(b, at + 12)?.into()),
                ("ot_api_us", le32(b, at + 16)?.into()),
                ("to_api_us", le32(b, at + 20)?.into()),
            ]),
        ));
    } else {
        fields.push((
            "service_body_sha256",
            sha256::hex(&sha256::digest(&b[at..])).into(),
        ));
        fields.push(("service_body_complete_semantics", false.into()));
    }
    fields.push(("start", base.to_string().into()));
    fields.push(("end", (base + b.len()).to_string().into()));
    Ok(Json::Object(fields))
}
pub fn decode(bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
    let b = bytes.data();
    need(b, 24, "enip")?;
    if !matches!(EncapsulationFramer.frame(b), Framing::Unit { length } if length == b.len()) {
        return Err(bad("enip", 2, "length does not match framed unit"));
    }
    if le32(b, 20)? != 0 {
        return Err(bad("enip_options", 20, "nonzero reserved options"));
    }
    let cmd = le16(b, 0)?;
    let mut r = Report::new("enip_cip", bytes, l)?;
    r.u("command", u64::from(cmd), 0..2)?;
    r.u("session_handle", u64::from(le32(b, 4)?), 4..8)?;
    r.u("encapsulation_status", u64::from(le32(b, 8)?), 8..12)?;
    r.add(
        "sender_context",
        hex(&b[12..20]),
        12..20,
        "encapsulation_context_not_authentication",
    )?;
    if cmd == 0x65 {
        need(b, 28, "register_session")?;
        r.u("protocol_version", u64::from(le16(b, 24)?), 24..26)?;
        r.u("options", u64::from(le16(b, 26)?), 26..28)?;
        return Ok(r);
    }
    if ![0x6f, 0x70].contains(&cmd) {
        r.note(
            Status::Unsupported,
            "enip_management_command_body",
            24,
            b.len(),
        )?;
        return Ok(r);
    }
    need(b, 32, "enip_cpf")?;
    let count = usize::from(le16(b, 30)?);
    if count > l.elements {
        return Err(Error::limit("cpf_items"));
    }
    let mut at = 32;
    for i in 0..count {
        let item = cpf_item(b, at).map_err(|defect| match defect {
            CpfDefect::ShortHeader => truncated(b, "u16"),
            CpfDefect::ShortData { .. } => truncated(b, "cpf_item"),
        })?;
        let (ty, n) = (item.type_id, item.data.len());
        at = item.data.start;
        let v = match ty {
            0xa1 if n == 4 => Json::object([("connection_id", le32(b, at)?.into())]),
            0x8002 if n == 8 => Json::object([
                ("connection_id", le32(b, at)?.into()),
                ("sequence", le32(b, at + 4)?.into()),
            ]),
            0xb2 => message(&b[at..at + n], at, l)?,
            0xb1 => {
                need(&b[..at + n], at + 2, "connected_sequence")?;
                Json::object(
                    [
                        ("connected_sequence", le16(b, at)?.into()),
                        ("message", message(&b[at + 2..at + n], at + 2, l)?),
                    ]
                    .into_iter()
                    .chain(crate::claims::members(crate::claims::CONNECTION_CONTEXT)),
                )
            }
            _ => Json::object([
                ("opaque", true.into()),
                (
                    "raw_sha256",
                    sha256::hex(&sha256::digest(&b[at..at + n])).into(),
                ),
            ]),
        };
        r.add(
            format!("cpf[{i}]"),
            Json::object([("type", ty.into()), ("data", v)]),
            at - 4..at + n,
            "cpf_item_order_preserved",
        )?;
        at += n;
    }
    if at != b.len() {
        r.note(Status::Rejected, "cpf_trailing_bytes", at, b.len())?;
    }
    Ok(r)
}
/// Explicit negotiated or operator-attributed binding. No connection ID alone is
/// globally unique; callers include the transport/network generation in `scope`.
#[derive(Clone, Debug)]
pub struct Binding {
    pub connection_id: u32,
    pub max_payload: usize,
    pub run_idle_header: bool,
    pub class1_sequence: bool,
    pub producer_evidence_sha256: [u8; 32],
}
pub struct IoSession {
    bindings: BTreeMap<(String, u32), Binding>,
    sequences: BTreeMap<(String, u32), u32>,
    limit: usize,
}
impl IoSession {
    pub fn new(limit: usize) -> Result<Self> {
        if limit == 0 || limit > 65536 {
            return Err(Error::limit("cip_bindings"));
        }
        Ok(Self {
            bindings: BTreeMap::new(),
            sequences: BTreeMap::new(),
            limit,
        })
    }
    pub fn bind(&mut self, scope: &str, binding: Binding) -> Result<()> {
        if scope.is_empty()
            || scope.len() > 512
            || binding.max_payload == 0
            || binding.max_payload > 65535
            || self.bindings.len() >= self.limit
        {
            return Err(Error::limit("cip_binding"));
        }
        let key = (scope.into(), binding.connection_id);
        if self.bindings.contains_key(&key) {
            return Err(bad(
                "cip_binding",
                0,
                "explicit close required before rebinding reused connection ID",
            ));
        }
        self.bindings.insert(key, binding);
        Ok(())
    }
    pub fn close(&mut self, scope: &str, id: u32) {
        let key = (scope.to_owned(), id);
        self.bindings.remove(&key);
        self.sequences.remove(&key);
    }
    pub fn observe(&mut self, scope: &str, bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
        let b = bytes.data();
        let count = usize::from(le16(b, 0)?);
        if count > 16 {
            return Err(Error::limit("cip_io_cpf"));
        }
        let mut at = 2;
        let mut id = None;
        let mut sequence = None;
        let mut data = None;
        for _ in 0..count {
            let item = cpf_item(b, at).map_err(|defect| match defect {
                CpfDefect::ShortHeader => truncated(b, "u16"),
                CpfDefect::ShortData { .. } => truncated(b, "io_cpf"),
            })?;
            let (ty, n) = (item.type_id, item.data.len());
            at = item.data.start;
            match ty {
                0xa1 if n == 4 => {
                    if id.replace(le32(b, at)?).is_some() {
                        return Err(bad("io_cpf", at, "duplicate address"));
                    }
                }
                0x8002 if n == 8 => {
                    if id.replace(le32(b, at)?).is_some() {
                        return Err(bad("io_cpf", at, "duplicate address"));
                    }
                    sequence = Some(le32(b, at + 4)?);
                }
                0xb1 => {
                    if data.replace(at..at + n).is_some() {
                        return Err(bad("io_cpf", at, "duplicate connected data"));
                    }
                }
                _ => {}
            }
            at += n;
        }
        if at != b.len() {
            return Err(bad("io_cpf", at, "trailing bytes"));
        }
        let mut r = Report::new("cip.implicit_io", bytes, l)?;
        let Some(id) = id else {
            return Err(bad("io_cpf", 0, "missing connection identity"));
        };
        let key = (scope.to_owned(), id);
        let Some(binding) = self.bindings.get(&key) else {
            r.note(
                Status::Unsupported,
                "connection_binding_missing",
                0,
                b.len(),
            )?;
            return Ok(r);
        };
        let range = data.ok_or_else(|| bad("io_cpf", 0, "missing connected data"))?;
        if range.len() > binding.max_payload {
            return Err(Error::limit("negotiated_io_size"));
        }
        r.add(
            "binding_evidence_sha256",
            sha256::hex(&binding.producer_evidence_sha256).into(),
            0..0,
            "explicit_binding_dependency",
        )?;
        // The sequence is committed only once the whole packet is accepted, so
        // a refused packet cannot shift continuity for the next one.
        if let Some(seq) = sequence {
            if let Some(&previous) = self.sequences.get(&key) {
                if seq != previous.wrapping_add(1) {
                    r.note(
                        Status::Ambiguous,
                        "io_sequence_duplicate_reorder_or_loss",
                        0,
                        b.len(),
                    )?;
                }
            }
        }
        let mut p = range.start;
        if binding.class1_sequence {
            need(&b[..range.end], p + 2, "class1_sequence")?;
            r.u("class1_sequence", u64::from(le16(b, p)?), p..p + 2)?;
            p += 2;
        }
        if binding.run_idle_header {
            need(&b[..range.end], p + 4, "run_idle_header")?;
            r.u("run_idle_header", u64::from(le32(b, p)?), p..p + 4)?;
            p += 4;
        }
        r.add(
            "process_data",
            hex(&b[p..range.end]),
            p..range.end,
            "bound_io_payload_not_device_state",
        )?;
        if let Some(seq) = sequence {
            self.sequences.insert(key, seq);
        }
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unconnected_send_decodes_embedded_cip_request_and_route_path() {
        // Unconnected Send (0x52) to Connection Manager (class 6, instance 1)
        // carrying embedded Get_Attribute_Single (0x0e) of odd length (7 bytes -> 1 pad byte)
        // plus 1-word port/link route path [0x01, 0x00].
        let embedded = [0x0e, 0x02, 0x20, 0x01, 0x24, 0x01, 0x00]; // 7 bytes (odd)
        let mut msg = vec![
            0x52,
            0x02,
            0x20,
            0x06,
            0x24,
            0x01, // service 0x52, path 2 words (class 6, inst 1)
            0x06,
            0x9c, // priority/tick, timeout_ticks
            embedded.len() as u8,
            0x00, // message_request_size = 7
        ];
        msg.extend_from_slice(&embedded);
        msg.push(0x00); // odd-length pad byte
        msg.extend_from_slice(&[0x01, 0x00, 0x01, 0x00]); // route_path_size=1 word, reserved=0, port 1 link 0

        let json = message(&msg, 0, &Limits::default()).expect("decode unconnected_send");
        let encoded = json.encode();
        assert!(encoded.contains("\"unconnected_send\""));
        assert!(encoded.contains("\"embedded_message\":{\"service\":14,\"response\":false"));
        assert!(encoded.contains("\"route_path\":[{\"kind\":\"port\""));

        // The same service on a symbolic Logix tag is Read Tag Fragmented:
        // element count 1 at byte offset 980, not an embedded message.
        let fragmented = [
            0x52, 0x03, 0x91, 0x04, b'T', b'a', b'g', b'1', 0x01, 0x00, 0xd4, 0x03, 0x00, 0x00,
        ];
        let json = message(&fragmented, 0, &Limits::default()).expect("read tag fragmented");
        let encoded = json.encode();
        assert!(!encoded.contains("unconnected_send"), "{encoded}");
        assert!(encoded.contains("\"service\":82"), "{encoded}");
        // A Connection Manager path that goes on to an attribute is not
        // Unconnected Send.
        let mut attribute = vec![0x52, 0x03, 0x20, 0x06, 0x24, 0x01, 0x30, 0x01];
        attribute.extend_from_slice(&msg[6..]);
        assert!(!message(&attribute, 0, &Limits::default())
            .unwrap()
            .encode()
            .contains("\"unconnected_send\""));
        // 16-bit logical segments name the Connection Manager too.
        let mut wide = vec![0x52, 0x04, 0x21, 0x00, 0x06, 0x00, 0x25, 0x00, 0x01, 0x00];
        wide.extend_from_slice(&msg[6..]);
        assert!(message(&wide, 0, &Limits::default())
            .unwrap()
            .encode()
            .contains("\"unconnected_send\""));

        // Depth limit=1 must reject recursion cleanly.
        let tight = Limits {
            depth: 1,
            ..Default::default()
        };
        assert_eq!(
            message(&msg, 0, &tight).unwrap_err().field,
            "cip_service_depth"
        );
    }
}
