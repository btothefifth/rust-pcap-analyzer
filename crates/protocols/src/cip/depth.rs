//! EtherNet/IP envelopes, ordered CIP paths and explicit connected-I/O bindings.
use super::{cpf_item, frame, message::Decoder, service, CpfDefect};
use crate::depth::model::*;
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, sha256, Error, Result};
use std::collections::BTreeMap;

/// Decode a complete padded path, with ranges relative to the enclosing unit.
pub fn path(b: &[u8], base: usize, l: &Limits) -> Result<Json> {
    let path = Decoder::new(b, base, l)?.path(b, base)?.segments;
    path.encoded_len_bounded(l.output_bytes)?;
    Ok(path)
}

/// Decode one complete message-router request or response.
pub fn message(b: &[u8], base: usize, l: &Limits) -> Result<Json> {
    let message = Decoder::new(b, base, l)?.message(b, base, None, 0)?;
    message.encoded_len_bounded(l.output_bytes)?;
    Ok(message)
}

pub fn decode(bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
    let b = bytes.data();
    let mut r = Report::new("enip_cip", bytes, l)?;
    let mut header = frame::enip(b)?;
    if header.consumed != b.len() {
        return Err(bad("enip", 2, "length does not match framed unit"));
    }
    r.charge(b.len())?;
    let table = service::observe(b, &mut header, l, false)?;
    for field in header.fields {
        let name = match field.name {
            "status" => "encapsulation_status",
            name => name,
        };
        let basis = match name {
            "sender_context_sha256" | "interface_data_sha256" | "error_data_sha256" => "sha256",
            "command_name" | "encapsulation_status_name" | "session_role" | "discovery_role" => {
                "encapsulation_header"
            }
            "encapsulation_items" => "encapsulation_item_order_preserved",
            "cip_messages" => "cpf_message_count",
            _ => "wire_unsigned",
        };
        r.add(name, field.value, field.start..field.end, basis)?;
    }
    for (i, item) in table.into_iter().enumerate() {
        r.add(
            format!("cpf[{i}]"),
            Json::object([("type", item.type_id.into()), ("data", item.data)]),
            item.range,
            "cpf_item_order_preserved",
        )?;
    }
    for issue in header.issues {
        r.note(Status::Unsupported, issue, 24, b.len())?;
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
