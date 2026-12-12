//! EtherNet/IP encapsulation framing.
use super::{cpf_item, CpfItem, EncapsulationFramer};
use crate::framing::*;
use crate::{Framer, Framing};
use pcap_evidence_core::Result;

/// TCP and UDP discovery command prefix. Full framing and command data
/// validation still belong to the decoder.
pub fn discovery_header(bytes: &[u8]) -> bool {
    matches!(bytes, [0x04 | 0x63 | 0x64, 0, ..])
}

/// The complete encapsulation length is known. No item may borrow data from
/// the next unit, even when both are present in one TCP chunk.
pub(super) fn items(b: &[u8], count_at: usize) -> Result<Vec<CpfItem>> {
    if b.len() < count_at + 2 {
        return Err(bad("cpf_items", "missing CPF count"));
    }
    let count = usize::from(le16(b, count_at));
    if count > 64 {
        return Err(over_bound("cpf_items", 64));
    }
    let mut at = count_at + 2;
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let item = cpf_item(b, at).map_err(|_| bad("cpf_item", "item exceeds encapsulation"))?;
        at = item.data.end;
        items.push(item);
    }
    if at != b.len() {
        return Err(bad("cpf_length", "trailing CPF bytes"));
    }
    Ok(items)
}

pub fn command_prefix(b: &[u8]) -> bool {
    b.len() >= 2 && matches!(le16(b, 0), 0x04 | 0x63..=0x66 | 0x6f | 0x70 | 0x72 | 0x73)
}

pub fn enip(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 24, "enip_header")?;
    if !command_prefix(b) {
        return Err(bad("enip_command", "outside supported envelope commands"));
    }
    let cmd = le16(b, 0);
    if le32(b, 20) != 0 {
        return Err(bad("enip_options", "reserved options set"));
    }
    let n = match EncapsulationFramer.frame(b) {
        Framing::NeedMore { minimum_total: n } | Framing::Unit { length: n } => n,
        Framing::Invalid(never) => match never {},
    };
    need(b, n, "enip_length")?;
    let b = &b[..n];
    let status = le32(b, 8);
    let mut d = Frame::new(n)
        .num("command", cmd, 0, 2)
        .num("session_handle", le32(b, 4), 4, 8)
        .num("status", status, 8, 12);
    if status == 0 && matches!(cmd, 0x6f | 0x70) {
        if n < 30 {
            return Err(bad("enip_cpf", "missing interface handle or timeout"));
        }
        if le32(b, 24) != 0 {
            d.issues.push("unsupported_enip_interface");
            return Ok(d);
        }
        let table = items(b, 30)?;
        let mut cip = 0;
        for (ordinal, item) in table.iter().enumerate() {
            if item.type_id == 0xb2 {
                if cmd != 0x6f || ordinal != 1 || table[0].type_id != 0 || !table[0].data.is_empty()
                {
                    return Err(bad(
                        "cip_cpf",
                        "unconnected message requires SendRRData and a null address",
                    ));
                }
                body_start(&b[item.data.clone()])?;
                cip += 1;
            }
        }
        d = d.num("cpf_items", table.len() as u64, 30, 32).text(
            "cip_messages",
            cip.to_string(),
            32,
            n,
        );
        d.issues
            .push("cip_paths_objects_and_connection_semantics_opaque");
    } else {
        d.issues.push("encapsulation_command_body_opaque");
    }
    Ok(d)
}

/// Response headers carry status words. Requests carry a padded EPATH.
pub(super) fn body_start(b: &[u8]) -> Result<usize> {
    if b.len() < 2 {
        return Err(bad("cip_header", "missing service header"));
    }
    let size = if b[0] & 0x80 != 0 {
        if b.len() < 4 || b[1] != 0 {
            return Err(bad("cip_response", "short header or nonzero reserved byte"));
        }
        4 + usize::from(b[3]) * 2
    } else {
        2 + usize::from(b[1]) * 2
    };
    if size > b.len() {
        return Err(bad("cip_header", "path or status words exceed item"));
    }
    Ok(size)
}
