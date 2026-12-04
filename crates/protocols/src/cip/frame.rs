//! EtherNet/IP encapsulation framing.
use super::{cpf_item, CpfDefect, EncapsulationFramer};
use crate::framing::*;
use crate::{Framer, Framing};
use pcap_evidence_core::{Error, Result};
pub fn enip(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 24, "enip_header")?;
    let cmd = le16(b, 0);
    if ![0x63, 0x64, 0x65, 0x66, 0x6f, 0x70, 0x72, 0x73].contains(&cmd) {
        return Err(bad("enip_command", "outside supported envelope commands"));
    }
    if le32(b, 20) != 0 {
        return Err(bad("enip_options", "reserved options set"));
    }
    let n = match EncapsulationFramer.frame(b) {
        Framing::NeedMore { minimum_total: n } | Framing::Unit { length: n } => n,
        Framing::Invalid(never) => match never {},
    };
    need(b, n, "enip_length")?;
    let mut d = Frame::new(n)
        .num("command", cmd, 0, 2)
        .num("session_handle", le32(b, 4), 4, 8)
        .num("status", le32(b, 8), 8, 12);
    if [0x6f, 0x70].contains(&cmd) {
        need(&b[..n], 32, "enip_cpf")?;
        let count = usize::from(le16(b, 30));
        if count > 64 {
            return Err(Error::limit("cpf_items"));
        }
        let mut at = 32;
        let mut cip = 0;
        for _ in 0..count {
            let item = cpf_item(&b[..n], at).map_err(|defect| match defect {
                CpfDefect::ShortHeader => shortfall("cpf_item", at + 4),
                CpfDefect::ShortData { end } => shortfall("cpf_data", end),
            })?;
            let len = item.data.len();
            at = item.data.start;
            if item.type_id == 0xb2 {
                let c = &b[item.data];
                need(c, 2, "cip_header")?;
                if c[0] & 0x80 != 0 {
                    need(c, 4, "cip_response")?;
                    if c[1] != 0 {
                        return Err(bad("cip_reserved", "reserved response octet"));
                    }
                    need(c, 4 + usize::from(c[3]) * 2, "cip_status")?;
                } else {
                    need(c, 2 + usize::from(c[1]) * 2, "cip_path")?;
                }
                cip += 1;
            }
            at += len;
        }
        if at != n {
            return Err(bad("cpf_length", "trailing CPF bytes"));
        }
        d = d
            .num("cpf_items", count as u64, 30, 32)
            .text("cip_messages", cip.to_string(), 32, n);
        d.issues
            .push("cip_paths_objects_and_connection_semantics_opaque");
    } else {
        d.issues.push("encapsulation_command_body_opaque");
    }
    Ok(d)
}
