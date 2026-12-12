//! OPC UA TCP chunk framing.
use super::{transport, ChunkDefect, ChunkFramer};
use crate::framing::*;
use crate::{Framer, Framing};
use pcap_evidence_core::Result;

pub fn message_prefix(b: &[u8]) -> bool {
    b.get(..3).is_some_and(transport::known)
}
pub fn opc(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 8, "opcua_tcp")?;
    if !message_prefix(b) {
        return Err(bad("opcua_tcp", "message type outside subset"));
    }
    let n = match ChunkFramer.frame(b) {
        Framing::Invalid(ChunkDefect::Unaddressable) => {
            return Err(over_bound("opcua_length", MAX_FRAME))
        }
        Framing::Invalid(ChunkDefect::Short) => {
            return Err(bad("opcua_length", "length below header"))
        }
        Framing::NeedMore { minimum_total: n } | Framing::Unit { length: n } => n,
    };
    need(b, n, "opcua_chunk")?;
    let mut d = Frame::new(n)
        .text(
            "message_type",
            String::from_utf8_lossy(&b[..3]).to_string(),
            0,
            3,
        )
        .num("chunk_type", b[3], 3, 4);
    let header = transport::parse(&b[..n])?;
    for field in header.fields {
        let value = match field.value {
            transport::Value::Text(v) => v,
            transport::Value::Flag(v) => v.to_string(),
        };
        d = d.text(field.name, value, field.range.start, field.range.end);
    }
    if header.channel.is_some() {
        d.issues
            .push("no_secure_channel_decryption_or_message_assembly");
    } else if &b[..3] != b"ACK" {
        d.support = "implemented-partial";
    }
    Ok(d)
}

/// Select an oversized first chunk by its named UA TCP envelope. All
/// transport fields and the declared extent still require full decoding.
pub fn chunk_prefix(b: &[u8]) -> bool {
    let Framing::NeedMore {
        minimum_total: size,
    } = ChunkFramer.frame(b)
    else {
        return false;
    };
    if b.len() < 8 || size > MAX_FRAME || (b[3] != b'F' && !matches!(&b[..4], b"MSGC" | b"MSGA")) {
        return false;
    }
    match &b[..3] {
        b"HEL" if b.len() >= 32 => {
            let n = le32(b, 28) as usize;
            n <= 4095 && size == 32 + n
        }
        b"MSG" | b"CLO" => b.len() >= 16 && size >= 24,
        b"OPN" => b.len() >= 16 && size >= 32,
        b"RHE" => b.len() >= 12 && size >= 16,
        b"ERR" if b.len() >= 16 => {
            let n = le32(b, 12) as usize;
            n <= 4096 && size == 16 + n
        }
        _ => false,
    }
}
