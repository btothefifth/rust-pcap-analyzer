//! OPC UA TCP chunk framing.
use super::{ChunkDefect, ChunkFramer};
use crate::framing::*;
use crate::{Framer, Framing};
use pcap_evidence_core::Result;
pub fn opc(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 8, "opcua_tcp")?;
    if !matches!(
        &b[..3],
        b"HEL" | b"ACK" | b"ERR" | b"RHE" | b"OPN" | b"MSG" | b"CLO"
    ) || ![b'F', b'C', b'A'].contains(&b[3])
    {
        return Err(bad("opcua_tcp", "message/chunk type outside subset"));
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
    if &b[..3] == b"HEL" {
        need(&b[..n], 32, "opcua_hello")?;
        let url = le32(b, 28);
        if url != u32::MAX && usize::try_from(url).ok().and_then(|x| x.checked_add(32)) != Some(n) {
            return Err(bad("opcua_hello", "endpoint length mismatch"));
        }
        d = d.num("protocol_version", le32(b, 8), 8, 12);
    }
    d.issues
        .push("no_secure_channel_decryption_or_message_assembly");
    Ok(d)
}
