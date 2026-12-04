//! Spanning-tree BPDU framing.
use super::Bpdu;
use crate::framing::*;
use pcap_evidence_core::Result;
pub fn stp(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 4, "stp")?;
    if be16(b, 0) != 0 {
        return Err(bad("stp", "invalid protocol identifier"));
    }
    // The envelope does not frame MSTP BPDUs.
    let n = match Bpdu::classify(b[2], b[3]) {
        Some(kind @ (Bpdu::Configuration | Bpdu::TopologyChange | Bpdu::Rapid)) => kind.fixed_len(),
        Some(Bpdu::MultipleInstance) | None => return Err(bad("stp", "unsupported BPDU variant")),
    };
    need(b, n, "stp_bpdu")?;
    let mut d = Frame::new(n)
        .num("version", b[2], 2, 3)
        .num("bpdu_type", b[3], 3, 4);
    if n >= 35 {
        d = d
            .num("flags", b[4], 4, 5)
            .num("root_path_cost", be32(b, 13), 13, 17)
            .num("port_id", be16(b, 25), 25, 27)
            .num("message_age_ticks_256", be16(b, 27), 27, 29)
            .num("max_age_ticks_256", be16(b, 29), 29, 31)
            .num("hello_time_ticks_256", be16(b, 31), 31, 33)
            .num("forward_delay_ticks_256", be16(b, 33), 33, 35);
    }
    if n == 36 && b[35] != 0 {
        return Err(bad("rstp", "unsupported version1 length"));
    }
    Ok(d)
}
