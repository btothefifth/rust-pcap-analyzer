//! EtherCAT, PROFINET RT and POWERLINK envelope framing.
use super::{ethercat_datagram, ethercat_header, DatagramDefect};
use crate::framing::*;
use pcap_evidence_core::{Error, ErrorCode, Result};
pub fn ethercat(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    let Some(h) = ethercat_header(b) else {
        return Err(shortfall("ethercat", 2));
    };
    if h.frame_type != 1 || h.reserved_bit {
        return Err(bad("ethercat_header", "unsupported type or reserved bit"));
    }
    let n = h.length;
    need(b, n, "ethercat_frame")?;
    let mut at = 2;
    let mut count = 0u64;
    while at < n {
        if count >= 128 {
            return Err(Error::limit("ethercat_datagrams"));
        }
        let datagram = ethercat_datagram(&b[..n], at).map_err(|defect| match defect {
            DatagramDefect::ShortHeader => shortfall("ethercat_datagram", at + 10),
            DatagramDefect::ShortData { end } => shortfall("ethercat_data", end),
        })?;
        let end = datagram.end;
        if datagram.more() != (end < n) {
            return Err(bad(
                "ethercat_more",
                "continuation disagrees with frame boundary",
            ));
        }
        count += 1;
        at = end;
    }
    Ok(Frame::new(n)
        .num("datagrams", count, 2, n)
        .num("frame_length", (n - 2) as u64, 0, 2))
}
pub fn profinet(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 6, "profinet_rt")?;
    let id = be16(b, 0);
    if !(0x8000..=0xfbff).contains(&id) {
        return Err(Error::new(
            ErrorCode::UnsupportedTransport,
            0,
            "profinet_rt",
            "non-cyclic frame outside metadata subset",
        ));
    }
    let n = b.len();
    let mut d = Frame::new(n)
        .num("frame_id", id, 0, 2)
        .num("cycle_counter", be16(b, n - 4), n - 4, n - 2)
        .num("data_status", b[n - 2], n - 2, n - 1)
        .num("transfer_status", b[n - 1], n - 1, n);
    d.issues
        .push("device_layout_and_padding_require_external_configuration");
    Ok(d)
}
pub fn powerlink(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 3, "powerlink")?;
    let ty = b[0] & 0x7f;
    if ![1, 3, 4, 5, 6, 7].contains(&ty) {
        return Err(bad("powerlink", "message type outside subset"));
    }
    let mut d = Frame::new(b.len())
        .num("message_type", ty, 0, 1)
        .num("destination", b[1], 1, 2)
        .num("source", b[2], 2, 3);
    d.issues.push("powerlink_message_specific_body_not_decoded");
    Ok(d)
}
