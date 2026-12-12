//! EtherCAT, PROFINET RT/DCP and POWERLINK framing.
use super::{dcp, ethercat_datagram, ethercat_header, item::Item, Datagram, DatagramDefect};
use crate::framing::{service::add, *};
use pcap_evidence_core::{json::Json, Error, ErrorCode, Result};

const MAX_DATAGRAMS: usize = 128;

fn describe_datagram(b: &[u8], at: usize, d: &Datagram) -> Json {
    // Beckhoff ESC datasheet, section I, tables 3–7. The position word
    // may already have been incremented in transit.
    const COMMANDS: [&str; 15] = [
        "NOP", "APRD", "APWR", "APRW", "FPRD", "FPWR", "FPRW", "BRD", "BWR", "BRW", "LRD", "LWR",
        "LRW", "ARMW", "FRMW",
    ];
    let mut item = Item::default();
    item.add("command", d.command, at..at + 1);
    if let Some(name) = COMMANDS.get(usize::from(d.command)) {
        item.add("command_name", *name, at..at + 1);
    }
    item.add("index", b[at + 1], at + 1..at + 2);
    super::address_fields(d.command, b, at, |key, value, range| {
        item.add(key, value, range)
    });
    item.add("data_length", d.length_word & 0x7ff, at + 6..at + 8);
    item.add("reserved_bits", (d.length_word >> 11) & 7, at + 7..at + 8);
    item.add("circulating", d.length_word & 0x4000 != 0, at + 7..at + 8);
    item.add("more", d.more(), at + 7..at + 8);
    item.add("irq", le16(b, at + 8), at + 8..at + 10);
    item.add("working_counter", le16(b, d.data.end), d.data.end..d.end);
    item.finish(at..d.end, crate::claims::PROCESS_STATE)
}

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
    let mut items = Vec::new();
    let mut frame = Frame::new(n);
    while at < n {
        if items.len() >= MAX_DATAGRAMS {
            return Err(over_bound("ethercat_datagrams", MAX_DATAGRAMS));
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
        if datagram.command > 14 && !frame.issues.contains(&"ethercat_command_outside_subset") {
            frame.issues.push("ethercat_command_outside_subset");
        }
        if datagram.length_word & 0x3800 != 0
            && !frame.issues.contains(&"ethercat_reserved_length_bits")
        {
            frame.issues.push("ethercat_reserved_length_bits");
        }
        items.push(describe_datagram(b, at, &datagram));
        at = end;
    }
    frame = frame
        .num("datagrams", items.len() as u64, 2, n)
        .num("frame_length", (n - 2) as u64, 0, 2)
        .num("frame_type", h.frame_type, 1, 2);
    if !(1..=15).contains(&items.len()) {
        frame.issues.push("ethercat_datagram_count_outside_subset");
    }
    if frame.issues.is_empty() {
        frame.support = "implemented-partial";
    }
    if !items.is_empty() {
        add(&mut frame, "ethercat_datagrams", Json::Array(items), 2, n);
    }
    Ok(frame)
}

pub fn profinet(b: &[u8]) -> Result<Frame> {
    crate::framing::admit(b)?;
    need(b, 6, "profinet_rt")?;
    let id = be16(b, 0);
    if dcp::FRAME_IDS.contains(&id) {
        return dcp::frame(b);
    }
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
