use super::{ethercat_datagram, ethercat_header, DatagramDefect};
use crate::depth::model::*;
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, Error, Result};

pub fn decode(protocol: &str, bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
    match protocol {
        "ethercat" => ethercat(bytes, l),
        "profinet_rt" => profinet(bytes, l),
        "powerlink" => super::powerlink::depth(bytes, l),
        _ => Err(bad("fieldbus", 0, "unsupported family")),
    }
}
fn ethercat(bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
    let b = bytes.data();
    let Some(header) = ethercat_header(b) else {
        return Err(truncated(b, "u16"));
    };
    let n = header.length;
    need(b, n, "ethercat")?;
    let mut r = Report::new("ethercat", bytes, l)?;
    r.u("frame_type", u64::from(header.frame_type), 0..2)?;
    if header.frame_type != 1 {
        r.note(Status::Unsupported, "ethercat_non_datagram_frame", 2, n)?;
        return Ok(r);
    }
    let mut p = 2;
    let mut count = 0;
    while p < n {
        count += 1;
        if count > l.elements {
            return Err(Error::limit("ethercat_datagrams"));
        }
        let datagram = ethercat_datagram(&b[..n], p).map_err(|defect| match defect {
            DatagramDefect::ShortHeader => truncated(&b[..n], "ethercat_datagram"),
            DatagramDefect::ShortData { .. } => truncated(&b[..n], "ethercat_data"),
        })?;
        let cmd = datagram.command;
        let length = datagram.length_word;
        let size = datagram.data.len();
        let end = datagram.end;
        let mut address = Vec::with_capacity(3);
        super::address_fields(cmd, b, p, |key, value, _| address.push((key, value)));
        r.add(
            format!("datagram[{count}]"),
            Json::object(
                [
                    ("command", cmd.into()),
                    ("index", b[p + 1].into()),
                    ("address_hex", hex(&b[p + 2..p + 6])),
                    ("irq", le16(b, p + 8)?.into()),
                    ("circulating", (length & 0x4000 != 0).into()),
                    ("more", (length & 0x8000 != 0).into()),
                    ("payload_hex", hex(&b[p + 10..p + 10 + size])),
                    ("working_counter", le16(b, p + 10 + size)?.into()),
                ]
                .into_iter()
                .chain(address)
                .chain(crate::claims::members(crate::claims::PROCESS_STATE)),
            ),
            p..end,
            "ethercat_datagram_and_working_counter",
        )?;
        if cmd > 14 {
            r.note(
                Status::Unsupported,
                "ethercat_command_outside_subset",
                p,
                p + 1,
            )?;
        }
        if length & 0x3800 != 0 {
            r.note(
                Status::Rejected,
                "ethercat_reserved_length_bits",
                p + 6,
                p + 8,
            )?;
        }
        let more = length & 0x8000 != 0;
        p = end;
        if !more {
            if p < n {
                r.note(Status::Rejected, "bytes_after_last_ethercat_datagram", p, n)?;
            }
            break;
        }
        if p == n {
            r.note(
                Status::Incomplete,
                "ethercat_more_without_next_datagram",
                p,
                p,
            )?;
        }
    }
    if n < b.len() {
        r.note(
            Status::Unsupported,
            "ethernet_padding_or_trailer",
            n,
            b.len(),
        )?;
    }
    Ok(r)
}
fn profinet(bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
    let b = bytes.data();
    let id = be16(b, 0)?;
    let mut r = Report::new("profinet", bytes, l)?;
    r.u("frame_id", u64::from(id), 0..2)?;
    if super::dcp::FRAME_IDS.contains(&id) {
        super::dcp::depth(b, &mut r, l)?;
    } else if (0x0100..=0xfbff).contains(&id) {
        need(b, 6, "pnio_rt")?;
        let n = b.len();
        r.u("cycle_counter", u64::from(be16(b, n - 4)?), n - 4..n - 2)?;
        r.u("data_status", u64::from(b[n - 2]), n - 2..n - 1)?;
        r.u("transfer_status", u64::from(b[n - 1]), n - 1..n)?;
        r.add(
            "process_data",
            hex(&b[2..n - 4]),
            2..n - 4,
            "captured_rt_payload_requires_io_cr_layout",
        )?;
        r.note(
            Status::Unsupported,
            "io_cr_padding_and_irt_schedule_require_connection_model",
            2,
            n,
        )?;
    } else {
        r.note(
            Status::Unsupported,
            "profinet_frame_family_unimplemented",
            2,
            b.len(),
        )?;
    }
    Ok(r)
}
