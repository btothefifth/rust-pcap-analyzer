use super::{ethercat_datagram, ethercat_header, DatagramDefect};
use crate::depth::model::*;
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, Error, Result};

pub fn decode(protocol: &str, bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
    match protocol {
        "ethercat" => ethercat(bytes, l),
        "profinet_rt" => profinet(bytes, l),
        "powerlink" => powerlink(bytes, l),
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
        r.add(
            format!("datagram[{count}]"),
            Json::object(
                [
                    ("command", cmd.into()),
                    ("index", b[p + 1].into()),
                    ("address_hex", hex(&b[p + 2..p + 6])),
                    ("logical_address", le32(b, p + 2)?.into()),
                    ("irq", le16(b, p + 8)?.into()),
                    ("circulating", (length & 0x4000 != 0).into()),
                    ("more", (length & 0x8000 != 0).into()),
                    ("payload_hex", hex(&b[p + 10..p + 10 + size])),
                    ("working_counter", le16(b, p + 10 + size)?.into()),
                ]
                .into_iter()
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
    if (0xfefc..=0xfeff).contains(&id) {
        need(b, 12, "dcp_header")?;
        let n = 12 + usize::from(be16(b, 10)?);
        need(b, n, "dcp_data")?;
        r.u("dcp_service_id", u64::from(b[2]), 2..3)?;
        r.u("dcp_service_type", u64::from(b[3]), 3..4)?;
        r.u("transaction_id", u64::from(be32(b, 4)?), 4..8)?;
        r.u("response_delay", u64::from(be16(b, 8)?), 8..10)?;
        let mut p = 12;
        let mut count = 0;
        while p < n {
            count += 1;
            if count > l.elements {
                return Err(Error::limit("dcp_blocks"));
            }
            need(&b[..n], p + 4, "dcp_block")?;
            let (option, sub) = (b[p], b[p + 1]);
            let len = usize::from(be16(b, p + 2)?);
            need(&b[..n], p + 4 + len, "dcp_block")?;
            let raw = &b[p + 4..p + 4 + len];
            let mut v = vec![
                ("option", option.into()),
                ("suboption", sub.into()),
                ("raw", hex(raw)),
            ];
            if option == 1 && sub == 2 && len >= 14 {
                v.extend([
                    ("block_info", be16(raw, 0)?.into()),
                    (
                        "ip_address",
                        format!("{}.{}.{}.{}", raw[2], raw[3], raw[4], raw[5]).into(),
                    ),
                    (
                        "subnet",
                        format!("{}.{}.{}.{}", raw[6], raw[7], raw[8], raw[9]).into(),
                    ),
                    (
                        "gateway",
                        format!("{}.{}.{}.{}", raw[10], raw[11], raw[12], raw[13]).into(),
                    ),
                ]);
            } else if option == 2 && sub == 3 && len >= 6 {
                v.extend([
                    ("vendor_id", be16(raw, 2)?.into()),
                    ("device_id", be16(raw, 4)?.into()),
                ]);
            } else if option == 2 && sub == 2 && len >= 2 {
                v.push(("station_name_bytes", hex(&raw[2..])));
            }
            r.add(
                format!("dcp_block[{count}]"),
                Json::Object(v),
                p..p + 4 + len,
                "dcp_block_not_device_configuration_proof",
            )?;
            p += 4 + len;
            if len % 2 != 0 {
                need(&b[..n], p + 1, "dcp_padding")?;
                if b[p] != 0 {
                    r.note(Status::Ambiguous, "nonzero_dcp_alignment", p, p + 1)?;
                }
                p += 1;
            }
        }
        if n < b.len() {
            r.note(Status::Unsupported, "ethernet_tail_outside_dcp", n, b.len())?;
        }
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
fn powerlink(bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
    let b = bytes.data();
    need(b, 3, "powerlink_header")?;
    let mut r = Report::new("powerlink", bytes, l)?;
    let ty = b[0] & 0x7f;
    r.u("message_type", u64::from(ty), 0..1)?;
    r.u("destination_node", u64::from(b[1]), 1..2)?;
    r.u("source_node", u64::from(b[2]), 2..3)?;
    match ty {
        1 => {
            need(b, 20, "soc")?;
            r.add(
                "soc_flags_and_time",
                hex(&b[3..20]),
                3..20,
                "soc_wire_fields_clock_not_synchronized_by_parser",
            )?;
            if b[1] != 255 {
                r.note(Status::Ambiguous, "soc_not_broadcast", 1, 2)?;
            }
        }
        3 | 4 => {
            need(b, 10, "preq_pres")?;
            r.u("flags1", u64::from(b[4]), 4..5)?;
            r.u("flags2", u64::from(b[5]), 5..6)?;
            let n = usize::from(le16(b, 8)?);
            need(b, 10 + n, "powerlink_pdo")?;
            r.add(
                "pdo_bytes",
                hex(&b[10..10 + n]),
                10..10 + n,
                "powerlink_process_data_requires_mapping",
            )?;
            if 10 + n < b.len() {
                r.note(
                    Status::Unsupported,
                    "powerlink_trailing_ethernet_bytes",
                    10 + n,
                    b.len(),
                )?;
            }
        }
        5 => {
            need(b, 7, "soa")?;
            r.add(
                "soa_control_bytes",
                hex(&b[3..7]),
                3..7,
                "soa_control_subset",
            )?;
        }
        6 => {
            need(b, 4, "asnd")?;
            r.u("service_id", u64::from(b[3]), 3..4)?;
            r.note(Status::Unsupported, "asnd_service_semantics", 4, b.len())?;
        }
        _ => r.note(
            Status::Unsupported,
            "powerlink_message_type_unknown",
            0,
            b.len(),
        )?,
    }
    Ok(r)
}
