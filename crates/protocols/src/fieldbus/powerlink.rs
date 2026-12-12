//! EPSG DS 301 V1.5.1 §4.6.1.1.2–6. Only the control fields have a
//! projection. A declared PDO extent never supplies a process mapping.
use crate::{
    depth::{model::truncated, Limits, Report, Status},
    framing::{bad, le16, le32, service::n, Frame},
};
use pcap_evidence_core::{provenance::EvidenceBytes, Result};
use std::ops::Range;

const MAX_PDO: u16 = 1490; // C_DLL_ISOCHR_MAX_PAYL

struct Message {
    kind: u8,
    reserved: bool,
    destination: u8,
    source: u8,
    body: Body,
}

enum Body {
    Soc {
        flags: u8,
        seconds: u32,
        nanoseconds_word: u32,
        relative_us: u64,
    },
    Poll {
        nmt_state: Option<u8>,
        flags1: u8,
        flags2: u8,
        version: u8,
        size: u16,
    },
    Soa {
        nmt_state: u8,
        flags: u8,
        service: u8,
        target: u8,
        version: u8,
    },
    Asnd(u8),
    Unknown,
    Short(&'static str),
    InvalidSize,
}

impl Message {
    fn read(b: &[u8]) -> Option<Self> {
        let &[first, destination, source, ..] = b else {
            return None;
        };
        let kind = first & 0x7f;
        let body = match kind {
            1 if b.len() < 22 => Body::Short("soc"),
            1 => Body::Soc {
                flags: b[4],
                seconds: le32(b, 6),
                nanoseconds_word: le32(b, 10),
                relative_us: u64::from_le_bytes(b[14..22].try_into().ok()?),
            },
            3 | 4 if b.len() < 10 => Body::Short("preq_pres"),
            3 | 4 => {
                let size = le16(b, 8);
                if size > MAX_PDO {
                    Body::InvalidSize
                } else if b.len() < 10 + usize::from(size) {
                    Body::Short("powerlink_pdo")
                } else {
                    Body::Poll {
                        nmt_state: (kind == 4).then_some(b[3]),
                        flags1: b[4],
                        flags2: b[5],
                        version: b[6],
                        size,
                    }
                }
            }
            5 if b.len() < 9 => Body::Short("soa"),
            5 => Body::Soa {
                nmt_state: b[3],
                flags: b[4],
                service: b[6],
                target: b[7],
                version: b[8],
            },
            6 if b.len() < 4 => Body::Short("asnd"),
            6 => Body::Asnd(b[3]),
            _ => Body::Unknown,
        };
        Some(Self {
            kind,
            reserved: first & 0x80 != 0,
            destination,
            source,
            body,
        })
    }

    fn fields(
        &self,
        mut emit: impl FnMut(&'static str, u64, Range<usize>) -> Result<()>,
    ) -> Result<()> {
        match self.body {
            Body::Soc {
                flags,
                seconds,
                nanoseconds_word,
                relative_us,
            } => {
                emit("flags1", flags.into(), 4..5)?;
                // Optional NETTIME and relative time slots. The nanoseconds
                // word includes the sign of the whole NETTIME (§6.1.6.7).
                emit("net_time_seconds", seconds.into(), 6..10)?;
                emit("net_time_nanoseconds_word", nanoseconds_word.into(), 10..14)?;
                emit("relative_time_us", relative_us, 14..22)?;
            }
            Body::Poll {
                nmt_state,
                flags1,
                flags2,
                version,
                size,
            } => {
                if let Some(state) = nmt_state {
                    emit("nmt_state", state.into(), 3..4)?;
                }
                emit("flags1", flags1.into(), 4..5)?;
                emit("flags2", flags2.into(), 5..6)?;
                emit("pdo_version", version.into(), 6..7)?;
                emit("pdo_size", size.into(), 8..10)?;
            }
            Body::Soa {
                nmt_state,
                flags,
                service,
                target,
                version,
            } => {
                emit("nmt_state", nmt_state.into(), 3..4)?;
                emit("flags1", flags.into(), 4..5)?;
                emit("requested_service_id", service.into(), 6..7)?;
                emit("requested_service_target", target.into(), 7..8)?;
                emit("epl_version", version.into(), 8..9)?;
            }
            Body::Asnd(service) => emit("service_id", service.into(), 3..4)?,
            Body::Unknown | Body::Short(_) | Body::InvalidSize => {}
        }
        Ok(())
    }
}

pub(super) fn frame(b: &[u8]) -> Result<Frame> {
    let m = Message::read(b).ok_or_else(|| crate::framing::shortfall("powerlink", 3))?;
    // Keep the entire link observation. Depth needs the evidence for a
    // truncated body and any bytes outside the declared PDO extent.
    let mut frame = Frame::new(b.len())
        .num("message_type", m.kind, 0, 1)
        .num("destination", m.destination, 1, 2)
        .num("source", m.source, 2, 3);
    if m.reserved {
        frame.issues.push("powerlink_reserved_type_bit");
    }
    match m.body {
        Body::Unknown if m.kind != 7 => {
            return Err(bad("powerlink", "message type outside subset"))
        }
        Body::Unknown => frame.issues.push("powerlink_message_type_unknown"),
        Body::Short(_) => frame.issues.push("powerlink_body_truncated"),
        Body::InvalidSize => frame.issues.push("powerlink_pdo_size_out_of_range"),
        _ => {
            frame.support = "implemented-partial";
            m.fields(|name, value, range| {
                n(&mut frame, name, value, range.start, range.end);
                Ok(())
            })?;
        }
    }
    Ok(frame)
}

pub(super) fn depth(bytes: &EvidenceBytes, limits: &Limits) -> Result<Report> {
    let b = bytes.data();
    let m = Message::read(b).ok_or_else(|| truncated(b, "powerlink_header"))?;
    let mut r = Report::new("powerlink", bytes, limits)?;
    r.u("message_type", m.kind.into(), 0..1)?;
    r.u("destination_node", m.destination.into(), 1..2)?;
    r.u("source_node", m.source.into(), 2..3)?;
    m.fields(|name, value, range| r.u(name, value, range))?;
    if m.reserved {
        r.note(Status::Rejected, "powerlink_reserved_type_bit", 0, 1)?;
    }
    match m.body {
        Body::Short(field) => return Err(truncated(b, field)),
        Body::InvalidSize => {
            return Err(crate::depth::model::bad(
                "powerlink_pdo_size",
                8,
                "size exceeds isochronous maximum",
            ))
        }
        Body::Unknown => {
            r.note(
                Status::Unsupported,
                "powerlink_message_type_unknown",
                0,
                b.len(),
            )?;
        }
        Body::Soc { .. } => {
            if m.destination != 255 {
                r.note(Status::Ambiguous, "soc_not_broadcast", 1, 2)?;
            }
            r.note(
                Status::Unsupported,
                "soc_time_support_and_synchronization_unknown",
                6,
                22,
            )?;
        }
        Body::Poll { size, .. } => {
            let end = 10 + usize::from(size);
            r.add(
                "pdo_bytes",
                crate::depth::model::hex(&b[10..end]),
                10..end,
                "powerlink_process_data_requires_mapping",
            )?;
            if size != 0 {
                r.note(
                    Status::Unsupported,
                    "powerlink_process_data_requires_mapping",
                    10,
                    end,
                )?;
            }
            if end < b.len() {
                r.note(
                    Status::Unsupported,
                    "powerlink_trailing_ethernet_bytes",
                    end,
                    b.len(),
                )?;
            }
        }
        Body::Soa { .. } => {}
        Body::Asnd(_) => r.note(Status::Unsupported, "asnd_service_semantics", 4, b.len())?,
    }
    Ok(r)
}
