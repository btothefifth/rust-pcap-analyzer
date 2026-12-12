//! Legacy BACnet MS/TP on LINKTYPE_BACNET_MS_TP. ASHRAE 135-2020
//! clauses 9.3 and 9.6 specify the layout and CRCs. Only data types 5 and
//! 6 can enter the NPDU reader. CRC octets and padding stay outside it.
use super::{
    depth::{self, Apdu},
    service::Item,
};
use crate::{
    depth::model::{bad, need, Note, Status},
    framing::{admit, be16, crc16, le16},
    report::digest,
};
use pcap_evidence_core::{Error, ErrorCode, Result};

pub(super) struct Message {
    pub fields: Vec<Item>,
    pub notes: Vec<Note>,
    pub apdu: Option<Apdu>,
}

fn header_crc(b: &[u8]) -> u8 {
    let mut c = 0xffu8;
    for &v in b {
        c ^= v;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0x81 } else { c >> 1 };
        }
    }
    c ^ 0xff
}

const TYPES: [&str; 8] = [
    "token",
    "poll-for-master",
    "reply-to-poll-for-master",
    "test-request",
    "test-response",
    "data-expecting-reply",
    "data-not-expecting-reply",
    "reply-postponed",
];

// Once both CRCs check out, a short inner header cannot continue into the
// data CRC, the optional pad, or a subsequent packet.
fn inside_unit(mut error: Error) -> Error {
    if error.code == ErrorCode::Truncated {
        error.code = ErrorCode::ProtocolFraming;
    }
    error
}

pub(super) fn read(b: &[u8]) -> Result<Message> {
    admit(b)?;
    need(b, 8, "mstp_header")?;
    if b[..2] != [0x55, 0xff] {
        return Err(bad("mstp", 0, "bad preamble"));
    }
    let kind = b[2];
    let Some(&name) = TYPES.get(usize::from(kind)) else {
        return Err(Error::new(
            ErrorCode::UnsupportedTransport,
            2,
            "mstp_type",
            "frame type outside legacy BACnet MS/TP subset",
        ));
    };
    if header_crc(&b[2..7]) != b[7] {
        return Err(Error::new(
            ErrorCode::Checksum,
            7,
            "mstp_header_crc",
            "CRC mismatch",
        ));
    }
    if b[4] == 255 {
        return Err(bad("mstp_source", 4, "broadcast source"));
    }
    let len = be16(b, 5);
    if len > 501 {
        return Err(bad("mstp_length", 5, "legacy payload exceeds 501"));
    }
    if len != 0 && matches!(kind, 0..=2 | 7) {
        return Err(bad("mstp_length", 5, "control frame cannot carry data"));
    }
    let end = 8 + usize::from(len);
    let trailer = end + if len == 0 { 0 } else { 2 };
    need(b, trailer, "mstp_data")?;
    if len != 0 && crc16(&b[8..end], 0x8408, 0xffff, true, 0xffff) != le16(b, end) {
        return Err(Error::new(
            ErrorCode::Checksum,
            end as u64,
            "mstp_data_crc",
            "CRC mismatch",
        ));
    }
    if !matches!(&b[trailer..], [] | [0xff]) {
        return Err(bad(
            "mstp_padding",
            trailer,
            "expected at most one FF pad octet",
        ));
    }

    let mut message = Message {
        fields: vec![
            Item::unsigned("frame_type", kind, 2..3),
            Item {
                name: "frame_type_name",
                value: name.into(),
                range: 2..3,
                basis: "bacnet_identifier",
            },
            Item::unsigned("destination", b[3], 3..4),
            Item::unsigned("source", b[4], 4..5),
            Item::unsigned("data_length", len, 5..7),
            Item::unsigned("header_crc", b[7], 7..8),
        ],
        notes: Vec::new(),
        apdu: None,
    };
    if len != 0 {
        message
            .fields
            .push(Item::unsigned("data_crc", le16(b, end), end..trailer));
    }
    if trailer < b.len() {
        message
            .fields
            .push(Item::unsigned("padding", b[trailer], trailer..b.len()));
    }
    match kind {
        3 | 4 if len != 0 => message.notes.push(Note {
            status: Status::Unsupported,
            code: "mstp_test_payload_opaque",
            range: 8..end,
        }),
        5 | 6 if len == 0 => message.notes.push(Note {
            status: Status::Incomplete,
            code: "mstp_data_without_npdu",
            range: 5..7,
        }),
        5 | 6 => message.network(&b[..end]).map_err(inside_unit)?,
        _ => {}
    }
    Ok(message)
}

impl Message {
    fn network(&mut self, b: &[u8]) -> Result<()> {
        let net = depth::network(b, 8)?;
        self.apdu = depth::application_from_npdu(b, &net, None)?;
        self.fields.push(Item::unsigned("npdu_version", b[8], 8..9));
        self.fields
            .push(Item::unsigned("npdu_control", net.control, 9..10));
        // Clause 9.7.2 relates the link frame type and the NPDU's DER bit.
        // Preserve both observed values when they disagree.
        if (b[2] == 5) != (net.control & 4 != 0) {
            self.notes.push(Note {
                status: Status::Ambiguous,
                code: "mstp_npdu_reply_expectation_mismatch",
                range: 2..10,
            });
        }
        for (address, number, length, hash) in [
            (
                &net.destination,
                "destination_network",
                "destination_address_length",
                "destination_address_sha256",
            ),
            (
                &net.source,
                "source_network",
                "source_address_length",
                "source_address_sha256",
            ),
        ] {
            if let Some(range) = address {
                let start = range.start;
                self.fields
                    .push(Item::unsigned(number, be16(b, start), start..start + 2));
                self.fields
                    .push(Item::unsigned(length, b[start + 2], start + 2..start + 3));
                let bytes = start + 3..range.end;
                if !bytes.is_empty() {
                    self.fields.push(Item {
                        name: hash,
                        value: digest(&b[bytes.clone()]),
                        range: bytes,
                        basis: "sha256",
                    });
                }
            }
        }
        let at = net.payload;
        if net.destination.is_some() {
            self.fields
                .push(Item::unsigned("hop_count", b[at - 1], at - 1..at));
        }
        if net.network_message() {
            self.fields
                .push(Item::unsigned("network_message_type", b[at], at..at + 1));
            let mut start = at + 1;
            if b[at] >= 0x80 {
                self.fields.push(Item::unsigned(
                    "network_vendor_id",
                    be16(b, start),
                    start..start + 2,
                ));
                start += 2;
            }
            if start < b.len() {
                self.notes.push(Note {
                    status: Status::Unsupported,
                    code: "network_message_body_opaque",
                    range: start..b.len(),
                });
            }
        }
        Ok(())
    }
}
