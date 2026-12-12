//! RTP v2 headers, RFC 8285 extension framing and compound RTCP (RFC 3550).
//! The registry entry is always `rtp`. Only the complete datagram decoder
//! can establish padding boundaries and publish structurally valid records.
mod control;

use crate::{
    framing::{admit, bad, be16, be32, need, over_bound, service::add, Frame, MAX_FRAME},
    json::Json,
    ErrorCode, ProbeInput, ProbeResult, ProbeStrength, ProbeTransport, Result,
};

const MAX_ELEMENTS: usize = 64;

// Reserve the multiplexed control range (RFC 5761 §4). A malformed
// control packet must never turn into an RTP marker plus payload type.
fn control_octet(octet: u8) -> bool {
    (192..=223).contains(&octet)
}

/// No UDP port is evidence of RTP. A probe prefix may end in the middle of
/// the payload, so its last byte cannot serve as the RTP padding count.
pub fn rtp_probe(input: &ProbeInput<'_>) -> ProbeResult {
    let b = input.prefix;
    if input.transport != ProbeTransport::Udp
        || b.first().is_none_or(|v| v >> 6 != 2)
        || b.len() > MAX_FRAME
    {
        return ProbeResult::NoMatch;
    }
    if b.len() < 2 {
        return ProbeResult::NeedMore { minimum_total: 2 };
    }
    let (extent, reason) = if control_octet(b[1]) {
        (control::probe(b), "rtcp_report_and_sdes_candidate")
    } else {
        (header_end(b), "rtp_v2_header_candidate")
    };
    match extent {
        Ok(examined_bytes) => ProbeResult::Match {
            protocol: "rtp",
            strength: ProbeStrength::HeaderStructure,
            examined_bytes,
            reason,
        },
        Err(e) if e.code == ErrorCode::Truncated && b.len() < MAX_FRAME => ProbeResult::NeedMore {
            minimum_total: b.len() + 1,
        },
        _ => ProbeResult::NoMatch,
    }
}

/// Only the caller holding a complete UDP payload can check the final padding octet.
pub fn rtp_datagram_probe(input: &ProbeInput<'_>) -> ProbeResult {
    let mut result = rtp_probe(input);
    if let ProbeResult::Match { examined_bytes, .. } = &mut result {
        let b = input.prefix;
        if !control_octet(b[1]) && b[0] & 0x20 != 0 {
            if padding(b, *examined_bytes).is_err() {
                return ProbeResult::NoMatch;
            }
            *examined_bytes = b.len();
        }
    }
    result
}

fn csrc_end(b: &[u8]) -> usize {
    12 + 4 * usize::from(b[0] & 0x0f)
}

fn header_end(b: &[u8]) -> Result<usize> {
    need(b, 12, "rtp")?;
    let mut end = csrc_end(b);
    need(b, end, "rtp_csrc")?;
    if b[0] & 0x10 != 0 {
        need(b, end + 4, "rtp_extension")?;
        end += 4 + 4 * usize::from(be16(b, end + 2));
        need(b, end, "rtp_extension")?;
    }
    Ok(end)
}

fn extension(d: &mut Frame, b: &[u8], start: usize, end: usize) -> Result<()> {
    let profile = be16(b, start);
    let two_byte = match profile {
        0xbede => false,
        0x1000..=0x100f => true,
        _ => {
            d.issues.push("rtp_extension_profile_opaque");
            return Ok(());
        }
    };
    let mut items = Vec::new();
    let mut p = start + 4;
    while p < end {
        let tag = b[p];
        if tag == 0 {
            p += 1;
            continue;
        }
        let (id, value_start, length) = if two_byte {
            if p + 2 > end {
                return Err(bad("rtp_extension_element", "missing two-byte length"));
            }
            (tag, p + 2, b[p + 1])
        } else {
            match tag >> 4 {
                0 => {
                    d.issues
                        .push("rtp_extension_zero_id_with_length_stops_parsing");
                    break;
                }
                15 => {
                    // RFC 8285 §4.2: ignore this length and stop at the reserved ID.
                    d.issues.push("rtp_extension_reserved_id_stops_parsing");
                    break;
                }
                id => (id, p + 1, (tag & 15) + 1),
            }
        };
        if items.len() == MAX_ELEMENTS {
            return Err(over_bound("rtp_extension_elements", MAX_ELEMENTS));
        }
        let next = value_start + usize::from(length);
        if next > end {
            return Err(bad(
                "rtp_extension_element",
                "element crosses extension boundary",
            ));
        }
        items.push(Json::object([
            ("id", id.into()),
            ("length", length.into()),
            ("start", Json::int(p)),
            ("value_start", Json::int(value_start)),
            ("end", Json::int(next)),
        ]));
        p = next;
    }
    add(d, "rtp_extension_elements", Json::Array(items), start, end);
    Ok(())
}

fn source(b: &[u8], p: usize) -> Json {
    Json::object([
        ("start", Json::int(p)),
        ("end", Json::int(p + 4)),
        ("source_id", be32(b, p).into()),
    ])
}

fn padding(b: &[u8], end: usize) -> Result<usize> {
    let padded = b[0] & 0x20 != 0;
    let padding = if padded {
        usize::from(b[b.len() - 1])
    } else {
        0
    };
    if (padded && padding == 0) || padding > b.len() - end {
        return Err(bad("rtp_padding", "invalid RTP padding"));
    }
    Ok(padding)
}

pub fn decode(b: &[u8]) -> Result<Frame> {
    admit(b)?;
    need(b, 2, "rtp")?;
    if b[0] >> 6 != 2 {
        return Err(bad("rtp_version", "not RTP v2"));
    }
    if control_octet(b[1]) {
        return control::decode(b);
    }
    let end = header_end(b)?;
    let padded = b[0] & 0x20 != 0;
    let padding = padding(b, end)?;
    let payload_end = b.len() - padding;
    let cc_end = csrc_end(b);
    let mut d = Frame::new(b.len())
        .num("version", 2u8, 0, 1)
        .text("packet_kind", "rtp", 0, 2)
        .num("padding", u8::from(padded), 0, 1)
        .num("extension", (b[0] >> 4) & 1, 0, 1)
        .num("csrc_count", b[0] & 15, 0, 1)
        .num("marker", b[1] >> 7, 1, 2)
        .num("payload_type", b[1] & 0x7f, 1, 2)
        .num("sequence", be16(b, 2), 2, 4)
        .num("rtp_timestamp", be32(b, 4), 4, 8)
        .num("ssrc", be32(b, 8), 8, 12)
        .num("header_length", end as u64, 0, end)
        .num(
            "payload_length",
            (payload_end - end) as u64,
            end,
            payload_end,
        );
    if padded {
        d = d.num("padding_length", padding as u64, b.len() - 1, b.len());
    }
    if cc_end > 12 {
        let sources = Json::array((12..cc_end).step_by(4).map(|p| source(b, p)));
        add(&mut d, "rtp_csrcs", sources, 12, cc_end);
    }
    if end > cc_end {
        d = d
            .num("extension_profile", be16(b, cc_end), cc_end, cc_end + 2)
            .num(
                "extension_length_words",
                be16(b, cc_end + 2),
                cc_end + 2,
                cc_end + 4,
            );
        extension(&mut d, b, cc_end, end)?;
    }
    d.support = "implemented-partial";
    d.issues
        .push("structural_rtp_candidate_not_authenticated_media");
    Ok(d)
}
