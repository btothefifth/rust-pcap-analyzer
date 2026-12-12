//! Passive IEEE 1588 v2.0/v2.1 timing messages (clause 13, SDO ID zero).
//! The wire clock values do not establish clock selection or synchronization.
use crate::{
    framing::{admit, bad, be16, be32, need, over_bound, service::add, Frame, MAX_FRAME},
    json::Json,
    report::digest,
    ProbeInput, ProbeResult, ProbeTransport, Result,
};
use pcap_evidence_core::hex;

const MAX_TLVS: usize = 64;
const PREFIX: usize = 6;

struct Layout {
    name: &'static str,
    timestamp: &'static str,
    fixed: usize,
    length: usize,
}

// The first six octets give the profile, message layout and declared extent.
// Other profiles can repurpose the timestamp bytes as reserved fields.
fn layout(b: &[u8]) -> Result<Layout> {
    need(b, PREFIX, "ptp_header")?;
    if !matches!(b[1], 0x02 | 0x12) {
        return Err(bad("ptp_version", "expected PTP v2.0 or v2.1"));
    }
    if b[0] >> 4 != 0 || b[5] != 0 {
        return Err(bad("ptp_profile", "expected zero SDO identifier"));
    }
    let (name, timestamp, fixed) = match b[0] {
        0 => ("sync", "origin", 44),
        1 => ("delay_req", "origin", 44),
        2 => ("pdelay_req", "origin", 54),
        3 => ("pdelay_resp", "request_receipt", 54),
        8 => ("follow_up", "precise_origin", 44),
        9 => ("delay_resp", "receive", 54),
        10 => ("pdelay_resp_follow_up", "response_origin", 54),
        11 => ("announce", "origin", 64),
        _ => return Err(bad("ptp_message_type", "unsupported timing message")),
    };
    let length = usize::from(be16(b, 2));
    if length < fixed || length % 2 != 0 || length == fixed + 2 {
        return Err(bad("ptp_length", "invalid fixed body or TLV extent"));
    }
    Ok(Layout {
        name,
        timestamp,
        fixed,
        length,
    })
}

/// Require the fixed body on the matching UDP event or general port.
/// A prefix can end inside the optional TLVs. Only the decoder checks them.
pub fn probe(input: &ProbeInput<'_>) -> ProbeResult {
    let b = input.prefix;
    if input.transport != ProbeTransport::Udp
        || !matches!(input.destination_port, 319 | 320)
        || b.len() > MAX_FRAME
    {
        return ProbeResult::NoMatch;
    }
    if b.len() < PREFIX {
        return ProbeResult::NeedMore {
            minimum_total: PREFIX,
        };
    }
    let Ok(message) = layout(b) else {
        return ProbeResult::NoMatch;
    };
    let port = if b[0] < 8 { 319 } else { 320 };
    if input.destination_port != port || b.len() > message.length + 2 {
        return ProbeResult::NoMatch;
    }
    if b.len() < message.fixed {
        return ProbeResult::NeedMore {
            minimum_total: message.fixed,
        };
    }
    if be32(b, 40) >= 1_000_000_000 {
        return ProbeResult::NoMatch;
    }
    ProbeResult::structural("ptp", message.fixed)
}

fn tlvs(b: &[u8], mut at: usize) -> Result<Json> {
    let mut entries = vec![];
    while at < b.len() {
        if entries.len() == MAX_TLVS {
            return Err(over_bound("ptp_tlvs", MAX_TLVS));
        }
        let value_start = at + 4;
        if value_start > b.len() {
            return Err(bad("ptp_tlv", "incomplete TLV header"));
        }
        let length = be16(b, at + 2);
        let end = value_start + usize::from(length);
        if length % 2 != 0 || end > b.len() {
            return Err(bad("ptp_tlv", "odd or out-of-message TLV length"));
        }
        entries.push(Json::object([
            ("type", be16(b, at).into()),
            ("length", length.into()),
            ("start", Json::int(at)),
            ("value_start", Json::int(value_start)),
            ("end", Json::int(end)),
            ("value_sha256", digest(&b[value_start..end])),
        ]));
        at = end;
    }
    Ok(Json::Array(entries))
}

/// Check UDP boundaries independently of a probe which sees only a prefix.
/// IPv6 may include a two-octet checksum correction after messageLength.
pub fn decode_udp(bytes: &[u8], ipv6: bool) -> Result<Frame> {
    let frame = decode(bytes)?;
    if bytes.len() != frame.consumed && !(ipv6 && bytes.len() == frame.consumed + 2) {
        return Err(bad(
            "ptp_udp_length",
            "unexpected bytes beyond messageLength",
        ));
    }
    Ok(frame)
}

/// Consume exactly messageLength. Padding, if present, belongs to Ethernet.
pub fn decode(bytes: &[u8]) -> Result<Frame> {
    admit(bytes)?;
    let message = layout(bytes)?;
    need(bytes, message.length, "ptp_message")?;
    let b = &bytes[..message.length];
    let seconds = (u64::from(be16(b, 34)) << 32) | u64::from(be32(b, 36));
    let nanos = be32(b, 40);
    if nanos >= 1_000_000_000 {
        return Err(bad("ptp_timestamp", "nanoseconds must be below one second"));
    }
    // Keep all fractional bits. One unit of correction is 2^-16 nanoseconds.
    let correction = i64::from_be_bytes(b[8..16].try_into().expect("eight bytes"));
    let mut frame = Frame::new(message.length)
        .num("message_type", b[0], 0, 1)
        .text("message_name", message.name, 0, 1)
        .num("version", b[1] & 15, 1, 2)
        .num("minor_version", b[1] >> 4, 1, 2)
        .num("message_length", be16(b, 2), 2, 4)
        .num("domain_number", b[4], 4, 5)
        .num("flags", be16(b, 6), 6, 8)
        .text("source_clock_identity_hex", hex::encode(&b[20..28]), 20, 28)
        .num("source_port_number", be16(b, 28), 28, 30)
        .num("sequence_id", be16(b, 30), 30, 32)
        .num("control", b[32], 32, 33)
        .text("log_message_interval", (b[33] as i8).to_string(), 33, 34)
        .text("timestamp_kind", message.timestamp, 0, 1)
        .num("timestamp_seconds", seconds, 34, 40)
        .num("timestamp_nanoseconds", nanos, 40, 44);
    frame = match b[0] {
        // In Pdelay_Req the ten bytes at this position are reserved.
        3 | 9 | 10 => frame
            .text(
                "requesting_clock_identity_hex",
                hex::encode(&b[44..52]),
                44,
                52,
            )
            .num("requesting_port_number", be16(b, 52), 52, 54),
        11 => frame
            .text(
                "current_utc_offset",
                (be16(b, 44) as i16).to_string(),
                44,
                46,
            )
            .num("grandmaster_priority1", b[47], 47, 48)
            .num("grandmaster_clock_class", b[48], 48, 49)
            .num("grandmaster_clock_accuracy", b[49], 49, 50)
            .num(
                "grandmaster_offset_scaled_log_variance",
                be16(b, 50),
                50,
                52,
            )
            .num("grandmaster_priority2", b[52], 52, 53)
            .text("grandmaster_identity_hex", hex::encode(&b[53..61]), 53, 61)
            .num("steps_removed", be16(b, 61), 61, 63)
            .num("time_source", b[63], 63, 64),
        _ => frame,
    };
    if matches!(b[0], 0 | 3) {
        frame = frame.num("two_step", (b[6] >> 1) & 1, 6, 7);
    }
    frame = if correction == i64::MAX {
        frame.text("correction_status", "unrepresentable", 8, 16)
    } else {
        frame.text("correction_scaled_ns", correction.to_string(), 8, 16)
    };
    if message.length > message.fixed {
        add(
            &mut frame,
            "ptp_tlvs",
            tlvs(b, message.fixed)?,
            message.fixed,
            message.length,
        );
        frame.issues.push("ptp_tlv_values_opaque");
    }
    frame.support = "implemented-partial";
    Ok(frame)
}
