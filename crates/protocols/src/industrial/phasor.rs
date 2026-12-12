//! IEEE C37.118 common headers and fixed-layout configuration frames.
use super::{hashed, opaque, partial};
use crate::framing::{item::Item, service::add, *};
use crate::{ProbeResult, ProbeStrength};
use pcap_evidence_core::{json::Json, sha256, Error, ErrorCode, Result};

const MAX_PMUS: usize = 64;

fn frame_length(b: &[u8]) -> Result<usize> {
    admit(b)?;
    need(b, 16, "c37118")?;
    let version = b[1] & 15;
    if b[0] != 0xaa || b[1] & 0x80 != 0 || version == 0 {
        return Err(bad("c37118", "sync/version outside subset"));
    }
    let n = usize::from(be16(b, 2));
    if n < 16 {
        return Err(bad("c37118_length", "length below header and CRC"));
    }
    Ok(n)
}

fn verify(b: &[u8], n: usize) -> Result<()> {
    need(b, n, "c37118_frame")?;
    let end = n - 2;
    if crc16(&b[..end], 0x1021, 0xffff, false, 0) != be16(b, end) {
        return Err(Error::new(
            ErrorCode::Checksum,
            end as u64,
            "c37118_crc",
            "CRC mismatch",
        ));
    }
    Ok(())
}

/// Select a complete CRC-checked frame or a configuration whose table
/// continues beyond the probe. Decoding still requires the whole frame.
pub fn phasor_probe(b: &[u8]) -> ProbeResult {
    if b.first() != Some(&0xaa) {
        return ProbeResult::NoMatch;
    }
    if b.len() < 16 {
        return ProbeResult::NeedMore { minimum_total: 16 };
    }
    let Ok(n) = frame_length(b) else {
        return ProbeResult::NoMatch;
    };
    let (examined_bytes, reason) = if n <= b.len() {
        if verify(b, n).is_err() {
            return ProbeResult::NoMatch;
        }
        (n, "c37118_frame_crc")
    } else if config_prefix(b, n) {
        (b.len(), "c37118_configuration_prefix")
    } else {
        return ProbeResult::NeedMore { minimum_total: n };
    };
    ProbeResult::Match {
        protocol: "c37118",
        strength: ProbeStrength::HeaderStructure,
        examined_bytes,
        reason,
    }
}

fn config_prefix(b: &[u8], n: usize) -> bool {
    if b.len() < 46 || !matches!(b[1], 0x21 | 0x22 | 0x31 | 0x32) || be32(b, 14) & 0x00ff_ffff == 0
    {
        return false;
    }
    let count = usize::from(be16(b, 18));
    if !(1..=MAX_PMUS).contains(&count) {
        return false;
    }
    let mut at = 20;
    for remaining in (0..count).rev() {
        let Some(layout) = layout(b, at) else {
            return true;
        };
        at = layout.end;
        // The data-rate word and CRC follow the last device. Each remaining
        // unit needs 30 fixed octets plus a multiple of 20 for the channels.
        let min = at + 30 * remaining + 4;
        if min > n || (n - min) % 20 != 0 {
            return false;
        }
    }
    at + 4 == n
}

pub fn phasor(b: &[u8]) -> Result<Frame> {
    let n = frame_length(b)?;
    verify(b, n)?;
    let version = b[1] & 15;
    let end = n - 2;
    let kind = b[1] >> 4;
    let frac = be32(b, 10);
    let frame = Frame::new(n)
        .num("frame_type", kind, 1, 2)
        .num("version", version, 1, 2)
        .num("frame_size", n as u64, 2, 4)
        .num("id_code", be16(b, 4), 4, 6)
        .num("seconds", be32(b, 6), 6, 10)
        .num("fraction_word", frac, 10, 14)
        .num("fraction_count", frac & 0x00ff_ffff, 11, 14)
        .num("leap_second_direction", (b[10] >> 6) & 1, 10, 11)
        .num("leap_second_occurred", (b[10] >> 5) & 1, 10, 11)
        .num("leap_second_pending", (b[10] >> 4) & 1, 10, 11)
        .num("time_quality_code", b[10] & 15, 10, 11)
        .num("check_word", be16(b, end), end, n);
    let body = &b[14..end];
    if version > 2 {
        return Ok(opaque(frame, "unsupported_c37118_version", body, 14));
    }
    let name = match kind {
        0 => "data",
        1 => "header",
        2 => "cfg1",
        3 => "cfg2",
        4 => "command",
        5 if version == 2 => "cfg3",
        _ => return Ok(opaque(frame, "unsupported_c37118_type", body, 14)),
    };
    let frame = frame.text("frame_kind", name, 1, 2);
    match kind {
        0 => Ok(opaque(
            frame,
            "data_requires_matching_configuration",
            body,
            14,
        )),
        1 => Ok(partial(hashed(
            frame.num("header_length", body.len() as u64, 14, end),
            "header_sha256",
            body,
            14,
        ))),
        2 | 3 => Ok(configuration(&b[..end], frame)),
        4 if body.len() >= 2 => {
            let frame = partial(frame.num("command_word", be16(b, 14), 14, 16));
            Ok(if body.len() > 2 {
                opaque(frame, "extended_command_opaque", &body[2..], 16)
            } else {
                frame
            })
        }
        4 => Ok(opaque(frame, "command_missing_word", body, 14)),
        _ => Ok(opaque(frame, "configuration_three_opaque", body, 14)),
    }
}

// A bad internal count does not invalidate the outer length or its CRC.
// Do not commit a partial set of PMUs or interpret a truncated block as data rate.
fn configuration(b: &[u8], mut frame: Frame) -> Frame {
    let incomplete = |f| opaque(f, "invalid_configuration_extent", &b[14..], 14);
    if b.len() < 22 {
        return incomplete(frame);
    }
    let count = usize::from(be16(b, 18));
    if count == 0 {
        return incomplete(frame);
    }
    if count > MAX_PMUS {
        return opaque(frame, "configuration_pmu_limit", &b[14..], 14);
    }
    let rate_at = b.len() - 2;
    let mut cursor = 20;
    let mut units = Vec::with_capacity(count);
    for _ in 0..count {
        let Some((record, end)) = pmu(&b[..rate_at], cursor) else {
            return incomplete(frame);
        };
        units.push(record);
        cursor = end;
    }
    if cursor != rate_at {
        return incomplete(frame);
    }
    let time_base = be32(b, 14) & 0x00ff_ffff;
    let rate = be16(b, rate_at) as i16;
    if time_base == 0 {
        frame.issues.push("invalid_time_base")
    }
    if rate == 0 {
        frame.issues.push("invalid_data_rate")
    }
    frame = frame
        .num("time_base", time_base, 15, 18)
        .num("pmu_count", count as u64, 18, 20)
        .text("data_rate", rate.to_string(), rate_at, b.len());
    add(&mut frame, "phasor_units", Json::array(units), 20, rate_at);
    partial(frame)
}

struct Layout {
    units: usize,
    freq: usize,
    end: usize,
}

fn layout(b: &[u8], at: usize) -> Option<Layout> {
    let header = b.get(at..at + 26)?;
    let word = |pos| usize::from(be16(header, pos));
    let (ph, an, dg) = (word(20), word(22), word(24));
    // Counts are u16. Each digital word has 16 labels but one mask pair.
    let names = at + 26;
    let units = names + 16 * (ph + an + 16 * dg);
    let freq = units + 4 * (ph + an + dg);
    Some(Layout {
        units,
        freq,
        end: freq + 4,
    })
}

fn pmu(b: &[u8], at: usize) -> Option<(Json, usize)> {
    let Layout { units, freq, end } = layout(b, at)?;
    let names = at + 26;
    let header = &b[at..names];
    if end > b.len() {
        return None;
    }
    let mut item = Item::default();
    item.add(
        "station_sha256",
        sha256::hex(&sha256::digest(&header[..16])),
        at..at + 16,
    );
    for (name, pos) in [
        ("id_code", 16),
        ("format", 18),
        ("phasor_count", 20),
        ("analog_count", 22),
        ("digital_word_count", 24),
    ] {
        item.add(name, be16(header, pos), at + pos..at + pos + 2);
    }
    for (name, mask) in [
        ("polar", 1),
        ("phasors_float", 2),
        ("analog_float", 4),
        ("frequency_float", 8),
    ] {
        item.add(name, header[19] & mask != 0, at + 19..at + 20);
    }
    if names < units {
        item.add(
            "channel_names_sha256",
            sha256::hex(&sha256::digest(&b[names..units])),
            names..units,
        );
        item.add(
            "channel_units_sha256",
            sha256::hex(&sha256::digest(&b[units..freq])),
            units..freq,
        );
    }
    item.add(
        "nominal_frequency_hz",
        if b[freq + 1] & 1 != 0 { 50u16 } else { 60u16 },
        freq + 1..freq + 2,
    );
    item.add(
        "configuration_change_count",
        be16(b, freq + 2),
        freq + 2..end,
    );
    Some((item.finish(at..end, crate::claims::PROCESS_STATE), end))
}
