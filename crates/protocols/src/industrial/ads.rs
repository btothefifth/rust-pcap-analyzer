//! Beckhoff ADS commands inside a single AMS/TCP frame.
use super::*;
use crate::framing::service::take;

pub fn ads(b: &[u8]) -> Result<Frame> {
    admit(b)?;
    need(b, 6, "ams_tcp")?;
    if le16(b, 0) != 0 {
        return Err(bad("ams_tcp", "reserved field nonzero"));
    }
    let len = usize::try_from(le32(b, 2)).map_err(|_| overflow("ams_length"))?;
    if len < 32 {
        return Err(bad("ams_length", "length below AMS header"));
    }
    let n = len.checked_add(6).ok_or_else(|| overflow("ams_length"))?;
    need(b, n, "ams_body")?;
    let data = &b[38..n];
    if usize::try_from(le32(b, 26)).ok() != Some(data.len()) {
        return Err(bad("ams_data_length", "payload length disagrees"));
    }
    let command = le16(b, 22);
    if !(1..=9).contains(&command) {
        return Err(bad("ams_command", "command outside subset"));
    }
    let flags = le16(b, 24);
    let error = le32(b, 30);
    let d = Frame::new(n)
        .num("ams_length", le32(b, 2), 2, 6)
        .text("target_net_id", net_id(&b[6..12]), 6, 12)
        .num("target_port", le16(b, 12), 12, 14)
        .text("source_net_id", net_id(&b[14..20]), 14, 20)
        .num("source_port", le16(b, 20), 20, 22)
        .num("command", command, 22, 24)
        .num("state_flags", flags, 24, 26)
        .num("data_length", le32(b, 26), 26, 30)
        .num("error_code", error, 30, 34)
        .num("invoke_id", le32(b, 34), 34, 38);
    // Only the ordinary TCP ADS request/response pair has this grammar.
    if !matches!(flags, 4 | 5) {
        return Ok(opaque(
            d,
            "ams_state_flags_outside_ads_tcp_subset",
            data,
            38,
        ));
    }
    let d = d.num("response", flags & 1, 24, 26);
    if error != 0 {
        return Ok(opaque(d, "ams_error_body_opaque", data, 38));
    }
    if flags == 5 {
        response(d, command, data)
    } else {
        request(d, command, data)
    }
}

// A six-component logical address, independent of the IP endpoints.
fn net_id(bytes: &[u8]) -> String {
    format!(
        "{}.{}.{}.{}.{}.{}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

fn request(mut d: Frame, command: u16, data: &[u8]) -> Result<Frame> {
    if matches!(command, 2 | 3 | 6 | 9) {
        take(data, 0, 12)?;
        d = d
            .num("index_group", le32(data, 0), 38, 42)
            .num("index_offset", le32(data, 4), 42, 46);
    }
    match command {
        1 | 4 => exact(data, 0, "ads_empty_request")?,
        2 => {
            exact(data, 12, "ads_read")?;
            d = d.num("read_length", le32(data, 8), 46, 50);
        }
        3 => d = write_data(d, data, 8)?,
        5 => {
            take(data, 0, 8)?;
            d = d.num("ads_state", le16(data, 0), 38, 40).num(
                "device_state",
                le16(data, 2),
                40,
                42,
            );
            d = write_data(d, data, 4)?;
        }
        6 => {
            exact(data, 40, "ads_add_notification")?;
            if data[24..].iter().any(|&x| x != 0) {
                return Err(bad("ads_notification_reserved", "nonzero reserved bytes"));
            }
            d = d
                .num("sample_length", le32(data, 8), 46, 50)
                .num("transmission_mode", le32(data, 12), 50, 54)
                .num("max_delay", le32(data, 16), 54, 58)
                .num("cycle_time", le32(data, 20), 58, 62);
        }
        7 => {
            exact(data, 4, "ads_delete_notification")?;
            d = d.num("notification_handle", le32(data, 0), 38, 42);
        }
        8 => return notification(d, data),
        9 => {
            d = d.num("read_length", le32(data, 8), 46, 50);
            d = write_data(d, data, 12)?;
        }
        _ => return Err(bad("ams_command", "command outside subset")),
    }
    Ok(partial(d))
}

fn write_data(d: Frame, data: &[u8], at: usize) -> Result<Frame> {
    take(data, at, 4)?;
    let length = le32(data, at);
    let bytes = &data[at + 4..];
    if usize::try_from(length).ok() != Some(bytes.len()) {
        return Err(bad("ads_write_length", "write size disagrees with data"));
    }
    let d = d.num("write_length", length, 38 + at, 42 + at);
    Ok(hashed(d, "write_data_sha256", bytes, 42 + at))
}

fn response(d: Frame, command: u16, data: &[u8]) -> Result<Frame> {
    if command == 8 {
        return Ok(opaque(d, "ads_notification_response_unsupported", data, 38));
    }
    take(data, 0, 4)?;
    let result = le32(data, 0);
    let mut d = partial(d.num("result", result, 38, 42));
    if result != 0 {
        return Ok(opaque(d, "ads_error_result_data_opaque", &data[4..], 42));
    }
    match command {
        1 => {
            exact(data, 24, "ads_device_info")?;
            d = d
                .num("version_major", data[4], 42, 43)
                .num("version_minor", data[5], 43, 44)
                .num("version_build", le16(data, 6), 44, 46);
            d = hashed(d, "device_name_sha256", &data[8..], 46);
        }
        2 | 9 => {
            take(data, 4, 4)?;
            let length = le32(data, 4);
            if usize::try_from(length).ok() != Some(data.len() - 8) {
                return Err(bad("ads_read_length", "returned size disagrees with data"));
            }
            d = d.num("returned_length", length, 42, 46);
            d = hashed(d, "read_data_sha256", &data[8..], 46);
        }
        3 | 5 | 7 => exact(data, 4, "ads_result")?,
        4 => {
            exact(data, 8, "ads_read_state")?;
            d = d.num("ads_state", le16(data, 4), 42, 44).num(
                "device_state",
                le16(data, 6),
                44,
                46,
            );
        }
        6 => {
            exact(data, 8, "ads_notification_handle")?;
            d = d.num("notification_handle", le32(data, 4), 42, 46);
        }
        _ => return Err(bad("ams_command", "command outside subset")),
    }
    Ok(d)
}

fn notification(mut d: Frame, data: &[u8]) -> Result<Frame> {
    take(data, 0, 8)?;
    let length = le32(data, 0);
    let stamps = le32(data, 4);
    d = d
        .num("notification_length", length, 38, 42)
        .num("stamp_count", stamps, 42, 46);
    // Scope this layout to a length covering the bytes after the length itself.
    if usize::try_from(length).ok() != Some(data.len() - 4) {
        return Err(bad(
            "ads_notification_length",
            "stream size disagrees with data",
        ));
    }
    // Counts never drive allocations. Each iteration consumes at least one
    // header inside the bounded AMS payload, or stops with a framing error.
    let mut at = 8;
    for _ in 0..stamps {
        let stamp = take(data, at, 12)?;
        let samples = le32(stamp, 8);
        if stamps == 1 {
            let ticks = u64::from(le32(stamp, 0)) | (u64::from(le32(stamp, 4)) << 32);
            d = d
                .num("timestamp_filetime", ticks, 46, 54)
                .num("sample_count", samples, 54, 58);
        }
        at += 12;
        for _ in 0..samples {
            let sample = take(data, at, 8)?;
            let size = le32(sample, 4);
            at += 8;
            let size_usize = usize::try_from(size).map_err(|_| overflow("ads_sample_size"))?;
            if size_usize > data.len() - at {
                return Err(bad("ads_sample_size", "sample exceeds notification"));
            }
            if stamps == 1 && samples == 1 {
                d = d.num("notification_handle", le32(sample, 0), 58, 62).num(
                    "sample_length",
                    size,
                    62,
                    66,
                );
                d = hashed(d, "sample_data_sha256", &data[at..at + size_usize], 38 + at);
            }
            at += size_usize;
        }
    }
    exact(data, at, "ads_notification_trailing_data")?;
    if stamps > 1 || (stamps == 1 && le32(data, 16) > 1) {
        d = opaque(d, "ads_repeated_notifications_hash_only", &data[8..], 46);
    }
    Ok(partial(d))
}
