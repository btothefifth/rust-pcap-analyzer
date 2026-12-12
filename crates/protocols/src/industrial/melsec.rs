//! Binary SLMP 3E requests and responses. A normal response has no command.
use super::*;
use crate::framing::service::take;

pub fn melsec(b: &[u8]) -> Result<Frame> {
    admit(b)?;
    need(b, 9, "melsec_3e")?;
    if b[..2] != [0x50, 0] && b[..2] != [0xd0, 0] {
        return Err(bad("melsec_3e", "only binary 3E supported"));
    }
    let n = 9 + usize::from(le16(b, 7));
    let request = b[0] == 0x50;
    if n < if request { 15 } else { 11 } {
        return Err(bad("melsec_length", "length below fixed header"));
    }
    need(b, n, "melsec_body")?;
    let d = Frame::new(n)
        .num("network", b[2], 2, 3)
        .num("station_number", b[3], 3, 4)
        .num("module_io_number", le16(b, 4), 4, 6)
        // Preserve the original v2 field for the multidrop station.
        .num("station", b[6], 6, 7)
        .num("multidrop_station", b[6], 6, 7)
        .num("data_length", le16(b, 7), 7, 9);
    if !request {
        return response(d, &b[..n]);
    }
    let cmd = le16(b, 11);
    let sub = le16(b, 13);
    let d = d
        .num("monitoring_timer", le16(b, 9), 9, 11)
        .num("command", cmd, 11, 13)
        .num("subcommand", sub, 13, 15);
    let body = &b[15..n];
    match (cmd, sub) {
        (0x0401 | 0x1401, 0..=3) if body.is_empty() => {
            Ok(opaque(d, "melsec_batch_request_body_missing", body, 15))
        }
        (0x0401 | 0x1401, 0..=3) => batch(d, body, sub, cmd == 0x1401),
        (0x0403 | 0x1402, 0 | 2) => random_words(d, body, sub, cmd == 0x1402),
        (0x1402, 1 | 3) => random_bits(d, body, sub),
        _ => Ok(opaque(d, "melsec_command_body_opaque", body, 15)),
    }
}

fn response(d: Frame, b: &[u8]) -> Result<Frame> {
    let code = le16(b, 9);
    let d = d.num("end_code", code, 9, 11);
    if code == 0 {
        return Ok(opaque(
            d,
            "melsec_response_requires_request_context",
            &b[11..],
            11,
        ));
    }
    // The error's station may differ from the destination in the header.
    take(b, 11, 9)?;
    let d = partial(
        d.num("error_network", b[11], 11, 12)
            .num("error_station_number", b[12], 12, 13)
            .num("error_module_io_number", le16(b, 13), 13, 15)
            .num("error_multidrop_station", b[15], 15, 16)
            .num("command", le16(b, 16), 16, 18)
            .num("subcommand", le16(b, 18), 18, 20),
    );
    if b.len() == 20 {
        return Ok(d);
    }
    Ok(opaque(d, "melsec_error_extension_opaque", &b[20..], 20))
}

fn device_width(sub: u16) -> usize {
    if sub < 2 {
        4
    } else {
        6
    }
}

fn device(d: Frame, b: &[u8], at: usize, sub: u16) -> Frame {
    if sub < 2 {
        let head = u32::from_le_bytes([b[0], b[1], b[2], 0]);
        d.num("device_number", head, at, at + 3)
            .num("device_code", b[3], at + 3, at + 4)
    } else {
        d.num("device_number", le32(b, 0), at, at + 4).num(
            "device_code",
            le16(b, 4),
            at + 4,
            at + 6,
        )
    }
}

fn batch(d: Frame, b: &[u8], sub: u16, write: bool) -> Result<Frame> {
    let width = device_width(sub);
    take(b, 0, width + 2)?;
    let bits = sub & 1 != 0;
    let count = le16(b, width);
    let max = if bits { 7168 } else { 960 };
    if !(1..=max).contains(&count) {
        return Err(bad(
            "melsec_device_points",
            "point count outside binary batch profile",
        ));
    }
    let d = partial(
        device(d, b, 15, sub)
            .text("access_unit", if bits { "bit" } else { "word" }, 13, 15)
            .num("device_points", count, 15 + width, 17 + width),
    );
    let data = &b[width + 2..];
    let count = usize::from(count);
    if !write {
        exact(data, 0, "melsec_batch_read")?;
    } else if bits {
        exact(data, count.div_ceil(2), "melsec_bit_count")?;
        // First point in the upper nibble. An odd final point leaves zero padding.
        if data.iter().any(|&v| v & !0x11 != 0) || (count % 2 != 0 && data[count / 2] & 15 != 0) {
            return Err(bad("melsec_bit_data", "invalid bit point or padding"));
        }
    } else {
        exact(data, count * 2, "melsec_word_count")?;
    }
    Ok(hashed(d, "write_data_sha256", data, 17 + width))
}

fn random_words(mut d: Frame, b: &[u8], sub: u16, write: bool) -> Result<Frame> {
    take(b, 0, 2)?;
    let words = usize::from(b[0]);
    let doubles = usize::from(b[1]);
    // SLMP §5.2 sets different capacity formulas for read and write.
    let within_limit = if write {
        words * 12 + doubles * 14 <= if sub == 0 { 1920 } else { 960 }
    } else {
        words + doubles <= if sub == 0 { 192 } else { 96 }
    };
    if words + doubles == 0 || !within_limit {
        return Err(bad(
            "melsec_random_points",
            "invalid random access point counts",
        ));
    }
    let width = device_width(sub);
    let word_bytes = words * (width + if write { 2 } else { 0 });
    let double_bytes = doubles * (width + if write { 4 } else { 0 });
    exact(&b[2..], word_bytes + double_bytes, "melsec_random_data")?;
    d = d
        .num("word_points", b[0], 15, 16)
        .num("double_word_points", b[1], 16, 17);
    if words + doubles == 1 {
        d = device(d, &b[2..], 17, sub);
        d = hashed(d, "write_data_sha256", &b[2 + width..], 17 + width);
    } else {
        d = hashed(d, "word_items_sha256", &b[2..2 + word_bytes], 17);
        d = hashed(
            d,
            "double_word_items_sha256",
            &b[2 + word_bytes..],
            17 + word_bytes,
        );
    }
    Ok(partial(d))
}

fn random_bits(mut d: Frame, b: &[u8], sub: u16) -> Result<Frame> {
    take(b, 0, 1)?;
    let points = b[0];
    let max = if sub == 1 { 188 } else { 94 };
    if !(1..=max).contains(&points) {
        return Err(bad("melsec_random_bits", "invalid bit access point count"));
    }
    let width = device_width(sub);
    let stride = width + if sub == 1 { 1 } else { 2 };
    exact(&b[1..], usize::from(points) * stride, "melsec_random_data")?;
    for item in b[1..].chunks_exact(stride) {
        if item[width] > 1 || (sub == 3 && item[width + 1] != 0) {
            return Err(bad("melsec_set_reset", "invalid bit set/reset value"));
        }
    }
    d = d.num("bit_points", points, 15, 16);
    if points == 1 {
        d = device(d, &b[1..], 16, sub);
        d = hashed(d, "write_data_sha256", &b[1 + width..], 16 + width);
    } else {
        d = hashed(d, "bit_items_sha256", &b[1..], 16);
    }
    Ok(partial(d))
}
