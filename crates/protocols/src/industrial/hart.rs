//! HART-IP v1, including a single ordinary token-passing PDU.
use super::*;
use crate::framing::service::{number, take};

/// Supported HART-IP v1 message types including negative acknowledgements.
pub fn hart_signature(b: &[u8]) -> bool {
    matches!(b, [1, 0..=2 | 15, ..])
}

pub fn hart(b: &[u8]) -> Result<Frame> {
    admit(b)?;
    need(b, 8, "hart_ip")?;
    if !hart_signature(b) {
        return Err(bad("hart_ip", "version/type outside subset"));
    }
    let n = usize::from(be16(b, 6));
    if n < 8 {
        return Err(bad("hart_ip_length", "length below header"));
    }
    need(b, n, "hart_ip_body")?;
    let body = &b[8..n];
    let d = Frame::new(n)
        .num("version", b[0], 0, 1)
        .num("message_type", b[1], 1, 2)
        .num("message_id", b[2], 2, 3)
        .num("status", b[3], 3, 4)
        .num("sequence", be16(b, 4), 4, 6)
        .num("byte_count", be16(b, 6), 6, 8);
    if b[1] == 0 && b[3] != 0 {
        return Err(bad("hart_ip_status", "nonzero request status"));
    }
    if b[1] == 15 || b[3] != 0 {
        return Ok(opaque(d, "hart_ip_status_body_opaque", body, 8));
    }
    match b[2] {
        0 if b[1] != 2 => {
            exact(body, 5, "hart_session_initiate")?;
            if body[0] != 1 {
                return Ok(opaque(d, "hart_master_type_unsupported", body, 8));
            }
            Ok(partial(d.num("master_type", body[0], 8, 9).num(
                "inactivity_close_ms",
                be32(body, 1),
                9,
                13,
            )))
        }
        1 | 2 if b[1] != 2 => {
            exact(body, 0, "hart_session_control")?;
            Ok(d)
        }
        3 => token(d, &b[..n]),
        _ => Ok(opaque(d, "hart_ip_message_body_opaque", body, 8)),
    }
}

fn token(d: Frame, b: &[u8]) -> Result<Frame> {
    let delimiter = take(b, 8, 1)?[0];
    // Limit this grammar to short/long addresses without expansion bytes.
    match (b[1], delimiter) {
        (0, 0x02 | 0x82) | (1, 0x06 | 0x86) | (2, 0x81 | 0x86) => {}
        (_, 0x02 | 0x82 | 0x06 | 0x86 | 0x81) => {
            return Err(bad(
                "hart_delimiter",
                "message and token directions disagree",
            ));
        }
        _ => return Ok(opaque(d, "hart_token_format_opaque", &b[8..], 8)),
    }
    let long = delimiter & 0x80 != 0;
    let command_at = if long { 14 } else { 10 };
    let cmd = take(b, command_at, 2)?;
    let data = command_at + 2;
    // The inner count covers status + application data, excluding the XOR.
    exact(&b[data..], usize::from(cmd[1]) + 1, "hart_token_length")?;
    let check = b.len() - 1;
    if b[8..].iter().fold(0u8, |xor, byte| xor ^ byte) != 0 {
        return Err(Error::new(
            ErrorCode::Checksum,
            check as u64,
            "hart_token_checksum",
            "token check byte mismatch",
        ));
    }
    let mut d = partial(d)
        .num("delimiter", delimiter, 8, 9)
        .num("primary_master", b[9] >> 7, 9, 10)
        .num("burst_mode", (b[9] >> 6) & 1, 9, 10)
        .num("command", cmd[0], command_at, command_at + 1)
        .num("token_byte_count", cmd[1], command_at + 1, data)
        .num("check_byte", b[check], check, check + 1);
    if long {
        d = d
            .num("address_device_type_low14", be16(b, 9) & 0x3fff, 9, 11)
            .num("address_device_id", number(&b[11..14])?, 11, 14);
    } else {
        d = d.num("polling_address", b[9] & 0x3f, 9, 10);
    }
    let mut at = data;
    let response = b[1] != 0;
    if response {
        let status = take(&b[..check], data, 2)?;
        d = d.num("response_code", status[0], data, data + 1).num(
            "device_status",
            status[1],
            data + 1,
            data + 2,
        );
        at += 2;
        // HCF_SPEC-127 §6.1 permits only Command 0 to respond to a short
        // address. Keep the status, but do not interpret other reply bodies.
        if !long && cmd[0] != 0 {
            return Ok(opaque(
                d,
                "hart_short_response_command_unsupported",
                &b[at..check],
                at,
            ));
        }
        if status[0] != 0 {
            return Ok(opaque(
                d,
                "hart_response_status_data_opaque",
                &b[at..check],
                at,
            ));
        }
    }
    if cmd[0] == 31 {
        take(&b[..check], at, 2)?;
        d = d.num("extended_command", be16(b, at), at, at + 2);
        at += 2;
    }
    let body = &b[at..check];
    match (cmd[0], response) {
        (0..=3, false) => exact(body, 0, "hart_read_request")?,
        (0, true) => return identity(d, body, at),
        (1, true) => {
            exact(body, 5, "hart_primary_variable")?;
            d = variable(d, b, at, 0);
        }
        (2, true) => {
            exact(body, 8, "hart_current_range")?;
            d = d.num("loop_current_bits", be32(b, at), at, at + 4).num(
                "percent_range_bits",
                be32(b, at + 4),
                at + 4,
                at + 8,
            );
        }
        (3, true) => {
            if !matches!(body.len(), 9 | 14 | 19 | 24) {
                return Err(bad(
                    "hart_dynamic_variables",
                    "expected current and 1..4 variables",
                ));
            }
            d = d.num("loop_current_bits", be32(b, at), at, at + 4);
            for i in 0..(body.len() - 4) / 5 {
                d = variable(d, b, at + 4 + 5 * i, i);
            }
        }
        _ => return Ok(opaque(d, "hart_command_data_opaque", body, at)),
    }
    Ok(d)
}

// Preserve all IEEE 754 patterns, including negative zero and non-numeric values.
fn variable(d: Frame, b: &[u8], at: usize, ordinal: usize) -> Frame {
    let (unit, value) = [
        ("primary_variable_units", "primary_variable_bits"),
        ("secondary_variable_units", "secondary_variable_bits"),
        ("tertiary_variable_units", "tertiary_variable_bits"),
        ("quaternary_variable_units", "quaternary_variable_bits"),
    ][ordinal];
    d.num(unit, b[at], at, at + 1)
        .num(value, be32(b, at + 1), at + 1, at + 5)
}

fn identity(d: Frame, b: &[u8], at: usize) -> Result<Frame> {
    take(b, 0, 5)?;
    if b[0] != 254 || b[4] != 7 {
        return Ok(opaque(d, "hart_identity_revision_opaque", b, at));
    }
    exact(b, 22, "hart_identity_v7")?;
    Ok(d.num("expanded_device_type", be16(b, 1), at + 1, at + 3)
        .num("protocol_revision", b[4], at + 4, at + 5)
        .num("device_revision", b[5], at + 5, at + 6)
        .num("software_revision", b[6], at + 6, at + 7)
        .num("hardware_revision", b[7] >> 3, at + 7, at + 8)
        .num("signaling_code", b[7] & 7, at + 7, at + 8)
        .num("flags", b[8], at + 8, at + 9)
        .num("device_id", number(&b[9..12])?, at + 9, at + 12)
        .num(
            "configuration_change_counter",
            be16(b, 14),
            at + 14,
            at + 16,
        )
        .num("extended_device_status", b[16], at + 16, at + 17)
        .num("manufacturer_id", be16(b, 17), at + 17, at + 19)
        .num("distributor_id", be16(b, 19), at + 19, at + 21)
        .num("device_profile", b[21], at + 21, at + 22))
}
