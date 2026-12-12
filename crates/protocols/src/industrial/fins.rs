//! Omron W421 Ethernet framing and a subset of W342 memory-area operations.
use super::*;
use crate::framing::service::take;

const MAX_FINS_FRAME: usize = 2012;
const MAX_MULTIPLE_ITEMS: usize = 167;

/// Away from the assigned UDP port require a command supported by
/// this decoder, since the control and route bytes alone also match QUIC.
pub fn fins_command(b: &[u8]) -> bool {
    b.len() >= 12 && matches!(be16(b, 10), 0x0101..=0x0105)
}

pub fn fins_udp(b: &[u8]) -> Result<Frame> {
    admit(b)?;
    need(b, 12, "fins_udp")?;
    if b[0] & 0x40 != 0 {
        need(b, 14, "fins_response")?;
    }
    frame(Frame::new(b.len()), b, 0)
}

pub fn fins_tcp(b: &[u8]) -> Result<Frame> {
    admit(b)?;
    need(b, 8, "fins_tcp")?;
    if &b[..4] != b"FINS" {
        return Err(bad("fins_tcp", "signature mismatch"));
    }
    let len = usize::try_from(be32(b, 4)).map_err(|_| overflow("fins_length"))?;
    if len < 8 {
        return Err(bad("fins_length", "length below header"));
    }
    if len > MAX_FINS_FRAME + 8 {
        return Err(over_bound("fins_length", MAX_FINS_FRAME + 8));
    }
    let n = len + 8;
    need(b, n, "fins_body")?;
    let body = &b[16..n];
    let command = be32(b, 8);
    let error = be32(b, 12);
    let d = Frame::new(n)
        .num("length", be32(b, 4), 4, 8)
        .num("command", command, 8, 12)
        .num("error_code", error, 12, 16);
    match command {
        0 if body.is_empty() => Ok(opaque(d, "fins_client_node_missing", body, 16)),
        0 => {
            exact(body, 4, "fins_client_node")?;
            let client = be32(body, 0);
            if client > 254 {
                return Err(bad("fins_client_node", "node outside 0..254"));
            }
            Ok(partial(d.num("client_node", client, 16, 20)))
        }
        1 if error != 0 => Ok(opaque(d, "fins_node_error_data_opaque", body, 16)),
        1 => {
            exact(body, 8, "fins_node_pair")?;
            let client = be32(body, 0);
            let server = be32(body, 4);
            if !(1..=254).contains(&client) || !(1..=254).contains(&server) {
                return Err(bad("fins_node_pair", "assigned node outside 1..254"));
            }
            Ok(partial(d.num("client_node", client, 16, 20).num(
                "server_node",
                server,
                20,
                24,
            )))
        }
        2 => frame(d, body, 16),
        3 | 6 => {
            exact(body, 0, "fins_tcp_control")?;
            Ok(d)
        }
        _ => Ok(opaque(d, "fins_tcp_command_opaque", body, 16)),
    }
}

// The same routing and memory grammar is used for a datagram and an embedded
// FRAME SEND. Only the latter already has an outer field named "command".
fn frame(d: Frame, b: &[u8], base: usize) -> Result<Frame> {
    take(b, 0, 12)?;
    if b.len() > MAX_FINS_FRAME {
        return Err(over_bound("fins_frame", MAX_FINS_FRAME));
    }
    if b[0] & 0xbe != 0x80 || b[1] != 0 || b[2] > 7 {
        return Err(bad(
            "fins_header",
            "invalid control, reserved byte or gateway count",
        ));
    }
    let response = b[0] & 0x40 != 0;
    let command = be16(b, 10);
    let name = if base == 0 { "command" } else { "fins_command" };
    let mut d = d
        .num("control", b[0], base, base + 1)
        .num("response", u8::from(response), base, base + 1)
        .num("gateway_count", b[2], base + 2, base + 3)
        .num("destination_network", b[3], base + 3, base + 4)
        .num("destination_node", b[4], base + 4, base + 5)
        .num("destination_unit", b[5], base + 5, base + 6)
        .num("source_network", b[6], base + 6, base + 7)
        .num("source_node", b[7], base + 7, base + 8)
        .num("source_unit", b[8], base + 8, base + 9)
        .num("service_id", b[9], base + 9, base + 10)
        .num(name, command, base + 10, base + 12);
    let body_at = if response {
        take(b, 12, 2)?;
        let code = be16(b, 12);
        d = d.num("end_code", code, base + 12, base + 14);
        if code != 0 {
            return Ok(opaque(
                d,
                "fins_nonzero_end_data_opaque",
                &b[14..],
                base + 14,
            ));
        }
        14
    } else {
        d = d.num("response_required", 1 - (b[0] & 1), base, base + 1);
        12
    };
    let body = &b[body_at..];
    let at = base + body_at;
    match (command, response) {
        (0x0104, _) => multiple(d, body, at, response),
        (0x0101, true) => {
            // A read response does not carry its request's memory area or width.
            Ok(opaque(d, "fins_read_requires_request_context", body, at))
        }
        (0x0102 | 0x0103 | 0x0105, true) => {
            exact(body, 0, "fins_memory_ack")?;
            Ok(partial(d))
        }
        (0x0101..=0x0105, false) if body.is_empty() => {
            Ok(opaque(d, "fins_memory_request_body_missing", body, at))
        }
        (0x0101..=0x0103, false) => memory(d, body, at, command),
        (0x0105, false) => transfer(d, body, at),
        _ => Ok(opaque(d, "fins_command_body_opaque", body, at)),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Unit {
    Bit,
    Word,
}

impl Unit {
    // Selected CS/CJ/CP/NSJ area codes. Other codes can carry forced status,
    // timer flags or wider elements. Never infer size from their high bit.
    fn from_area(area: u8) -> Option<Self> {
        match area {
            0x02 | 0x0a | 0x20..=0x33 | 0xe0..=0xe8 => Some(Self::Bit),
            0x50..=0x68 | 0x82 | 0x89 | 0x98 | 0xa0..=0xb3 | 0xbc => Some(Self::Word),
            _ => None,
        }
    }

    fn width(self) -> usize {
        match self {
            Self::Bit => 1,
            Self::Word => 2,
        }
    }

    fn check_bit(self, bit: u8) -> Result<()> {
        if bit > 15 || (self == Self::Word && bit != 0) {
            return Err(bad("fins_bit_address", "bit outside addressed unit"));
        }
        Ok(())
    }
}

fn address(d: Frame, b: &[u8], at: usize) -> Frame {
    d.num("memory_area", b[0], at, at + 1)
        .num("word_address", be16(b, 1), at + 1, at + 3)
        .num("bit_address", b[3], at + 3, at + 4)
}

fn memory(d: Frame, b: &[u8], at: usize, command: u16) -> Result<Frame> {
    take(b, 0, 6)?;
    let count = be16(b, 4);
    let data = &b[6..];
    if command == 0x0101 {
        exact(data, 0, "fins_read_request")?;
    } else if command == 0x0103 {
        exact(data, 2, "fins_fill")?;
    }
    let Some(unit) = Unit::from_area(b[0]) else {
        return Ok(opaque(d, "fins_memory_area_unsupported", b, at));
    };
    unit.check_bit(b[3])?;
    let d = address(d, b, at)
        .num("element_count", count, at + 4, at + 6)
        .num("element_bytes", unit.width() as u64, at, at + 1);
    if command == 0x0102 {
        exact(data, usize::from(count) * unit.width(), "fins_write_data")?;
        if unit == Unit::Bit && data.iter().any(|&v| v > 1) {
            return Err(bad("fins_bit_data", "bit value outside 0..1"));
        }
    } else if command == 0x0103 && unit != Unit::Word {
        return Err(bad("fins_fill", "fill requires a word area"));
    }
    Ok(partial(hashed(d, "write_data_sha256", data, at + 6)))
}

fn transfer(d: Frame, b: &[u8], at: usize) -> Result<Frame> {
    exact(b, 10, "fins_transfer")?;
    for offset in [0, 4] {
        match Unit::from_area(b[offset]) {
            Some(Unit::Word) => Unit::Word.check_bit(b[offset + 3])?,
            Some(Unit::Bit) => return Err(bad("fins_transfer", "transfer requires word areas")),
            None => return Ok(opaque(d, "fins_memory_area_unsupported", b, at)),
        }
    }
    Ok(partial(
        address(d, b, at)
            .num("target_memory_area", b[4], at + 4, at + 5)
            .num("target_word_address", be16(b, 5), at + 5, at + 7)
            .num("target_bit_address", b[7], at + 7, at + 8)
            .num("element_count", be16(b, 8), at + 8, at + 10),
    ))
}

fn multiple(mut d: Frame, b: &[u8], at: usize, response: bool) -> Result<Frame> {
    let mut cursor = 0;
    let mut items = 0;
    while cursor < b.len() {
        if items == MAX_MULTIPLE_ITEMS {
            return Err(over_bound("fins_multiple_items", MAX_MULTIPLE_ITEMS));
        }
        let Some(unit) = Unit::from_area(b[cursor]) else {
            return Ok(opaque(d, "fins_memory_area_unsupported", b, at));
        };
        let width = if response { 1 + unit.width() } else { 4 };
        let item = take(b, cursor, width)?;
        if response {
            if unit == Unit::Bit && item[1] > 1 {
                return Err(bad("fins_bit_data", "bit value outside 0..1"));
            }
        } else {
            unit.check_bit(item[3])?;
        }
        items += 1;
        cursor += width;
    }
    if items == 1 && !response {
        d = address(d, b, at);
    } else if items == 1 {
        d = d.num("memory_area", b[0], at, at + 1);
        d = hashed(d, "read_data_sha256", &b[1..], at + 1);
    } else if items > 1 {
        d = hashed(d, "memory_items_sha256", b, at);
    }
    if items > 0 {
        d = d.num("memory_item_count", items as u64, at, at + b.len());
    }
    Ok(partial(d))
}
