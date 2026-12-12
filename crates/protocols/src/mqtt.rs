//! Cleartext MQTT 3.1.1 and 5.0 control packets. Only a CONNECT or CONNACK observed in
//! this direction selects version-dependent payload layouts.
use crate::{
    framing::{admit, bad, need, over_bound, service::add, short, Frame, MAX_FRAME},
    json::Json,
    sha256, Error, Reader, Result, Short,
};

const TYPES: [&str; 16] = [
    "reserved",
    "connect",
    "connack",
    "publish",
    "puback",
    "pubrec",
    "pubrel",
    "pubcomp",
    "subscribe",
    "suback",
    "unsubscribe",
    "unsuback",
    "pingreq",
    "pingresp",
    "disconnect",
    "auth",
];
const MAX_FILTERS: usize = 128;

fn incomplete(e: Short) -> Error {
    short("mqtt_fixed_header", e.at + e.need)
}

fn invalid(_: Short) -> Error {
    bad("mqtt_body", "field exceeds remaining length")
}

fn variable(r: &mut Reader<'_>, missing: fn(Short) -> Error) -> Result<usize> {
    let mut n = 0;
    for i in 0..4 {
        let byte = r.u8().map_err(missing)?;
        n |= usize::from(byte & 127) << (7 * i);
        if byte < 128 {
            if i != 0 && byte == 0 {
                return Err(bad("mqtt_integer", "nonminimal variable byte integer"));
            }
            return Ok(n);
        }
    }
    Err(bad("mqtt_integer", "more than four octets"))
}

fn fixed(r: &mut Reader<'_>) -> Result<(u8, usize)> {
    let flags = r.u8().map_err(incomplete)?;
    let low = flags & 15;
    let valid = match flags >> 4 {
        0 => false,
        3 => matches!(low & 6, 2 | 4) || low <= 1,
        6 | 8 | 10 => low == 2,
        _ => low == 0,
    };
    if !valid {
        return Err(bad("mqtt_control", "reserved type or flags"));
    }
    let len = variable(r, incomplete)?;
    let end = r.position() + len;
    if end > MAX_FRAME {
        return Err(over_bound("protocol_frame", MAX_FRAME));
    }
    Ok((flags, end))
}

/// Outside the cleartext service port only a named CONNECT can select MQTT.
pub fn connect_prefix(bytes: &[u8]) -> bool {
    let mut r = Reader::new(bytes);
    let Ok((0x10, end)) = fixed(&mut r) else {
        return false;
    };
    end >= r.position() + 12 && matches!(r.rest(), [0, 4, b'M', b'Q', b'T', b'T', 4 | 5, ..])
}

fn string<'a>(r: &mut Reader<'a>) -> Result<&'a [u8]> {
    let n = usize::from(r.be16().map_err(invalid)?);
    r.take(n).map_err(invalid)
}

fn utf8<'a>(r: &mut Reader<'a>) -> Result<&'a str> {
    let value = std::str::from_utf8(string(r)?).map_err(|_| bad("mqtt_utf8", "invalid UTF-8"))?;
    if value.contains('\0') {
        return Err(bad("mqtt_utf8", "forbidden null character"));
    }
    Ok(value)
}

fn properties(r: &mut Reader<'_>) -> Result<usize> {
    let n = variable(r, invalid)?;
    r.skip(n).map_err(invalid)?;
    Ok(n)
}

fn property_field(r: &mut Reader<'_>, d: Frame) -> Result<Frame> {
    let at = r.position();
    let n = properties(r)?;
    Ok(d.num("property_bytes", n as u64, at, r.position()))
}

fn connect(r: &mut Reader<'_>, mut d: Frame) -> Result<(Frame, u8)> {
    if string(r)? != b"MQTT" {
        return Err(bad("mqtt_name", "expected MQTT protocol name"));
    }
    let at = r.position();
    let level = r.u8().map_err(invalid)?;
    if !matches!(level, 4 | 5) {
        return Err(bad("mqtt_level", "expected protocol level 4 or 5"));
    }
    let flags = r.u8().map_err(invalid)?;
    let will = flags & 4 != 0;
    if flags & 1 != 0
        || (!will && flags & 0x38 != 0)
        || flags & 0x18 == 0x18
        || (level == 4 && flags & 0xc0 == 0x40)
    {
        return Err(bad("mqtt_connect_flags", "invalid CONNECT flags"));
    }
    let keep_alive = r.be16().map_err(invalid)?;
    d = d
        .num("protocol_level", level, at, at + 1)
        .num("clean_start_bit", (flags >> 1) & 1, at + 1, at + 2)
        .num("will_present", u8::from(will), at + 1, at + 2)
        .num("keep_alive_seconds", keep_alive, at + 2, at + 4);
    if level == 5 {
        d = property_field(r, d)?;
    }
    let id = r.position();
    let n = utf8(r)?.len();
    if n == 0 && flags & 2 == 0 && level == 4 {
        return Err(bad(
            "mqtt_client_id",
            "empty client ID without clean session",
        ));
    }
    d = d.num("client_id_length", n as u64, id, id + 2);
    if will {
        if level == 5 {
            properties(r)?;
        }
        topic(r, false)?;
        string(r)?;
    }
    // The two optional trailing fields are length-delimited and deliberately
    // kept out of the report and all retained stream state.
    for bit in [128, 64] {
        if flags & bit != 0 {
            string(r)?;
        }
    }
    Ok((d, level))
}

fn topic<'a>(r: &mut Reader<'a>, allow_alias: bool) -> Result<&'a str> {
    let name = utf8(r)?;
    if (!allow_alias && name.is_empty()) || name.contains(['#', '+']) {
        return Err(bad("mqtt_topic", "invalid topic name"));
    }
    Ok(name)
}

fn identifier(r: &mut Reader<'_>, d: Frame) -> Result<Frame> {
    let start = r.position();
    let id = r.be16().map_err(invalid)?;
    if id == 0 {
        return Err(bad("mqtt_packet_id", "expected nonzero packet ID"));
    }
    Ok(d.num("packet_identifier", id, start, start + 2))
}

fn filters(r: &mut Reader<'_>, mut d: Frame, subscribe: bool, level: u8) -> Result<Frame> {
    let begin = r.position();
    let mut entries = Vec::new();
    while !r.is_empty() {
        if entries.len() >= MAX_FILTERS {
            return Err(over_bound("mqtt_filters", MAX_FILTERS));
        }
        let at = r.position();
        let filter = utf8(r)?;
        let mut levels = filter.split('/').peekable();
        if filter.is_empty() {
            return Err(bad("mqtt_filter", "empty topic filter"));
        }
        while let Some(part) = levels.next() {
            if (part.contains('+') && part != "+")
                || (part.contains('#') && (part != "#" || levels.peek().is_some()))
            {
                return Err(bad("mqtt_filter", "invalid wildcard position"));
            }
        }
        let options = if subscribe {
            let opt = r.u8().map_err(invalid)?;
            if opt & 3 == 3 || opt & 0xc0 != 0 || opt & 0x30 == 0x30 || level == 4 && opt > 2 {
                return Err(bad("mqtt_subscription", "invalid subscription options"));
            }
            Json::from(opt)
        } else {
            Json::Null
        };
        entries.push(Json::object([
            ("start", Json::int(at)),
            ("end", Json::int(r.position())),
            (
                "filter_sha256",
                sha256::hex(&sha256::digest(filter.as_bytes())).into(),
            ),
            ("options", options),
        ]));
    }
    if entries.is_empty() {
        return Err(bad("mqtt_filter", "missing topic filter"));
    }
    add(
        &mut d,
        "topic_filters",
        Json::array(entries),
        begin,
        r.position(),
    );
    Ok(d)
}

fn publish(r: &mut Reader<'_>, mut d: Frame, flags: u8, level: Option<u8>) -> Result<Frame> {
    let at = r.position();
    let name = topic(r, level != Some(4))?;
    let qos = (flags >> 1) & 3;
    d = d
        .num("qos", qos, 0, 1)
        .num("duplicate", (flags >> 3) & 1, 0, 1)
        .num("retain", flags & 1, 0, 1)
        .num("topic_length", name.len() as u64, at, at + 2);
    if !name.is_empty() {
        d = d.text(
            "topic_sha256",
            sha256::hex(&sha256::digest(name.as_bytes())),
            at + 2,
            r.position(),
        );
    } else {
        d.issues.push("topic_alias_not_resolved");
    }
    if qos != 0 {
        d = identifier(r, d)?;
    }
    if level == Some(5) {
        d = property_field(r, d)?;
    }
    if level.is_some() {
        let end = d.consumed;
        d = d.num("payload_bytes", r.remaining() as u64, r.position(), end);
    } else {
        d.issues.push("mqtt_version_dependent_tail_opaque");
    }
    r.skip(r.remaining()).map_err(invalid)?;
    Ok(d)
}

#[derive(Default)]
pub struct Direction {
    level: Option<u8>,
}

impl Direction {
    pub fn decode(&mut self, bytes: &[u8]) -> Result<Frame> {
        admit(bytes)?;
        let mut r = Reader::new(bytes);
        let (flags, end) = fixed(&mut r)?;
        need(bytes, end, "mqtt_packet")?;
        let kind = flags >> 4;
        let header = r.position();
        let mut r = Reader::new(&bytes[..end]);
        r.skip(header).map_err(invalid)?;
        let mut d = Frame::new(end)
            .text("packet_type", TYPES[usize::from(kind)], 0, 1)
            .num("remaining_length", (end - header) as u64, 1, header);
        let mut next = self.level;
        d = match kind {
            1 => {
                if next.is_some() {
                    return Err(bad(
                        "mqtt_connect",
                        "repeated CONNECT in one continuous direction",
                    ));
                }
                let (d, level) = connect(&mut r, d)?;
                next = Some(level);
                d
            }
            2 => {
                if next.is_some() {
                    return Err(bad("mqtt_connack", "unexpected second version declaration"));
                }
                let ack = r.u8().map_err(invalid)?;
                let reason = r.u8().map_err(invalid)?;
                if ack > 1 || (ack == 1 && reason != 0) || (r.is_empty() && reason > 5) {
                    return Err(bad("mqtt_connack", "invalid acknowledgment"));
                }
                d = d.num("session_present", ack, header, header + 1).num(
                    "reason_code",
                    reason,
                    header + 1,
                    header + 2,
                );
                if !r.is_empty() {
                    d = property_field(&mut r, d)?;
                    next = Some(5);
                } else {
                    next = Some(4);
                }
                d
            }
            3 => publish(&mut r, d, flags, next)?,
            4..=7 | 14 | 15 => {
                if kind < 8 {
                    d = identifier(&mut r, d)?;
                }
                if next != Some(4) && !r.is_empty() {
                    let pos = r.position();
                    d = d.num("reason_code", r.u8().map_err(invalid)?, pos, pos + 1);
                    if !r.is_empty() {
                        d = property_field(&mut r, d)?;
                    }
                }
                if kind == 15 && next == Some(4) {
                    return Err(bad("mqtt_auth", "not a version 4 control packet"));
                }
                d
            }
            8..=11 => {
                d = identifier(&mut r, d)?;
                if next == Some(5) {
                    d = property_field(&mut r, d)?;
                }
                match (kind, next) {
                    (8 | 10, Some(level)) => filters(&mut r, d, kind == 8, level)?,
                    (11, Some(4)) => d,
                    (9 | 11, Some(level)) => {
                        let codes = r.rest();
                        if codes.is_empty()
                            || codes.len() > MAX_FILTERS
                            || level == 4 && codes.iter().any(|n| !matches!(n, 0..=2 | 128))
                        {
                            return Err(bad("mqtt_result_codes", "invalid result count or code"));
                        }
                        let at = r.position();
                        r.skip(codes.len()).map_err(invalid)?;
                        add(
                            &mut d,
                            "result_codes",
                            Json::array(codes.iter().copied().map(Json::from)),
                            at,
                            r.position(),
                        );
                        d
                    }
                    _ => {
                        if r.is_empty() && kind != 11 {
                            return Err(bad(
                                "mqtt_payload",
                                "missing subscriptions or result codes",
                            ));
                        }
                        d.issues.push("mqtt_control_tail_opaque");
                        r.skip(r.remaining()).map_err(invalid)?;
                        d
                    }
                }
            }
            12 | 13 => d,
            _ => return Err(bad("mqtt_type", "invalid packet type")),
        };
        if !r.is_empty() {
            return Err(bad(
                "mqtt_trailing",
                "trailing bytes in framed control packet",
            ));
        }
        d.support = "implemented-partial";
        self.level = next;
        Ok(d)
    }
}

/// A large PUBLISH on the cleartext service port can span the probe.
/// Require the complete topic and any packet identifier before selection.
pub fn publish_prefix(prefix: &[u8]) -> bool {
    let mut r = Reader::new(prefix);
    let Ok((flags, end)) = fixed(&mut r) else {
        return false;
    };
    flags >> 4 == 3
        && end > prefix.len()
        && topic(&mut r, false).is_ok()
        && (flags & 6 == 0 || r.be16().is_ok_and(|id| id != 0))
}
