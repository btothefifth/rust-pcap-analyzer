//! Cleartext MQTT 3.1.1 and 5.0 control packets. Only a CONNECT or CONNACK observed in
//! this direction selects version-dependent payload layouts.
mod properties;

use crate::{
    framing::{admit, bad, need, over_bound, service::add, short, Frame, MAX_FRAME},
    json::Json,
    sha256, Error, Reader, Result, Short,
};
use properties::Context;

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
    if bytes.first() != Some(&0x10) {
        return false;
    }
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sender {
    Client,
    Server,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Layout {
    #[default]
    Unknown,
    V311(Sender),
    V5(Sender),
}
impl Layout {
    fn sender(self) -> Option<Sender> {
        match self {
            Self::Unknown => None,
            Self::V311(s) | Self::V5(s) => Some(s),
        }
    }

    fn permits(self, kind: u8) -> bool {
        !matches!(
            (self.sender(), kind),
            (Some(Sender::Client), 2 | 9 | 11 | 13) | (Some(Sender::Server), 1 | 8 | 10 | 12)
        )
    }
}

// OASIS MQTT 5.0 packet-specific reason tables in sections 3.2 to 3.15.
// A capture can start after the handshake, leaving the sender unknown.
fn valid_reason(kind: u8, reason: u8, sender: Option<Sender>) -> bool {
    match kind {
        2 => matches!(reason,0|0x80..=0x8a|0x8c|0x90|0x95|0x97|0x99..=0x9d|0x9f),
        4 | 5 => matches!(
            reason,
            0 | 0x10 | 0x80 | 0x83 | 0x87 | 0x90 | 0x91 | 0x97 | 0x99
        ),
        6 | 7 => matches!(reason, 0 | 0x92),
        9 => matches!(
            reason,
            0..=2 | 0x80 | 0x83 | 0x87 | 0x8f | 0x91 | 0x97 | 0x9e | 0xa1 | 0xa2
        ),
        11 => matches!(reason, 0 | 0x11 | 0x80 | 0x83 | 0x87 | 0x8f | 0x91),
        14 => match reason {
            0 | 0x80..=0x83 | 0x90 | 0x93..=0x99 => true,
            4 => sender != Some(Sender::Server),
            0x87 | 0x89 | 0x8b | 0x8d..=0x8f | 0x9a..=0xa2 => sender != Some(Sender::Client),
            _ => false,
        },
        15 => {
            reason == 0x18
                || reason == 0 && sender != Some(Sender::Client)
                || reason == 0x19 && sender != Some(Sender::Server)
        }
        _ => false,
    }
}

fn connect(r: &mut Reader<'_>, mut d: Frame) -> Result<(Frame, Layout)> {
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
    let layout = if level == 5 {
        d = properties::decode(r, d, Context::Connect)?;
        Layout::V5(Sender::Client)
    } else {
        Layout::V311(Sender::Client)
    };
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
            d = properties::decode(r, d, Context::Will)?;
        }
        topic(r, false)?;
        string(r)?;
    }
    if flags & 128 != 0 {
        utf8(r)?;
    }
    if flags & 64 != 0 {
        string(r)?;
    }
    Ok((d, layout))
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

fn filters(r: &mut Reader<'_>, mut d: Frame, subscribe: bool, layout: Layout) -> Result<Frame> {
    let begin = r.position();
    let mut entries = Vec::new();
    while !r.is_empty() {
        if entries.len() >= MAX_FILTERS {
            return Err(over_bound("mqtt_filters", MAX_FILTERS));
        }
        let at = r.position();
        let filter = utf8(r)?;
        let shared = matches!(layout, Layout::V5(_)) && filter.starts_with("$share/");
        let topic = if shared {
            let (group, topic) = filter["$share/".len()..]
                .split_once('/')
                .ok_or_else(|| bad("mqtt_filter", "missing shared topic filter"))?;
            if group.is_empty() || group.contains(['+', '#']) || topic.is_empty() {
                return Err(bad("mqtt_filter", "invalid shared subscription"));
            }
            topic
        } else {
            filter
        };
        let mut levels = topic.split('/').peekable();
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
            if opt & 3 == 3
                || opt & 0xc0 != 0
                || opt & 0x30 == 0x30
                || shared && opt & 4 != 0
                || matches!(layout, Layout::V311(_)) && opt > 2
            {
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

fn publish(r: &mut Reader<'_>, mut d: Frame, flags: u8, layout: Layout) -> Result<Frame> {
    let at = r.position();
    let name = topic(r, matches!(layout, Layout::V5(_)))?;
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
    }
    if qos != 0 {
        d = identifier(r, d)?;
    }
    if let Layout::V5(from) = layout {
        d = properties::decode(
            r,
            d,
            Context::Publish {
                from,
                empty_topic: name.is_empty(),
            },
        )?;
        if name.is_empty() {
            d.issues.push("topic_alias_not_resolved");
        }
    }
    if layout != Layout::Unknown {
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
    layout: Layout,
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
        let mut next = self.layout;
        if !next.permits(kind) {
            return Err(bad(
                "mqtt_direction",
                "control packet contradicts the observed sender",
            ));
        }
        d = match kind {
            1 => {
                if next != Layout::Unknown {
                    return Err(bad(
                        "mqtt_connect",
                        "repeated CONNECT in one continuous direction",
                    ));
                }
                let (d, layout) = connect(&mut r, d)?;
                next = layout;
                d
            }
            2 => {
                if next != Layout::Unknown {
                    return Err(bad("mqtt_connack", "unexpected second version declaration"));
                }
                let ack = r.u8().map_err(invalid)?;
                let reason = r.u8().map_err(invalid)?;
                if ack > 1
                    || (ack == 1 && reason != 0)
                    || (r.is_empty() && reason > 5)
                    || (!r.is_empty() && !valid_reason(kind, reason, Some(Sender::Server)))
                {
                    return Err(bad("mqtt_connack", "invalid acknowledgment"));
                }
                d = d.num("session_present", ack, header, header + 1).num(
                    "reason_code",
                    reason,
                    header + 1,
                    header + 2,
                );
                if !r.is_empty() {
                    d = properties::decode(&mut r, d, Context::Connack { reason })?;
                    next = Layout::V5(Sender::Server);
                } else {
                    next = Layout::V311(Sender::Server);
                }
                d
            }
            3 => publish(&mut r, d, flags, next)?,
            4..=7 | 14 | 15 => {
                if kind < 8 {
                    d = identifier(&mut r, d)?;
                }
                if !matches!(next, Layout::V311(_)) {
                    let explicit = !r.is_empty();
                    let reason = if explicit {
                        let pos = r.position();
                        let value = r.u8().map_err(invalid)?;
                        d = d.num("reason_code", value, pos, pos + 1);
                        value
                    } else {
                        0
                    };
                    if !valid_reason(kind, reason, next.sender()) {
                        return Err(bad("mqtt_reason", "invalid control packet reason code"));
                    }
                    if explicit && (kind == 15 || !r.is_empty()) {
                        let context = match kind {
                            14 => Context::Disconnect {
                                from: next.sender(),
                                reason,
                            },
                            15 => Context::Auth,
                            _ => Context::Reply,
                        };
                        d = properties::decode(&mut r, d, context)?;
                    }
                }
                if kind == 15 && matches!(next, Layout::V311(_)) {
                    return Err(bad("mqtt_auth", "not a version 4 control packet"));
                }
                d
            }
            8..=11 => {
                d = identifier(&mut r, d)?;
                if matches!(next, Layout::V5(_)) {
                    let context = match kind {
                        8 => Context::Subscribe,
                        10 => Context::Unsubscribe,
                        _ => Context::Reply,
                    };
                    d = properties::decode(&mut r, d, context)?;
                }
                match (kind, next) {
                    (_, Layout::Unknown) => {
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
                    (8 | 10, _) => filters(&mut r, d, kind == 8, next)?,
                    (11, Layout::V311(_)) => d,
                    _ => {
                        let codes = r.rest();
                        if codes.is_empty()
                            || codes.len() > MAX_FILTERS
                            || codes.iter().any(|&code| match next {
                                Layout::V311(_) => !matches!(code, 0..=2 | 128),
                                _ => !valid_reason(kind, code, next.sender()),
                            })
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
        self.layout = next;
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
