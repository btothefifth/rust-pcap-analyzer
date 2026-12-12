//! RFC 4861 §4 wire observations. All offsets start at the ICMPv6 type octet.
//! Checksum policy stays with the enclosing transport observation.
use super::{u16be, u32be, Datagram, Json};
use std::{net::Ipv6Addr, ops::Range};

const MAX_OPTIONS: usize = 64;

enum Status {
    Framed,
    IncompleteDatagram,
    UnsupportedCode,
    ShortHeader,
    ShortOption,
    InvalidOptionLength,
    InvalidPrefixLength,
    OptionLimit,
}

impl Status {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Framed => "framed",
            Self::IncompleteDatagram => "incomplete_datagram",
            Self::UnsupportedCode => "unsupported_code",
            Self::ShortHeader => "short_header",
            Self::ShortOption => "short_option",
            Self::InvalidOptionLength => "invalid_option_length",
            Self::InvalidPrefixLength => "invalid_prefix_length",
            Self::OptionLimit => "option_limit",
        }
    }
}

struct OptionSummary {
    offset: usize,
    kind: u8,
    length_bytes: u16,
    mtu: Option<u32>,
}

impl OptionSummary {
    fn json(self) -> Json {
        let mut fields = vec![
            ("type", self.kind.into()),
            ("offset", Json::int(self.offset)),
            ("length_bytes", self.length_bytes.into()),
        ];
        if let Some(mtu) = self.mtu {
            fields.push(("mtu", mtu.into()));
        }
        Json::Object(fields)
    }
}

fn options(d: &Datagram, mut offset: usize) -> Result<Vec<OptionSummary>, Status> {
    let b = d.payload.data();
    if d.fragment.is_some() || d.declared_payload_len != b.len() {
        return Err(Status::IncompleteDatagram);
    }
    if b[1] != 0 {
        return Err(Status::UnsupportedCode);
    }
    if b.len() < offset {
        return Err(Status::ShortHeader);
    }
    let mut result = Vec::new();
    while offset < b.len() {
        if result.len() == MAX_OPTIONS {
            return Err(Status::OptionLimit);
        }
        let tail = &b[offset..];
        let Some(&units) = tail.get(1) else {
            return Err(Status::ShortOption);
        };
        let kind = tail[0];
        if units == 0 || (kind == 3 && units != 4) || (kind == 5 && units != 1) {
            return Err(Status::InvalidOptionLength);
        }
        let length_bytes = u16::from(units) * 8;
        let option = tail
            .get(..usize::from(length_bytes))
            .ok_or(Status::ShortOption)?;
        if kind == 3 && option[2] > 128 {
            return Err(Status::InvalidPrefixLength);
        }
        result.push(OptionSummary {
            offset,
            kind,
            length_bytes,
            mtu: (kind == 5).then(|| u32be(option, 4)),
        });
        offset += option.len();
    }
    Ok(result)
}

// The caller already checked the common ICMP header. Withhold the decoded
// body if any option fails, so no partial list looks like the whole message.
pub(super) fn observe(d: &Datagram) -> Option<Json> {
    let b = d.payload.data();
    let (kind, fixed) = match b[0] {
        133 => ("router_solicitation", 8),
        134 => ("router_advertisement", 16),
        135 => ("neighbor_solicitation", 24),
        136 => ("neighbor_advertisement", 24),
        137 => ("redirect", 40),
        _ => return None,
    };
    let mut fields = vec![("kind", kind.into())];
    let options = match options(d, fixed) {
        Ok(options) => options,
        Err(status) => {
            fields.push(("status", status.as_str().into()));
            return Some(Json::Object(fields));
        }
    };
    fields.push(("status", Status::Framed.as_str().into()));
    let mut ranges = Vec::new();
    let mut add = |name: &'static str, value: Json, range: Range<usize>| {
        fields.push((name, value));
        ranges.push(Json::object([
            ("name", name.into()),
            ("start", Json::int(range.start)),
            ("end", Json::int(range.end)),
        ]));
    };
    if b[0] == 134 {
        add("current_hop_limit", b[4].into(), 4..5);
        add("managed", (b[5] & 0x80 != 0).into(), 5..6);
        add("other_configuration", (b[5] & 0x40 != 0).into(), 5..6);
        add("router_lifetime_seconds", u16be(b, 6).into(), 6..8);
        add("reachable_time_ms", u32be(b, 8).into(), 8..12);
        add("retrans_timer_ms", u32be(b, 12).into(), 12..16);
    }
    if b[0] == 136 {
        add("router", (b[4] & 0x80 != 0).into(), 4..5);
        add("solicited", (b[4] & 0x40 != 0).into(), 4..5);
        add("override", (b[4] & 0x20 != 0).into(), 4..5);
    }
    if matches!(b[0], 135..=137) {
        let target: [u8; 16] = b[8..24].try_into().ok()?;
        add(
            "target_address",
            Ipv6Addr::from(target).to_string().into(),
            8..24,
        );
    }
    if b[0] == 137 {
        let dest: [u8; 16] = b[24..40].try_into().ok()?;
        add(
            "destination_address",
            Ipv6Addr::from(dest).to_string().into(),
            24..40,
        );
    }
    fields.push(("field_ranges", Json::Array(ranges)));
    fields.push((
        "options",
        Json::array(options.into_iter().map(OptionSummary::json)),
    ));
    Some(Json::Object(fields))
}

#[cfg(test)]
mod tests;
