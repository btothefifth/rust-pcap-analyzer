use super::{charge, MAX_OPTIONS};
use crate::{
    framing::{admit, bad, be16, be32, need, over_bound},
    json::Json,
    report::{digest, range_json as location, text_or_hex},
    Result,
};
use std::{net::Ipv4Addr, ops::Range};

const HEADER: usize = 240;

pub fn probe(input: &crate::ProbeInput<'_>) -> crate::ProbeResult {
    use crate::{ProbeResult, ProbeTransport};
    if input.transport == ProbeTransport::Udp && header(input.prefix) {
        ProbeResult::structural("dhcp", HEADER)
    } else {
        ProbeResult::NoMatch
    }
}

pub fn header(b: &[u8]) -> bool {
    b.len() >= HEADER && matches!(b[0], 1 | 2) && b[2] <= 16 && b[236..HEADER] == [99, 130, 83, 99]
}

pub struct Message<'a> {
    b: &'a [u8],
    options: Vec<OptionValue>,
    ended: bool,
}

struct OptionValue {
    code: u8,
    parts: Vec<Range<usize>>,
    data: Vec<u8>,
}

struct Options {
    entries: Vec<OptionValue>,
    by_code: [Option<usize>; 256],
    left: usize,
}

impl Options {
    fn add_area(&mut self, bytes: &[u8], start: usize, end: usize) -> Result<bool> {
        let mut p = start;
        while p < end {
            let code = bytes[p];
            p += 1;
            match code {
                0 => continue,
                255 => return Ok(true),
                52 if start != HEADER => {
                    return Err(bad(
                        "dhcp_overload",
                        "overload option outside the options area",
                    ))
                }
                _ => (),
            }
            charge(&mut self.left)?;
            let area = &bytes[..end];
            need(area, p + 1, "dhcp_option_length")?;
            let n = usize::from(area[p]);
            p += 1;
            need(area, p + n, "dhcp_option")?;
            let idx = *self.by_code[usize::from(code)].get_or_insert_with(|| {
                self.entries.push(OptionValue {
                    code,
                    parts: vec![],
                    data: vec![],
                });
                self.entries.len() - 1
            });
            let value = &mut self.entries[idx];
            value.parts.push(p..p + n);
            value.data.extend_from_slice(&bytes[p..p + n]);
            p += n;
        }
        Ok(false)
    }
}

pub fn decode(b: &[u8]) -> Result<Message<'_>> {
    admit(b)?;
    need(b, HEADER, "dhcp")?;
    if !header(b) {
        return Err(bad("dhcp", "invalid BOOTP/DHCP header"));
    }
    let mut opts = Options {
        entries: vec![],
        by_code: [None; 256],
        left: MAX_OPTIONS,
    };
    let ended = opts.add_area(b, HEADER, b.len())?;
    // RFC 3396: concatenate fragments in options, file, sname order, even
    // though the two overloaded fields precede the cookie in the packet.
    if let Some(index) = opts.by_code[52] {
        let &[mask @ 1..=3] = opts.entries[index].data.as_slice() else {
            return Err(bad("dhcp_overload", "invalid overload mask"));
        };
        for (bit, start, end) in [(1, 108, 236), (2, 44, 108)] {
            if mask & bit != 0 && !opts.add_area(b, start, end)? {
                return Err(bad("dhcp_overload", "overloaded field has no END"));
            }
        }
    }
    for option in &opts.entries {
        let n = option.data.len();
        let valid = match option.code {
            1 | 28 | 50 | 51 | 54 | 58 | 59 => n == 4,
            3 | 6 | 42 => {
                if n > 4 * MAX_OPTIONS {
                    return Err(over_bound("dhcp_addresses", MAX_OPTIONS));
                }
                n > 0 && n % 4 == 0
            }
            53 => n == 1,
            55 => n > 0 && n <= 255,
            57 => n == 2,
            61 => n >= 2,
            _ => true,
        };
        if !valid {
            return Err(bad(
                "dhcp_option",
                "invalid option length after concatenation",
            ));
        }
    }
    Ok(Message {
        b,
        options: opts.entries,
        ended,
    })
}

fn ip(b: &[u8]) -> Json {
    Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string().into()
}

impl OptionValue {
    fn value(&self) -> Json {
        let v = &self.data;
        match self.code {
            1 | 28 | 50 | 54 => Json::object([("address", ip(v))]),
            3 | 6 | 42 => Json::object([("addresses", Json::array(v.chunks_exact(4).map(ip)))]),
            12 | 60 if v.len() <= 255 => text_or_hex(v),
            51 => Json::object([("lease_seconds", be32(v, 0).into())]),
            52 => Json::object([("overload", v[0].into())]),
            53 => Json::object([
                ("message_type", v[0].into()),
                ("name", message_name(v[0]).into()),
            ]),
            55 => Json::object([(
                "requested_options",
                Json::array(v.iter().map(|&n| n.into())),
            )]),
            57 => Json::object([("maximum_message_size", be16(v, 0).into())]),
            58 => Json::object([("renewal_seconds", be32(v, 0).into())]),
            59 => Json::object([("rebinding_seconds", be32(v, 0).into())]),
            _ => Json::object([("length", Json::int(v.len())), ("sha256", digest(v))]),
        }
    }
    fn json(&self) -> Json {
        Json::object([
            ("code", self.code.into()),
            ("value", self.value()),
            ("value_ranges", Json::array(self.parts.iter().map(location))),
        ])
    }
}

fn message_name(n: u8) -> &'static str {
    match n {
        1 => "discover",
        2 => "offer",
        3 => "request",
        4 => "decline",
        5 => "ack",
        6 => "nak",
        7 => "release",
        8 => "inform",
        9 => "force_renew",
        10 => "lease_query",
        11 => "lease_unassigned",
        12 => "lease_unknown",
        13 => "lease_active",
        _ => "uninterpreted",
    }
}

impl Message<'_> {
    pub fn transaction_id(&self) -> u32 {
        be32(self.b, 4)
    }
    pub fn message_type(&self) -> Option<u8> {
        self.options
            .iter()
            .find(|o| o.code == 53)
            .map(|v| v.data[0])
    }
    pub fn json(&self) -> Json {
        let b = self.b;
        Json::object([
            ("operation", b[0].into()),
            ("transaction_id", self.transaction_id().into()),
            ("hardware_type", b[1].into()),
            ("hops", b[3].into()),
            ("seconds", be16(b, 8).into()),
            ("broadcast", (b[10] & 0x80 != 0).into()),
            ("client_address", ip(&b[12..16])),
            ("your_address", ip(&b[16..20])),
            ("server_address", ip(&b[20..24])),
            ("relay_address", ip(&b[24..28])),
            (
                "client_hardware",
                if b[2] == 0 {
                    Json::Null
                } else {
                    pcap_evidence_core::hex::encode(&b[28..28 + usize::from(b[2])]).into()
                },
            ),
            (
                "options",
                Json::array(self.options.iter().map(OptionValue::json)),
            ),
            ("end_option_observed", self.ended.into()),
            ("option_overload_uninterpreted", false.into()),
        ])
    }
}
