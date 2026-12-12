//! Passive NTPv3/v4 time packets. RFC 5905 §7.3 does not identify the era.
//! RFC 7822 leaves some trailer lengths ambiguous without association state.
use crate::{
    framing::{admit, bad, be32, need},
    json::Json,
    sha256, ProbeInput, ProbeResult, ProbeStrength, ProbeTransport, Result,
};
use pcap_evidence_core::hex;

const HEADER: usize = 48;

pub fn probe(input: &ProbeInput<'_>) -> ProbeResult {
    if input.transport != ProbeTransport::Udp
        || ![input.source_port, input.destination_port].contains(&123)
    {
        return ProbeResult::NoMatch;
    }
    let Some(&first) = input.prefix.first() else {
        return ProbeResult::NeedMore {
            minimum_total: HEADER,
        };
    };
    if !time_header(first) {
        return ProbeResult::NoMatch;
    }
    if input.prefix.len() < HEADER {
        return ProbeResult::NeedMore {
            minimum_total: HEADER,
        };
    }
    ProbeResult::Match {
        protocol: "ntp",
        strength: ProbeStrength::HeaderStructure,
        examined_bytes: HEADER,
        reason: "ntp_time_header_on_service_port",
    }
}

fn time_header(first: u8) -> bool {
    matches!((first >> 3) & 7, 3 | 4) && matches!(first & 7, 1..=5)
}

/// NTP timestamps are unsigned 32.32 fixed point. Zero means unspecified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamp {
    pub seconds: u32,
    pub fraction: u32,
}

impl Timestamp {
    fn read(b: &[u8], at: usize) -> Self {
        Self {
            seconds: be32(b, at),
            fraction: be32(b, at + 4),
        }
    }
    fn raw(self) -> u64 {
        (u64::from(self.seconds) << 32) | u64::from(self.fraction)
    }
    fn json(self, at: u32) -> Json {
        Json::object([
            ("start", at.into()),
            ("end", (at + 8).into()),
            ("seconds", self.seconds.into()),
            ("fraction", self.fraction.into()),
            ("specified", (self.raw() != 0).into()),
        ])
    }
}

#[derive(Debug)]
pub struct Packet<'a> {
    bytes: &'a [u8],
}

pub fn decode(bytes: &[u8]) -> Result<Packet<'_>> {
    admit(bytes)?;
    need(bytes, HEADER, "ntp_header")?;
    if !time_header(bytes[0]) {
        return Err(bad(
            "ntp_header",
            "expected version 3 or 4 and a time-transfer mode",
        ));
    }
    if bytes.len() % 4 != 0 {
        return Err(bad("ntp_trailer", "trailing data is not word aligned"));
    }
    Ok(Packet { bytes })
}

impl Packet<'_> {
    pub fn version(&self) -> u8 {
        (self.bytes[0] >> 3) & 7
    }
    pub fn mode(&self) -> u8 {
        self.bytes[0] & 7
    }
    pub fn origin(&self) -> Timestamp {
        Timestamp::read(self.bytes, 24)
    }
    pub fn transmit(&self) -> Timestamp {
        Timestamp::read(self.bytes, 40)
    }

    /// The server echoes the client's transmit field as its origin. Reuse
    /// and direction are adjudicated by the enclosing window correlator.
    pub fn exchange_key(&self) -> Option<u64> {
        match self.mode() {
            3 => Some(self.transmit().raw()),
            4 => Some(self.origin().raw()),
            _ => None,
        }
        .filter(|&value| value != 0)
    }

    pub fn json(&self) -> Json {
        let b = self.bytes;
        let id = &b[12..16];
        let kiss = self.version() == 4
            && b[1] == 0
            && self.mode() == 4
            && id.iter().all(u8::is_ascii_graphic);
        let mode = match self.mode() {
            1 => "symmetric_active",
            2 => "symmetric_passive",
            3 => "client",
            4 => "server",
            _ => "broadcast",
        };
        Json::object([
            ("version", self.version().into()),
            ("mode", self.mode().into()),
            ("mode_name", mode.into()),
            ("leap_indicator", (b[0] >> 6).into()),
            ("stratum", b[1].into()),
            ("poll_exponent", Json::int(i64::from(b[2] as i8))),
            ("precision_exponent", Json::int(i64::from(b[3] as i8))),
            ("root_delay_16_16", Json::int(i64::from(be32(b, 4) as i32))),
            ("root_dispersion_16_16", be32(b, 8).into()),
            ("reference_id_hex", hex::encode(id).into()),
            (
                "kiss_code",
                if kiss {
                    std::str::from_utf8(id).expect("ASCII").into()
                } else {
                    Json::Null
                },
            ),
            ("reference", Timestamp::read(b, 16).json(16)),
            ("origin", self.origin().json(24)),
            ("receive", Timestamp::read(b, 32).json(32)),
            ("transmit", self.transmit().json(40)),
            ("trailer_length", Json::int(b.len() - HEADER)),
            (
                "trailer_sha256",
                if b.len() == HEADER {
                    Json::Null
                } else {
                    sha256::hex(&sha256::digest(&b[HEADER..])).into()
                },
            ),
        ])
    }
}
