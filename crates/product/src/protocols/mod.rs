//! Bounded independently implemented framing subsets; no endpoint simulation.
//! Per-field offsets describe the current message, never an invented packet.
use pcap_evidence_core::{json::Json, Error, ErrorCode, Result};
pub use pcap_evidence_protocols::framing::{Field, Frame, MAX_FRAME};
use pcap_evidence_protocols::it::{self, TextProtocol};
use pcap_evidence_protocols::{bacnet, cip, fieldbus, iec61850, industrial, iso, opcua, stp};
use pcap_evidence_protocols::{framing as common, ProbeTransport};

/// The claims of a product framing object: a frame is
/// what the wire carried, not the endpoint's behavior or the payload's meaning.
pub const FRAMING_CLAIMS: pcap_evidence_core::claims::Claims = &[
    ("endpoint_behavior_established", false),
    ("payload_semantics_complete", false),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Netflow9,
    Ipfix,
    Bgp,
    Snmp,
    Mqtt,
    Ftp,
    Tftp,
    Pop3,
    Imap,
    Telnet,
    Sip,
    Rtp,
    Pptp,
    BacnetIp,
    BacnetMstp,
    Enip,
    Goose,
    SampledValues,
    Mms,
    S7,
    HartIp,
    FinsUdp,
    FinsTcp,
    Ads,
    OpcUa,
    Melsec,
    Synchrophasor,
    Ethercat,
    Profinet,
    Powerlink,
    Stp,
    Lldp,
    Ieee802154,
    Ptp,
    SocketCan,
    Smtp,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Decoded {
    pub protocol: Protocol,
    pub consumed: usize,
    pub fields: Vec<Field>,
    pub issues: Vec<&'static str>,
    /// Framing is decoded. Application/device/object semantics are not complete.
    pub support: &'static str,
}
impl Decoded {
    fn new(protocol: Protocol, frame: Frame) -> Self {
        let Frame {
            consumed,
            fields,
            issues,
            support,
        } = frame;
        Self {
            protocol,
            consumed,
            fields,
            issues,
            support,
        }
    }
    pub fn json(&self) -> Json {
        self.clone().into_json()
    }

    pub fn into_json(self) -> Json {
        let ranges = Json::array(self.fields.iter().map(|f| {
            Json::object([
                ("name", f.name.into()),
                ("start", Json::int(f.start)),
                ("end", Json::int(f.end)),
            ])
        }));
        let values = Json::object(self.fields.into_iter().map(|f| (f.name, f.value)));
        Json::object(
            [
                ("protocol", self.protocol.name().into()),
                ("decoder_version", self.protocol.decoder_version().into()),
                ("support", self.support.into()),
                ("consumed", self.consumed.to_string().into()),
                ("fields", values),
                ("field_ranges", ranges),
                (
                    "issues",
                    Json::array(self.issues.into_iter().map(Json::from)),
                ),
            ]
            .into_iter()
            .chain(pcap_evidence_core::claims::members(FRAMING_CLAIMS)),
        )
    }
}
impl Protocol {
    pub const ALL: &'static [Self] = &[
        Self::Netflow9,
        Self::Ipfix,
        Self::Bgp,
        Self::Snmp,
        Self::Mqtt,
        Self::Ftp,
        Self::Tftp,
        Self::Pop3,
        Self::Imap,
        Self::Telnet,
        Self::Sip,
        Self::Rtp,
        Self::Pptp,
        Self::BacnetIp,
        Self::BacnetMstp,
        Self::Enip,
        Self::Goose,
        Self::SampledValues,
        Self::Mms,
        Self::S7,
        Self::HartIp,
        Self::FinsUdp,
        Self::FinsTcp,
        Self::Ads,
        Self::OpcUa,
        Self::Melsec,
        Self::Synchrophasor,
        Self::Ethercat,
        Self::Profinet,
        Self::Powerlink,
        Self::Stp,
        Self::Lldp,
        Self::Ieee802154,
        Self::Ptp,
        Self::SocketCan,
        Self::Smtp,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::Netflow9 => "netflow9",
            Self::Ipfix => "ipfix",
            Self::Bgp => "bgp",
            Self::Snmp => "snmp",
            Self::Mqtt => "mqtt",
            Self::Ftp => "ftp",
            Self::Tftp => "tftp",
            Self::Pop3 => "pop3",
            Self::Imap => "imap",
            Self::Telnet => "telnet",
            Self::Sip => "sip",
            Self::Rtp => "rtp",
            Self::Pptp => "pptp",
            Self::BacnetIp => "bacnet_ip",
            Self::BacnetMstp => "bacnet_mstp",
            Self::Enip => "enip_cip",
            Self::Goose => "goose",
            Self::SampledValues => "sampled_values",
            Self::Mms => "mms",
            Self::S7 => "s7",
            Self::HartIp => "hart_ip",
            Self::FinsUdp => "fins_udp",
            Self::FinsTcp => "fins_tcp",
            Self::Ads => "ads",
            Self::OpcUa => "opcua_tcp",
            Self::Melsec => "melsec_3e",
            Self::Synchrophasor => "c37118",
            Self::Ethercat => "ethercat",
            Self::Profinet => "profinet_rt",
            Self::Powerlink => "powerlink",
            Self::Stp => "stp",
            Self::Lldp => "lldp",
            Self::Ieee802154 => "ieee802154",
            Self::Ptp => "ptp",
            Self::SocketCan => "socketcan",
            Self::Smtp => "smtp",
        }
    }
    /// The structured field schema is selected by family, even when this
    /// particular message exposes only the outer envelope.
    pub fn decoder_version(self) -> &'static str {
        match self {
            Self::Netflow9
            | Self::Ipfix
            | Self::BacnetIp
            | Self::BacnetMstp
            | Self::Ieee802154
            | Self::Enip
            | Self::Mms
            | Self::S7
            | Self::Snmp
            | Self::Mqtt
            | Self::Sip
            | Self::Synchrophasor
            | Self::Rtp
            | Self::Ethercat
            | Self::Profinet
            | Self::Goose
            | Self::SampledValues
            | Self::Stp
            | Self::Ptp
            | Self::Lldp => "product-framing/3",
            _ => "product-framing/2",
        }
    }
    /// Maximum implemented support. Each message reports what it decoded.
    pub fn support(self) -> &'static str {
        match self {
            Self::Stp
            | Self::Powerlink
            | Self::Pptp
            | Self::Telnet
            | Self::BacnetIp
            | Self::BacnetMstp
            | Self::Ieee802154
            | Self::Enip
            | Self::Mms
            | Self::S7
            | Self::Snmp
            | Self::Mqtt
            | Self::Sip
            | Self::Synchrophasor
            | Self::Rtp
            | Self::OpcUa
            | Self::Netflow9
            | Self::Ipfix
            | Self::Lldp
            | Self::Ethercat
            | Self::Profinet
            | Self::Goose
            | Self::SampledValues
            | Self::HartIp
            | Self::FinsUdp
            | Self::FinsTcp
            | Self::Ads
            | Self::Tftp
            | Self::Ptp
            | Self::SocketCan
            | Self::Melsec => "implemented-partial",
            _ => "metadata-only",
        }
    }
    pub fn feature(self) -> &'static str {
        match self {
            Self::Netflow9
            | Self::Ipfix
            | Self::Stp
            | Self::Lldp
            | Self::Ptp
            | Self::SocketCan
            | Self::Ieee802154 => "standard",
            Self::Bgp
            | Self::Snmp
            | Self::Mqtt
            | Self::Ftp
            | Self::Tftp
            | Self::Pop3
            | Self::Imap
            | Self::Telnet
            | Self::Sip
            | Self::Rtp
            | Self::Smtp
            | Self::Pptp => "extensions",
            Self::BacnetIp
            | Self::BacnetMstp
            | Self::Enip
            | Self::Goose
            | Self::SampledValues
            | Self::Mms => "industrial",
            _ => "industrial-full",
        }
    }
    pub fn compiled(self) -> bool {
        match self.feature() {
            "standard" => cfg!(feature = "standard"),
            "extensions" => cfg!(feature = "extensions"),
            "industrial" => cfg!(feature = "industrial"),
            _ => cfg!(feature = "industrial-full"),
        }
    }
    pub fn transport(self) -> &'static str {
        use ProbeTransport::*;
        match self.transports() {
            [Udp] if self == Self::Ptp => "udp, link",
            [] => "link",
            [Tcp] => "tcp",
            [Udp] => "udp",
            _ => "tcp, udp",
        }
    }
    pub(crate) fn transports(self) -> &'static [ProbeTransport] {
        use ProbeTransport::*;
        match self {
            Self::Enip | Self::Sip | Self::Synchrophasor => &[Tcp, Udp],
            Self::Netflow9
            | Self::Ipfix
            | Self::Snmp
            | Self::Tftp
            | Self::Rtp
            | Self::BacnetIp
            | Self::Ptp
            | Self::FinsUdp => &[Udp],
            Self::BacnetMstp
            | Self::Goose
            | Self::SampledValues
            | Self::Ethercat
            | Self::Profinet
            | Self::Powerlink
            | Self::Stp
            | Self::Lldp
            | Self::SocketCan
            | Self::Ieee802154 => &[],
            _ => &[Tcp],
        }
    }
    /// Decode one UDP payload. The default checks PTP against its declared
    /// message length. For IPv6 captures use the IP-aware variant.
    pub fn decode_datagram(self, bytes: &[u8]) -> Result<Decoded> {
        self.decode_udp(bytes, false)
    }
    /// IPv6 PTP can carry two checksum correction bytes outside the message.
    pub fn decode_udp(self, bytes: &[u8], ipv6: bool) -> Result<Decoded> {
        if !self.transports().contains(&ProbeTransport::Udp) {
            return Err(Error::new(
                ErrorCode::UnsupportedTransport,
                0,
                "transport",
                "not a datagram decoder",
            ));
        }
        if self == Self::Ptp && self.compiled() {
            return self.checked(
                bytes,
                pcap_evidence_protocols::ptp::decode_udp(bytes, ipv6)?,
            );
        }
        if self == Self::Sip && self.compiled() {
            return self.checked(bytes, it::sip_datagram(bytes)?);
        }
        self.decode(bytes)
    }

    pub fn decode(self, bytes: &[u8]) -> Result<Decoded> {
        if !self.compiled() {
            return Err(Error::new(
                ErrorCode::UnsupportedTransport,
                0,
                "feature",
                "decoder feature disabled",
            ));
        }
        common::admit(bytes)?;
        let mut value = match self {
            Self::Netflow9 => it::netflow(bytes),
            Self::Ipfix => it::ipfix(bytes),
            Self::Bgp => it::bgp(bytes),
            Self::Snmp => it::snmp(bytes),
            Self::Mqtt => pcap_evidence_protocols::mqtt::Direction::default().decode(bytes),
            Self::Ftp => it::text_protocol(TextProtocol::Ftp, bytes),
            Self::Pop3 => it::text_protocol(TextProtocol::Pop3, bytes),
            Self::Imap => it::text_protocol(TextProtocol::Imap, bytes),
            Self::Tftp => it::tftp(bytes),
            Self::Telnet => it::telnet(bytes),
            Self::Sip => it::sip(bytes),
            Self::Rtp => it::rtp(bytes),
            Self::Pptp => it::pptp(bytes),
            Self::Stp => stp::frame::stp(bytes),
            Self::Ieee802154 => pcap_evidence_protocols::mac154::decode(bytes, false),
            Self::Ptp => pcap_evidence_protocols::ptp::decode(bytes),
            Self::SocketCan => pcap_evidence_protocols::socketcan::decode(bytes),
            Self::Smtp => pcap_evidence_protocols::smtp::decode(bytes),
            Self::Lldp => pcap_evidence_protocols::lldp::decode(bytes),
            Self::BacnetIp => bacnet::frame::bacnet_ip(bytes),
            Self::BacnetMstp => bacnet::frame::mstp(bytes),
            Self::Enip => cip::frame::enip(bytes),
            Self::Goose => iec61850::frame::iec61850(true, bytes),
            Self::SampledValues => iec61850::frame::iec61850(false, bytes),
            Self::Mms => iso::frame::mms(bytes),
            Self::S7 => match iso::frame::tpkt(bytes)? {
                iso::frame::TransportFrame::Cotp(frame) => Ok(frame),
                iso::frame::TransportFrame::Mms(frame) => return Self::Mms.checked(bytes, frame),
            },
            Self::HartIp => industrial::hart(bytes),
            Self::FinsUdp => industrial::fins_udp(bytes),
            Self::FinsTcp => industrial::fins_tcp(bytes),
            Self::Ads => industrial::ads(bytes),
            Self::OpcUa => opcua::frame::opc(bytes),
            Self::Melsec => industrial::melsec(bytes),
            Self::Synchrophasor => industrial::phasor(bytes),
            Self::Ethercat => fieldbus::frame::ethercat(bytes),
            Self::Profinet => fieldbus::frame::profinet(bytes),
            Self::Powerlink => fieldbus::frame::powerlink(bytes),
        }?;
        match self {
            Self::BacnetIp => bacnet::service::extend_bacnet_ip(bytes, &mut value)?,
            Self::Enip => cip::service::extend_enip(bytes, &mut value)?,
            _ => {}
        }
        self.checked(bytes, value)
    }
    pub(crate) fn checked(self, bytes: &[u8], value: Frame) -> Result<Decoded> {
        if value.consumed == 0
            || value.consumed > bytes.len()
            || value
                .fields
                .iter()
                .any(|f| f.start > f.end || f.end > value.consumed)
        {
            return Err(Error::new(
                ErrorCode::Invariant,
                0,
                "decoder",
                "invalid decoded extent",
            ));
        }
        let mut names = std::collections::BTreeSet::new();
        if value.fields.iter().any(|f| !names.insert(f.name)) {
            return Err(common::bad(
                "duplicate_field",
                "repeated semantic field requires explicit alternative representation",
            ));
        }
        Ok(Decoded::new(self, value))
    }
}

#[cfg(test)]
mod claims_tests {
    #[test]
    fn the_framing_claims_are_false_and_unique() {
        assert!(pcap_evidence_core::claims::all_false_and_unique(&[
            super::FRAMING_CLAIMS
        ]));
    }
}
