//! An allowlist from RFC 3954 §8 and the IANA IPFIX registry. Unknown and
//! enterprise-specific fields retain only their descriptors and byte ranges.
use super::{templates::Role, Version};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Format {
    Number(&'static str),
    Address(&'static str),
    Scope(&'static str),
    Opaque,
    WrongWidth,
}

impl Format {
    pub(super) fn select(
        v: Version,
        role: Role,
        id: u16,
        enterprise: Option<u32>,
        length: u16,
    ) -> Self {
        if enterprise.is_some() {
            return Self::Opaque;
        }
        if role == Role::Scope && v == Version::V9 {
            return Self::Scope(match id {
                1 => "system",
                2 => "interface",
                3 => "line_card",
                4 => "cache",
                5 => "template",
                _ => "unknown_scope",
            });
        }
        let ipfix = v == Version::Ipfix;
        let reduced = |width| if ipfix { 1..=width } else { width..=width };
        // Addresses and dateTime fields do not allow reduced-size encoding.
        let (name, allowed) = match id {
            1 => ("octet_delta_count", 1..=8),
            2 => ("packet_delta_count", 1..=8),
            3 => ("flow_delta_count", 1..=8),
            4 => ("protocol_identifier", 1..=1),
            5 => ("ip_class_of_service", 1..=1),
            6 => ("tcp_control_bits", 1..=if ipfix { 2 } else { 1 }),
            7 => ("source_transport_port", reduced(2)),
            8 => ("source_ipv4_address", 4..=4),
            9 => ("source_ipv4_prefix_length", 1..=1),
            10 => ("ingress_interface", 1..=4),
            11 => ("destination_transport_port", reduced(2)),
            12 => ("destination_ipv4_address", 4..=4),
            13 => ("destination_ipv4_prefix_length", 1..=1),
            14 => ("egress_interface", 1..=4),
            15 => ("ip_next_hop_ipv4_address", 4..=4),
            21 => ("flow_end_sys_uptime_ms", reduced(4)),
            22 => ("flow_start_sys_uptime_ms", reduced(4)),
            23 => ("post_octet_delta_count", 1..=8),
            24 => ("post_packet_delta_count", 1..=8),
            27 => ("source_ipv6_address", 16..=16),
            28 => ("destination_ipv6_address", 16..=16),
            29 => ("source_ipv6_prefix_length", 1..=1),
            30 => ("destination_ipv6_prefix_length", 1..=1),
            34 => ("sampling_interval", reduced(4)),
            35 => ("sampling_algorithm", 1..=1),
            40 => ("exported_octet_total_count", 1..=8),
            41 if !ipfix => ("exported_packet_total_count", 1..=8),
            42 if !ipfix => ("exported_flow_total_count", 1..=8),
            41 => ("exported_message_total_count", 1..=8),
            42 => ("exported_flow_record_total_count", 1..=8),
            85 if ipfix => ("octet_total_count", 1..=8),
            86 if ipfix => ("packet_total_count", 1..=8),
            149 if ipfix => ("observation_domain_id", 1..=4),
            150 if ipfix => ("flow_start_unix_seconds", 4..=4),
            151 if ipfix => ("flow_end_unix_seconds", 4..=4),
            152 if ipfix => ("flow_start_unix_milliseconds", 8..=8),
            153 if ipfix => ("flow_end_unix_milliseconds", 8..=8),
            161 if ipfix => ("flow_duration_milliseconds", 1..=4),
            162 if ipfix => ("flow_duration_microseconds", 1..=4),
            _ => return Self::Opaque,
        };
        if !allowed.contains(&length) {
            Self::WrongWidth
        } else if matches!(id, 8 | 12 | 15 | 27 | 28) {
            Self::Address(name)
        } else {
            Self::Number(name)
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Number(name) | Self::Address(name) | Self::Scope(name) => name,
            Self::Opaque => "opaque",
            Self::WrongWidth => "unsupported_width",
        }
    }

    pub(super) fn visible(self, b: &[u8]) -> Option<String> {
        match self {
            Self::Number(_) => Some(
                b.iter()
                    .fold(0u64, |n, &x| (n << 8) | u64::from(x))
                    .to_string(),
            ),
            Self::Address(_) => documentation_address(b),
            _ => None,
        }
    }
}

fn documentation_address(b: &[u8]) -> Option<String> {
    if let Ok(bytes) = <[u8; 4]>::try_from(b) {
        let ip = Ipv4Addr::from(bytes);
        return ip.is_documentation().then(|| ip.to_string());
    }
    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?);
    // RFC 3849 and RFC 9637 reserve 2001:db8::/32 and 3fff::/20.
    let [a, b, ..] = ip.segments();
    ((a == 0x2001 && b == 0xdb8) || (a == 0x3fff && b < 0x1000)).then(|| ip.to_string())
}
