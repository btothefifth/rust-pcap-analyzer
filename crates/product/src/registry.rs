//! Additional trusted in-process analyzers. No consensus and no port-only identity.
use crate::protocols::{Decoded, Protocol, MAX_FRAME};
use pcap_evidence::protocol::{ProbeInput, ProbeResult, ProbeStrength, ProbeTransport};
use pcap_evidence_core::{provenance::EvidenceBytes, Error, ErrorCode, Result};
use pcap_evidence_stream::{
    plugin::{
        AnalyzerLimits, AnalyzerPlugin, DatagramAnalyzer, DatagramInput, Output, ProtocolDetector,
        StreamAnalyzer, StreamInput,
    },
    Registry, StreamConfig,
};

/// Product profiles may include more detectors than the stream-only default.
pub fn stream_config() -> StreamConfig {
    StreamConfig {
        max_detectors: 64,
        ..StreamConfig::default()
    }
}

pub fn registry(c: &StreamConfig, profile: &str) -> Result<Registry> {
    if !["it-light", "it-full", "ics-core", "ics-full"].contains(&profile) {
        return Err(Error::new(
            ErrorCode::Usage,
            0,
            "profile",
            "unknown analysis profile",
        ));
    }
    let mut r = Registry::builtins(c)?;
    for &p in Protocol::ALL {
        let include = match profile {
            "it-light" => p.feature() == "standard",
            "it-full" => ["standard", "extensions"].contains(&p.feature()),
            "ics-core" => p.feature() != "industrial-full" && p.feature() != "extensions",
            _ => true,
        };
        if include && p.compiled() && !p.transports().is_empty() {
            r.register(Box::new(FramingPlugin(p)))?;
        }
    }
    Ok(r)
}
pub fn signature(p: Protocol, b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    match p {
        Protocol::Bgp => b.len() >= 16 && b[..16].iter().all(|x| *x == 0xff),
        Protocol::Netflow9 => b.starts_with(&[0, 9]),
        Protocol::Ipfix => b.starts_with(&[0, 10]),
        Protocol::Mqtt => pcap_evidence_protocols::mqtt::connect_prefix(b),
        Protocol::Snmp => b[0] == 0x30,
        Protocol::BacnetIp => b[0] == 0x81,
        Protocol::Enip => pcap_evidence_protocols::cip::frame::command_prefix(b),
        Protocol::Mms => (0xa0..=0xad).contains(&b[0]),
        Protocol::S7 => b.starts_with(&[3, 0]),
        Protocol::HartIp => pcap_evidence_protocols::industrial::hart_signature(b),
        Protocol::FinsTcp => b.starts_with(b"FINS"),
        Protocol::FinsUdp => b.len() >= 3 && b[0] & 0x80 != 0 && b[1] == 0 && b[2] <= 7,
        Protocol::Ads => b.starts_with(&[0, 0]),
        Protocol::OpcUa => pcap_evidence_protocols::opcua::frame::message_prefix(b),
        Protocol::Melsec => b.starts_with(&[0x50, 0]) || b.starts_with(&[0xd0, 0]),
        Protocol::Synchrophasor => b[0] == 0xaa,
        Protocol::Rtp => b[0] >> 6 == 2,
        Protocol::Tftp => b.len() >= 2 && b[0] == 0 && (1..=6).contains(&b[1]),
        Protocol::Pptp => b.len() >= 8 && b[4..8] == [0x1a, 0x2b, 0x3c, 0x4d],
        // Escaped IAC alone is also a BGP marker; initial detection needs a command.
        Protocol::Telnet => b[0] == 0xff && b.get(1).is_some_and(|v| (240..=254).contains(v)),
        // A completed command/status line must validate before matching.
        Protocol::Ftp | Protocol::Pop3 | Protocol::Imap => true,
        Protocol::Sip => pcap_evidence_protocols::it::sip_signature(b),
        _ => false,
    }
}
pub struct FramingPlugin(pub Protocol);
impl FramingPlugin {
    fn supports(&self, transport: ProbeTransport) -> bool {
        self.0.compiled() && self.0.transports().contains(&transport)
    }
}
impl ProtocolDetector for FramingPlugin {
    fn protocol(&self) -> &'static str {
        self.0.name()
    }
    fn detect(&self, i: &ProbeInput<'_>) -> ProbeResult {
        use pcap_evidence_protocols::{cip, industrial, it, mqtt, opcua, smtp};
        if !self.supports(i.transport) {
            return ProbeResult::NoMatch;
        }
        let ports = [i.source_port, i.destination_port];
        let b = i.prefix;
        let early = match self.0 {
            Protocol::Smtp => return smtp::probe(i),
            Protocol::Ptp => return pcap_evidence_protocols::ptp::probe(i),
            Protocol::Snmp => return it::snmp_probe(i),
            Protocol::Sip => return it::sip_probe(i),
            Protocol::Synchrophasor => return industrial::phasor_probe(b),
            Protocol::Rtp => return it::rtp_probe(i),
            Protocol::Netflow9 | Protocol::Ipfix => {
                return it::flow_probe(i, self.0 == Protocol::Ipfix)
            }
            Protocol::Enip
                if i.transport == ProbeTransport::Udp && !cip::frame::discovery_header(b) =>
            {
                return ProbeResult::NoMatch
            }
            Protocol::FinsUdp if !ports.contains(&9600) && !industrial::fins_command(b) => {
                return ProbeResult::NoMatch
            }
            Protocol::Mqtt if mqtt::connect_prefix(b) => {
                Some(("mqtt_named_connect_prefix", b.len().min(12)))
            }
            Protocol::Mqtt if ports.contains(&1883) && mqtt::publish_prefix(b) => {
                Some(("mqtt_publish_prefix", b.len()))
            }
            Protocol::OpcUa if opcua::frame::chunk_prefix(b) => {
                Some(("ua_tcp_chunk_header", b.len().min(32)))
            }
            Protocol::Mqtt if ports.contains(&1883) => None,
            Protocol::Mqtt => return ProbeResult::NoMatch,
            _ if !signature(self.0, b) => return ProbeResult::NoMatch,
            _ => None,
        };
        if let Some((reason, examined_bytes)) = early {
            return ProbeResult::Match {
                protocol: self.0.name(),
                strength: ProbeStrength::HeaderStructure,
                examined_bytes,
                reason,
            };
        }
        let extent = if self.0 == Protocol::Mms {
            pcap_evidence_protocols::iso::frame::mms_prefix(i.prefix)
        } else {
            self.0.decode(i.prefix).map(|d| d.consumed)
        };
        match extent {
            Ok(examined_bytes) => ProbeResult::Match {
                protocol: self.0.name(),
                strength: ProbeStrength::HeaderStructure,
                examined_bytes,
                reason: "validated_envelope_candidate_not_endpoint_or_full_semantic_proof",
            },
            Err(e) if e.code == ErrorCode::Truncated && i.prefix.len() < MAX_FRAME => {
                ProbeResult::NeedMore {
                    minimum_total: i.prefix.len() + 1,
                }
            }
            _ => ProbeResult::NoMatch,
        }
    }
}
impl AnalyzerPlugin for FramingPlugin {
    fn detect_datagram(&self, input: &ProbeInput<'_>) -> ProbeResult {
        if input.transport != ProbeTransport::Udp || !self.supports(input.transport) {
            return ProbeResult::NoMatch;
        }
        if self.0 == Protocol::Rtp {
            return pcap_evidence_protocols::it::rtp_datagram_probe(input);
        }
        self.detect(input)
    }
    fn stream(&self, l: AnalyzerLimits) -> Option<Box<dyn StreamAnalyzer>> {
        if !self.supports(ProbeTransport::Tcp) {
            None
        } else {
            Some(Box::new(Stream {
                p: self.0,
                limit: l.max_buffer_bytes.min(MAX_FRAME),
                pending: EvidenceBytes::default(),
                offset: None,
                work: 0,
                work_limit: l.max_work_bytes,
                failed: false,
                cotp: Default::default(),
                mqtt: Default::default(),
                smtp: Default::default(),
            }))
        }
    }
    fn datagram(&self, l: AnalyzerLimits) -> Option<Box<dyn DatagramAnalyzer>> {
        if !self.supports(ProbeTransport::Udp) {
            None
        } else {
            Some(Box::new(Datagram {
                p: self.0,
                limit: l.max_buffer_bytes.min(MAX_FRAME),
            }))
        }
    }
}
struct Stream {
    p: Protocol,
    limit: usize,
    pending: EvidenceBytes,
    offset: Option<i64>,
    work: usize,
    work_limit: usize,
    failed: bool,
    cotp: pcap_evidence_protocols::iso::frame::SegmentState,
    mqtt: pcap_evidence_protocols::mqtt::Direction,
    smtp: pcap_evidence_protocols::smtp::Direction,
}
enum Unit {
    Message(Decoded),
    Rejected(Error),
    Continuation,
}

impl Stream {
    fn next_unit(&mut self, cursor: usize) -> Result<(usize, Unit)> {
        let remaining = &self.pending.data()[cursor..];
        let decoded = match self.p {
            Protocol::S7 => {
                if let Some(length) = self.cotp.final_continuation(remaining)? {
                    return Ok((length, Unit::Continuation));
                }
                self.p.decode(remaining)?
            }
            Protocol::Mms => {
                let unit = pcap_evidence_protocols::iso::frame::mms_unit(remaining)?;
                match unit.interpretation {
                    Ok(frame) => self.p.checked(remaining, frame)?,
                    Err(e) if e.code == ErrorCode::ProtocolFraming => {
                        return Ok((unit.consumed, Unit::Rejected(e)))
                    }
                    Err(e) => return Err(e),
                }
            }
            Protocol::Mqtt => self.p.checked(remaining, self.mqtt.decode(remaining)?)?,
            Protocol::Smtp => self.p.checked(remaining, self.smtp.decode(remaining)?)?,
            _ => self.p.decode(remaining)?,
        };
        Ok((decoded.consumed, Unit::Message(decoded)))
    }
    fn drain(&mut self, out: &mut Output<'_>, final_input: bool) -> Result<()> {
        let mut cursor = 0;
        let result = (|| {
            while cursor < self.pending.len() && !self.failed {
                if self.work >= self.work_limit {
                    return Err(Error::limit("plugin_work"));
                }
                let decoded = self.next_unit(cursor);
                let remaining = &self.pending.data()[cursor..];
                // Successful framers inspect their consumed prefix. An incomplete
                // or rejected attempt may scan all available bytes; charge it too.
                let attempted = decoded.as_ref().map_or(remaining.len(), |(len, _)| *len);
                self.work = self
                    .work
                    .checked_add(attempted)
                    .filter(|work| *work <= self.work_limit)
                    .ok_or_else(|| Error::limit("plugin_work"))?;
                match decoded {
                    Ok((length, decoded)) => {
                        let at = self.offset.unwrap_or(0);
                        let end = at
                            .checked_add(length as i64)
                            .ok_or_else(|| Error::limit("stream_offset"))?;
                        let bytes = self.pending.slice(cursor..cursor + length)?;
                        match decoded {
                            Unit::Message(d) => {
                                out.message(
                                    d.protocol.name(),
                                    &bytes,
                                    Some((at, end)),
                                    d.into_json(),
                                    None,
                                    true,
                                )?;
                            }
                            Unit::Continuation => {
                                out.issue(self.p.name(), "cotp_segmented_tsdu_end_opaque", &bytes)?
                            }
                            Unit::Rejected(error) => {
                                out.error_issue(self.p.name(), &error, &bytes)?
                            }
                        }
                        cursor += length;
                        self.offset = Some(end);
                    }
                    Err(e) if e.code == ErrorCode::Truncated && !final_input => break,
                    // A budget failure aborts the capture (the stream
                    // contract); it is never a protocol issue.
                    Err(e) if e.code == ErrorCode::LimitExceeded => return Err(e),
                    Err(e) => {
                        out.error_issue(
                            self.p.name(),
                            &e,
                            &self.pending.slice(cursor..self.pending.len())?,
                        )?;
                        cursor = self.pending.len();
                        self.failed = true;
                    }
                }
            }
            Ok(())
        })();
        // Preserve progress even if a later frame exhausts a budget or its sink
        // fails. Copy the unconsumed tail once, rather than once per frame.
        if cursor != 0 {
            self.pending = self.pending.slice(cursor..self.pending.len())?;
        }
        result
    }
}
impl StreamAnalyzer for Stream {
    fn push(&mut self, i: &StreamInput<'_>, out: &mut Output<'_>) -> Result<()> {
        if self.failed {
            return Ok(());
        }
        if let Some(at) = self.offset {
            if at.checked_add(self.pending.len() as i64) != Some(i.offset) {
                self.gap("noncontiguous_analyzer_input", out)?;
            }
        }
        if self.offset.is_none() {
            if self.p == Protocol::Smtp && !i.start_anchored {
                self.failed = true;
                return out.issue(self.p.name(), "smtp_unanchored_direction_opaque", i.bytes);
            }
            self.offset = Some(i.offset);
        }
        // Chunks are bounded by the engine. Process in smaller pieces to avoid retaining a whole stream.
        let mut pos = 0;
        while pos < i.bytes.len() {
            let room = self.limit.saturating_sub(self.pending.len());
            if room == 0 {
                // A unit that does not end within the plugin buffer cannot be
                // framed; this stream's framing ends with that finding.
                out.issue(
                    self.p.name(),
                    "application_frame_exceeds_plugin_bytes",
                    &self.pending,
                )?;
                self.pending = EvidenceBytes::default();
                self.failed = true;
                break;
            }
            let n = room.min(i.bytes.len() - pos);
            self.pending
                .append(&i.bytes.slice(pos..pos + n)?, self.limit)?;
            pos += n;
            self.drain(out, false)?;
            if self.failed {
                break;
            }
        }
        Ok(())
    }
    fn gap(&mut self, reason: &str, out: &mut Output<'_>) -> Result<()> {
        if !self.pending.is_empty() {
            out.issue(self.p.name(), format!("state_cut:{reason}"), &self.pending)?;
        }
        self.pending = EvidenceBytes::default();
        self.offset = None;
        self.failed = false;
        self.cotp = Default::default();
        self.mqtt = Default::default();
        self.smtp = Default::default();
        Ok(())
    }
    fn finish(&mut self, out: &mut Output<'_>) -> Result<()> {
        self.drain(out, true)
    }
    fn retained_bytes(&self) -> usize {
        self.pending.len()
    }
}
struct Datagram {
    p: Protocol,
    limit: usize,
}
impl DatagramAnalyzer for Datagram {
    fn analyze(&mut self, i: &DatagramInput<'_>, out: &mut Output<'_>) -> Result<()> {
        if i.bytes.len() > self.limit {
            return out.issue(
                self.p.name(),
                "application_frame_exceeds_plugin_bytes",
                i.bytes,
            );
        }
        let d = self
            .p
            .decode_udp(i.bytes.data(), out.context.source.address.is_ipv6())?;
        let consumed = d.consumed;
        let bytes = i.bytes.slice(0..consumed)?;
        out.message(self.p.name(), &bytes, None, d.into_json(), None, true)?;
        if consumed != i.bytes.len() && self.p != Protocol::Ptp {
            out.issue(
                self.p.name(),
                "trailing_datagram_bytes_not_interpreted",
                &i.bytes.slice(consumed..i.bytes.len())?,
            )?;
        }
        Ok(())
    }
    fn retained_bytes(&self) -> usize {
        0
    }
}
