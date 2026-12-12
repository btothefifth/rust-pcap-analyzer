//! BACnet/IP and MS/TP NPDU/APDU, service tags and bounded BACnet/IP segmentation.
//! No serial acquisition, fabricated object catalog or unobserved property values.
use super::{service, value, Npdu, NpduDefect, NpduPart};
use crate::depth::{
    model::*,
    reassembly::{Outcome, Segment, Segments},
};
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, sha256, Error, Result};
use std::ops::Range;
#[derive(Clone, Debug)]
pub struct Tag {
    pub number: u32,
    pub context: bool,
    pub range: Range<usize>,
    /// For a constructed tag, the full interval between its two delimiters.
    pub value: Range<usize>,
    pub children: Vec<Tag>,
    pub boolean: Option<bool>,
}
impl Tag {
    pub(super) fn constructed(&self) -> bool {
        self.value.end < self.range.end
    }

    /// Context tags can carry arbitrary private bytes. Only the service grammar
    /// may give them a more specific interpretation.
    pub fn json(&self, b: &[u8]) -> Json {
        let raw = &b[self.value.clone()];
        let value = if self.constructed() {
            Json::array(self.children.iter().map(|c| c.json(b)))
        } else if let Some(v) = self.boolean {
            v.into()
        } else if self.context {
            value::redacted(raw)
        } else {
            match self.number {
                0 => Json::Null,
                2 | 9 if raw.len() <= 8 => {
                    uint(raw, false).map_or(Json::Null, |n| n.to_string().into())
                }
                3 if !raw.is_empty() && raw.len() <= 8 => {
                    signed(raw, false).map_or(Json::Null, |n| n.to_string().into())
                }
                12 if raw.len() == 4 => {
                    let n = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
                    Json::object([
                        ("object_type", (n >> 22).into()),
                        ("instance", (n & 0x3fffff).into()),
                    ])
                }
                _ => value::redacted(raw),
            }
        };
        Json::object([
            ("tag", self.number.into()),
            ("context", self.context.into()),
            ("value", value),
            ("start", self.range.start.to_string().into()),
            ("end", self.range.end.to_string().into()),
        ])
    }
}
pub fn tags(b: &[u8], start: usize, l: &Limits) -> Result<Vec<Tag>> {
    l.validate()?;
    if b.len() > l.input_bytes {
        return Err(Error::limit("depth_input"));
    }
    let (mut at, mut count) = (start, 0);
    let out = tag_list(b, &mut at, None, 0, &mut count, l)?;
    if at != b.len() {
        return Err(bad("bacnet_tags", at, "trailing tags"));
    }
    Ok(out)
}
fn tag_list(
    b: &[u8],
    at: &mut usize,
    closing: Option<u32>,
    depth: usize,
    count: &mut usize,
    l: &Limits,
) -> Result<Vec<Tag>> {
    if depth >= l.depth {
        return Err(Error::limit("bacnet_tag_depth"));
    }
    let mut out = Vec::new();
    while *at < b.len() {
        if *count >= l.elements {
            return Err(Error::limit("bacnet_tags"));
        }
        *count += 1;
        let begin = *at;
        let ctl = b[*at];
        *at += 1;
        let context = ctl & 8 != 0;
        let mut number = u32::from(ctl >> 4);
        let lvt = ctl & 7;
        if number == 15 {
            need(b, *at + 1, "bacnet_extended_tag")?;
            number = u32::from(b[*at]);
            *at += 1;
            if number == 255 {
                return Err(bad("bacnet_tag", begin, "reserved extended tag"));
            }
        }
        if context && lvt == 7 {
            if closing != Some(number) {
                return Err(bad("bacnet_closing_tag", begin, "mismatched closing tag"));
            }
            return Ok(out);
        }
        if context && lvt == 6 {
            let value_start = *at;
            let children = tag_list(b, at, Some(number), depth + 1, count, l)?;
            let value_end = children.last().map_or(value_start, |t| t.range.end);
            out.push(Tag {
                number,
                context,
                range: begin..*at,
                value: value_start..value_end,
                children,
                boolean: None,
            });
            continue;
        }
        if !context && lvt >= 6 {
            return Err(bad("bacnet_tag", begin, "application opening/closing form"));
        }
        let boolean = if !context && number == 1 {
            if lvt > 1 {
                return Err(bad("bacnet_bool", begin, "boolean LVT must be zero or one"));
            }
            Some(lvt != 0)
        } else {
            None
        };
        let length = if boolean.is_some() {
            0
        } else if lvt < 5 {
            usize::from(lvt)
        } else {
            need(b, *at + 1, "bacnet_length")?;
            let n = b[*at];
            *at += 1;
            match n {
                0..=253 => usize::from(n),
                254 => {
                    let n = usize::from(be16(b, *at)?);
                    *at += 2;
                    n
                }
                255 => {
                    let n = usize::try_from(be32(b, *at)?)
                        .map_err(|_| Error::limit("bacnet_length"))?;
                    *at += 4;
                    n
                }
            }
        };
        let end = at
            .checked_add(length)
            .ok_or_else(|| Error::limit("bacnet_length"))?;
        need(b, end, "bacnet_value")?;
        if !context {
            let valid = match number {
                0 => length == 0,
                1 => true,
                2 | 3 | 9 => (1..=4).contains(&length),
                4 => length == 4,
                5 => length == 8,
                7 => length >= 1, // character-set identifier
                8 => length >= 1 && b[*at] <= 7 && (length > 1 || b[*at] == 0),
                10..=12 => length == 4,
                _ => true,
            };
            if !valid {
                return Err(bad(
                    "bacnet_application_length",
                    begin,
                    "type length mismatch",
                ));
            }
        }
        out.push(Tag {
            number,
            context,
            range: begin..end,
            value: *at..end,
            children: Vec::new(),
            boolean,
        });
        *at = end;
    }
    if closing.is_some() {
        return Err(bad("bacnet_tags", *at, "missing closing tag"));
    }
    Ok(out)
}
#[derive(Clone, Debug)]
pub struct Apdu {
    pub at: usize,
    /// Digest of explicitly present NPDU addresses and forwarded BVLC origin.
    pub routing_identity: [u8; 32],
    pub kind: u8,
    pub invoke: Option<u8>,
    pub service: Option<u8>,
    pub sequence: Option<u8>,
    pub window: Option<u8>,
    pub more: bool,
    pub payload: Range<usize>,
}
pub fn apdu(b: &[u8]) -> Result<Apdu> {
    application(b)?.ok_or_else(|| bad("npdu", 1, "management message outside APDU path"))
}

/// BVLC and network management are valid envelopes outside this service subset.
pub(super) fn application(b: &[u8]) -> Result<Option<Apdu>> {
    need(b, 4, "bvlc")?;
    if b[0] != 0x81 {
        return Err(bad("bvlc", 0, "not BACnet IPv4"));
    }
    let end = usize::from(be16(b, 2)?);
    if end != b.len() {
        return Err(bad("bvlc", 2, "datagram length mismatch"));
    }
    let at = match b[1] {
        4 => 10,
        9..=11 => 4,
        0..=8 => return Ok(None),
        _ => return Err(bad("bvlc", 1, "unknown BVLC function")),
    };
    let net = network(b, at)?;
    let origin = (b[1] == 4).then(|| &b[4..10]);
    application_from_npdu(b, &net, origin)
}

pub(super) fn network(b: &[u8], at: usize) -> Result<Npdu> {
    super::npdu(b, at).map_err(|defect| match defect {
        NpduDefect::Short { part, .. } => truncated(
            b,
            match part {
                NpduPart::Header => "npdu",
                NpduPart::Destination => "npdu_destination",
                NpduPart::Source => "npdu_source",
                NpduPart::Hop => "hop_count",
            },
        ),
        NpduDefect::Version { at } => bad("npdu", at, "unsupported version"),
        NpduDefect::ReservedBits { at } => bad("npdu", at, "reserved control bits"),
        NpduDefect::EmptySource { at } => bad("npdu_source", at, "empty source address"),
    })
}

/// Keep offsets relative to the original unit. Only BVLC forwarding carries
/// an origin distinct from the addresses inside the NPDU.
pub(super) fn application_from_npdu(
    b: &[u8],
    net: &Npdu,
    origin: Option<&[u8]>,
) -> Result<Option<Apdu>> {
    let end = b.len();
    if net.network_message() {
        need(b, net.payload + 1, "npdu_payload")?;
        if b[net.payload] >= 0x80 {
            need(b, net.payload + 3, "npdu_vendor")?;
        }
        return Ok(None);
    }
    let mut routing = vec![u8::from(origin.is_some())];
    if let Some(origin) = origin {
        routing.extend_from_slice(origin);
    }
    for part in [&net.destination, &net.source] {
        routing.push(u8::from(part.is_some()));
        if let Some(range) = part {
            routing.extend_from_slice(&b[range.clone()]);
        }
    }
    let at = net.payload;
    need(b, at + 1, "apdu")?;
    let kind = b[at] >> 4;
    let segmented = b[at] & 8 != 0;
    let more = b[at] & 4 != 0;
    let Some(n) = super::apdu_header_len(b[at]) else {
        return Err(bad("apdu", at, "unknown PDU type"));
    };
    let reserved = match kind {
        0 => 0x01,
        3 => 0x03,
        4 => 0x0c,
        7 => 0x0e,
        _ => 0x0f,
    };
    if b[at] & reserved != 0 || more && !segmented {
        return Err(bad(
            "apdu_flags",
            at,
            "reserved flags or more without segmentation",
        ));
    }
    let (header, invoke, service, sequence, window) = match kind {
        0 => {
            need(b, at + n, "confirmed_request")?;
            // ASHRAE 135-2016 addendum bj, section 5. Code 5 also
            // covers larger APDUs, so keep the code without guessing a size.
            if b[at + 1] & 0x80 != 0 || b[at + 1] & 15 > 5 {
                return Err(bad(
                    "apdu_flags",
                    at + 1,
                    "reserved response capability encoding",
                ));
            }
            (
                n,
                Some(b[at + 2]),
                Some(b[at + n - 1]),
                if segmented { Some(b[at + 3]) } else { None },
                if segmented { Some(b[at + 4]) } else { None },
            )
        }
        1 => {
            need(b, at + n, "unconfirmed_request")?;
            (n, None, Some(b[at + 1]), None, None)
        }
        2 | 5 => {
            need(b, at + n, "ack_or_error")?;
            (n, Some(b[at + 1]), Some(b[at + 2]), None, None)
        }
        3 => {
            need(b, at + n, "complex_ack")?;
            (
                n,
                Some(b[at + 1]),
                Some(b[at + n - 1]),
                if segmented { Some(b[at + 2]) } else { None },
                if segmented { Some(b[at + 3]) } else { None },
            )
        }
        4 => {
            need(b, at + n, "segment_ack")?;
            (n, Some(b[at + 1]), None, Some(b[at + 2]), Some(b[at + 3]))
        }
        _ => {
            need(b, at + n, "reject_abort")?;
            (n, Some(b[at + 1]), None, None, None)
        }
    };
    if matches!((kind, service), (2, Some(12 | 14)) | (3, Some(15))) {
        return Err(bad(
            "bacnet_ack",
            at,
            "incompatible service acknowledgment type",
        ));
    }
    if window.is_some_and(|w| w == 0 || w > 127) {
        return Err(bad("bacnet_segment_window", at, "window outside 1..127"));
    }
    if matches!(kind, 2 | 4 | 6 | 7) && at + header != end {
        return Err(bad("apdu", at + header, "trailing fixed-PDU data"));
    }
    Ok(Some(Apdu {
        at,
        routing_identity: sha256::digest(&routing),
        kind,
        invoke,
        service,
        sequence,
        window,
        more,
        payload: at + header..end,
    }))
}
pub fn decode(bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
    let b = bytes.data();
    let mut r = Report::new("bacnet_ip", bytes, l)?;
    let Some(a) = application(b)? else {
        r.note(
            Status::Unsupported,
            "management_message_outside_apdu_subset",
            1,
            b.len(),
        )?;
        return Ok(r);
    };
    report_service(&mut r, b, &a, l)?;
    Ok(r)
}

/// A single legacy MS/TP frame. Do not feed segments into an IP session.
pub fn mstp(bytes: &EvidenceBytes, l: &Limits) -> Result<Report> {
    let mut r = Report::new("bacnet_mstp", bytes, l)?;
    let b = bytes.data();
    r.charge(b.len())?;
    let message = super::mstp::read(b)?;
    for f in message.fields {
        r.add(f.name, f.value, f.range, f.basis)?;
    }
    for note in message.notes {
        r.note(note.status, note.code, note.range.start, note.range.end)?;
    }
    if let Some(a) = message.apdu {
        report_service(&mut r, &b[..a.payload.end], &a, l)?;
    }
    Ok(r)
}

fn report_service(r: &mut Report, b: &[u8], a: &Apdu, l: &Limits) -> Result<()> {
    r.u("apdu_type", u64::from(a.kind), a.at..a.at + 1)?;
    r.charge(a.payload.len())?;
    let observation = service::observe(b, a, l)?;
    for f in observation.fields {
        let name = match (a.kind, f.name) {
            (1, "object_instance") => "device_instance",
            (_, "device_instance_low") => "device_low",
            (_, "device_instance_high") => "device_high",
            (_, "maximum_apdu") => "max_apdu",
            (_, "property_identifier") => "property_id",
            (_, "property_array_index") => "array_index",
            (_, "write_priority") => "priority",
            _ => f.name,
        };
        r.add(name, f.value, f.range, f.basis)?;
    }
    if let Some(tree) = observation.tags {
        r.add(
            "service_tags",
            Json::array(tree.iter().map(|t| t.json(b))),
            a.payload.clone(),
            "bacnet_service_tag_structure",
        )?;
    }
    if let Some(note) = observation.disposition.note() {
        r.note(note.0, note.1, a.payload.start, a.payload.end)?;
    }
    Ok(())
}
/// Bound to an explicit transport generation/direction. Does not join invoke IDs
/// from unrelated clients, network numbers, or re-used transactions.
pub struct Session {
    segments: Segments,
}
impl Session {
    pub fn new(l: Limits) -> Result<Self> {
        Ok(Self {
            segments: Segments::new(l)?,
        })
    }
    /// Drops every segmented message assembled under `scope`.
    pub fn forget(&mut self, scope: &str) {
        self.segments.cut_prefix(&format!(
            "{}:",
            sha256::hex(&sha256::digest(scope.as_bytes()))
        ));
    }
    pub fn push(&mut self, scope: &str, bytes: &EvidenceBytes, frame: u64) -> Result<Outcome> {
        if scope.len() > 512 {
            return Err(Error::limit("bacnet_scope"));
        }
        let a = apdu(bytes.data())?;
        let seq = a
            .sequence
            .ok_or_else(|| bad("bacnet_segment", a.at, "unsegmented APDU"))?;
        if !matches!(a.kind, 0 | 3) {
            return Err(bad("bacnet_segment", a.at, "not segmented service data"));
        }
        let key = format!(
            "{}{}",
            transaction_key(
                scope,
                a.kind,
                a.invoke.unwrap_or(255),
                a.service.unwrap_or(255)
            ),
            sha256::hex(&a.routing_identity)
        );
        self.segments.push(
            &key,
            Segment {
                ordinal: u64::from(seq),
                first: seq == 0,
                final_segment: !a.more,
                bytes: bytes.slice(a.payload)?,
                frame,
            },
        )
    }
    /// Retire every logical address under this transport/transaction boundary.
    pub fn cut(&mut self, scope: &str, kind: u8, invoke: u8, service: u8) {
        self.segments
            .cut_prefix(&transaction_key(scope, kind, invoke, service));
    }
    /// Retire only the transaction and routing identity carried by this datagram.
    pub fn cut_addressed(&mut self, scope: &str, datagram: &[u8]) -> Result<()> {
        let a = apdu(datagram)?;
        let key = format!(
            "{}{}",
            transaction_key(
                scope,
                a.kind,
                a.invoke.unwrap_or(255),
                a.service.unwrap_or(255)
            ),
            sha256::hex(&a.routing_identity)
        );
        self.segments.cut(&key, "explicit_bacnet_scope_boundary");
        Ok(())
    }
}
fn transaction_key(scope: &str, kind: u8, invoke: u8, service: u8) -> String {
    // Fixed-size keys preserve the segment owner's key budget even for the
    // longest NPDU addresses. Separators cannot alias caller-provided scopes.
    format!(
        "{}:{kind}:{invoke}:{service}:",
        sha256::hex(&sha256::digest(scope.as_bytes()))
    )
}
