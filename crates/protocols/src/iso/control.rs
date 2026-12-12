//! X.224 (11/95) §§13.2–13.6 control headers within a complete RFC 1006
//! TPKT. All offsets include the TPKT header. No association state is inferred.
use crate::{
    depth::{model::hex, Report, Status},
    framing::{be16, item::Item, over_bound, service::add, Frame},
    report::digest,
};
use pcap_evidence_core::{depth::bad, json::Json, Error, Result};
use std::ops::Range;

const MAX_PARAMETERS: usize = 64;

#[derive(Clone, Copy)]
enum Header {
    Cr(u8),
    Cc(u8),
    Dr(u8),
    Dc,
}

impl Header {
    fn name(self) -> &'static str {
        match self {
            Self::Cr(_) => "connection_request",
            Self::Cc(_) => "connection_confirm",
            Self::Dr(_) => "disconnect_request",
            Self::Dc => "disconnect_confirm",
        }
    }

    fn issue(self) -> Option<(&'static str, Range<usize>)> {
        match self {
            Self::Cr(c) | Self::Cc(c) if c >> 4 != 0 => Some(("nonzero_transport_class", 10..11)),
            Self::Dr(4..) => Some(("cotp_disconnect_reason_outside_class_zero", 10..11)),
            // The envelope is recognizable, but X.224 §13.6 excludes DC from class 0.
            Self::Dc => Some(("cotp_dc_outside_class_zero", 5..6)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Layout {
    Size(u8),
    Calling,
    Called,
    Responding,
    Opaque,
}

impl Layout {
    fn name(self) -> &'static str {
        match self {
            Self::Size(_) => "tpdu_size",
            Self::Calling => "calling_tsap",
            Self::Called => "called_tsap",
            Self::Responding => "responding_tsap",
            Self::Opaque => "opaque",
        }
    }

    fn issue(self) -> Option<&'static str> {
        match self {
            Self::Size(12 | 13) => Some("cotp_tpdu_size_outside_class_zero"),
            Self::Opaque => Some("cotp_parameter_opaque"),
            _ => None,
        }
    }
}

struct Parameter<'a> {
    at: usize,
    code: u8,
    value: &'a [u8],
    layout: Layout,
}

impl<'a> Parameter<'a> {
    fn read(header: Header, b: &'a [u8], at: usize) -> Result<Self> {
        let [code, len, ..] = b[at..] else {
            return Err(bad("cotp_parameter", at, "incomplete code and length"));
        };
        let value = b
            .get(at + 2..at + 2 + usize::from(len))
            .ok_or_else(|| bad("cotp_parameter", at + 1, "parameter exceeds header"))?;
        let layout = match (header, code) {
            (Header::Cr(0) | Header::Cc(0), 0xc0) => match value {
                [exponent @ 7..=13] => Layout::Size(*exponent),
                _ => return Err(bad("cotp_tpdu_size", at + 1, "invalid size parameter")),
            },
            (Header::Cr(0) | Header::Cc(0), 0xc1) => Layout::Calling,
            (Header::Cr(0), 0xc2) => Layout::Called,
            (Header::Cc(0), 0xc2) => Layout::Responding,
            _ => Layout::Opaque,
        };
        Ok(Self {
            at,
            code,
            value,
            layout,
        })
    }

    fn end(&self) -> usize {
        self.at + 2 + self.value.len()
    }

    fn json(&self, include_raw: bool) -> Json {
        let at = self.at;
        let mut item = Item::default();
        item.add("code", self.code, at..at + 1);
        item.add("name", self.layout.name(), at..at + 1);
        item.add("length", self.value.len() as u8, at + 1..at + 2);
        let range = at + 2..self.end();
        match self.layout {
            Layout::Size(exponent) => {
                item.add("tpdu_size_exponent", exponent, range.clone());
                item.add("tpdu_size_bytes", 1u16 << exponent, range.clone());
            }
            _ if !range.is_empty() => item.add("value_sha256", digest(self.value), range.clone()),
            _ => {}
        }
        if include_raw {
            // Legacy depth only. A nil selector is evidenced by its length octet.
            let raw_range = if range.is_empty() {
                at + 1..at + 2
            } else {
                range
            };
            item.add("value_hex", hex(self.value), raw_range);
        }
        item.finish(at..self.end(), crate::claims::CONNECTION_CONTEXT)
    }
}

pub(super) struct Control<'a> {
    code: u8,
    header: Header,
    destination: u16,
    source: u16,
    parameters: Vec<Parameter<'a>>,
    header_end: usize,
    consumed: usize,
}

/// The caller has checked 7 <= header_end = 5 + LI <= b.len() and confined
/// b to the first complete TPKT. A fault inside LI cannot need more TCP bytes.
pub(super) fn parse(b: &[u8], header_end: usize, limit: usize) -> Result<Control<'_>> {
    let code = b[5];
    let fixed_end = if code == 0xc0 { 10 } else { 11 };
    if b[4] == 255 || header_end < fixed_end {
        return Err(bad("cotp", 4, "invalid control length indicator"));
    }
    let header = match code {
        0xe0 => Header::Cr(b[10]),
        0xd0 => Header::Cc(b[10]),
        0x80 => Header::Dr(b[10]),
        0xc0 => Header::Dc,
        _ => return Err(bad("cotp", 5, "invalid code or nonzero class-zero credit")),
    };
    let destination = be16(b, 6);
    match header {
        Header::Cr(_) if destination != 0 => {
            return Err(bad("cotp", 6, "nonzero CR destination reference"));
        }
        Header::Cr(1..=15) | Header::Cc(1..=15) => {
            return Err(bad("cotp", 10, "nonzero class-zero option bits"));
        }
        Header::Dr(_) | Header::Dc if header_end < b.len() => {
            return Err(bad("cotp", header_end, "unexpected disconnect payload"));
        }
        _ => {}
    }
    // Retain every occurrence in order, without claiming which value was used.
    let mut at = fixed_end;
    let mut parameters = Vec::new();
    while at < header_end {
        if parameters.len() >= limit {
            return Err(Error::limit("cotp_parameters"));
        }
        if parameters.len() >= MAX_PARAMETERS {
            return Err(over_bound("cotp_parameters", MAX_PARAMETERS));
        }
        let parameter = Parameter::read(header, &b[..header_end], at)?;
        at = parameter.end();
        parameters.push(parameter);
    }
    Ok(Control {
        code,
        header,
        destination,
        source: be16(b, 8),
        parameters,
        header_end,
        consumed: b.len(),
    })
}

impl Control<'_> {
    pub(super) fn frame(&self) -> Frame {
        let mut d = Frame::new(self.consumed)
            .num("tpkt_length", self.consumed as u64, 2, 4)
            .num("cotp_length_indicator", (self.header_end - 5) as u64, 4, 5)
            .num("tpdu_type", self.code, 5, 6)
            .text("cotp_control", self.header.name(), 5, 6)
            .num("destination_reference", self.destination, 6, 8)
            .num("source_reference", self.source, 8, 10);
        d.issues.push("cotp_control_only");
        match self.header {
            Header::Cr(c) | Header::Cc(c) => {
                d = d
                    .num("class_option", c, 10, 11)
                    .num("transport_class", c >> 4, 10, 11);
            }
            Header::Dr(reason) => d = d.num("disconnect_reason", reason, 10, 11),
            Header::Dc => {}
        }
        if let Some((issue, _)) = self.header.issue() {
            d.issues.push(issue);
        } else {
            d.support = "implemented-partial";
        }
        if let Some(first) = self.parameters.first() {
            for parameter in &self.parameters {
                if let Some(issue) = parameter.layout.issue() {
                    if !d.issues.contains(&issue) {
                        d.issues.push(issue);
                    }
                }
            }
            add(
                &mut d,
                "cotp_parameters",
                Json::array(self.parameters.iter().map(|p| p.json(false))),
                first.at,
                self.header_end,
            );
        }
        if self.header_end < self.consumed {
            d.issues.push("cotp_connection_user_data_opaque");
        }
        d
    }

    pub(super) fn depth(&self, r: &mut Report) -> Result<()> {
        r.u("cotp_length_indicator", (self.header_end - 5) as u64, 4..5)?;
        r.add(
            "cotp_control",
            self.header.name().into(),
            5..6,
            "cotp_control_code",
        )?;
        r.u("destination_reference", u64::from(self.destination), 6..8)?;
        r.u("source_reference", u64::from(self.source), 8..10)?;
        match self.header {
            Header::Cr(c) | Header::Cc(c) => {
                r.u("class_option", u64::from(c), 10..11)?;
                r.u("transport_class", u64::from(c >> 4), 10..11)?;
            }
            Header::Dr(reason) => r.u("disconnect_reason", u64::from(reason), 10..11)?,
            Header::Dc => {}
        }
        if let Some((issue, range)) = self.header.issue() {
            r.note(Status::Unsupported, issue, range.start, range.end)?;
        }
        let legacy = matches!(self.header, Header::Cr(_) | Header::Cc(_));
        for (i, parameter) in self.parameters.iter().enumerate() {
            r.add(
                format!("parameter[{}]", i + 1),
                parameter.json(legacy),
                parameter.at..parameter.end(),
                "cotp_parameter",
            )?;
            if let Some(issue) = parameter.layout.issue() {
                r.note(Status::Unsupported, issue, parameter.at, parameter.end())?;
            }
        }
        if self.header_end < self.consumed {
            r.note(
                Status::Unsupported,
                "cotp_connection_user_data_opaque",
                self.header_end,
                self.consumed,
            )?;
        }
        Ok(())
    }
}
