//! Datagram-local NetFlow v9 and IPFIX. No shared exporter or template cache.
mod data;
mod templates;
mod values;

use crate::{
    framing::{admit, bad, be16, be32, need, over_bound, service::add, Frame},
    json::Json,
    ProbeInput, ProbeResult, ProbeStrength, ProbeTransport, Result,
};

const MAX_SETS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Version {
    V9,
    Ipfix,
}

impl Version {
    fn header(self) -> usize {
        match self {
            Self::V9 => 20,
            Self::Ipfix => 16,
        }
    }
    fn version(self) -> u16 {
        match self {
            Self::V9 => 9,
            Self::Ipfix => 10,
        }
    }
    fn template_set(self) -> u16 {
        match self {
            Self::V9 => 0,
            Self::Ipfix => 2,
        }
    }
    fn kind(self, id: u16) -> Option<Kind> {
        if id == self.template_set() {
            Some(Kind::Template)
        } else if id == self.template_set() + 1 {
            Some(Kind::Options)
        } else if id >= 256 {
            Some(Kind::Data)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Template,
    Options,
    Data,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Template => "template",
            Self::Options => "options_template",
            Self::Data => "data",
        }
    }
}

/// The probe inspects one fixed header and the first Set header. It can
/// identify a candidate even when the full datagram exceeds the probe budget.
pub fn flow_probe(input: &ProbeInput<'_>, ipfix: bool) -> ProbeResult {
    if input.transport != ProbeTransport::Udp {
        return ProbeResult::NoMatch;
    }
    let v = if ipfix { Version::Ipfix } else { Version::V9 };
    let b = input.prefix;
    if b.len() < 2 {
        return ProbeResult::NeedMore { minimum_total: 2 };
    }
    if be16(b, 0) != v.version() {
        return ProbeResult::NoMatch;
    }
    let p = v.header();
    // RFC 7011 §2 permits a message containing no Sets.
    if ipfix && b.len() == p && usize::from(be16(b, 2)) == p {
        return ProbeResult::Match {
            protocol: "ipfix",
            strength: ProbeStrength::HeaderStructure,
            examined_bytes: p,
            reason: "ipfix_empty_message_header",
        };
    }
    if b.len() < p + 4 {
        return ProbeResult::NeedMore {
            minimum_total: p + 4,
        };
    }
    let id = be16(b, p);
    let n = usize::from(be16(b, p + 2));
    let Some(kind) = v.kind(id) else {
        return ProbeResult::NoMatch;
    };
    let minimum = match (v, kind) {
        (_, Kind::Data) => 5,
        (Version::V9, Kind::Template) => 12,
        (Version::V9, Kind::Options) => 18,
        (Version::Ipfix, _) => 8,
    };
    let word = usize::from(be16(b, 2));
    let limit = if ipfix { word } else { usize::from(u16::MAX) };
    if n < minimum || p + n > limit || word == 0 || b.len() > limit {
        return ProbeResult::NoMatch;
    }
    ProbeResult::Match {
        protocol: if ipfix { "ipfix" } else { "netflow9" },
        strength: ProbeStrength::HeaderStructure,
        examined_bytes: p + 4,
        reason: "flow_export_header_and_first_set",
    }
}

pub fn netflow(b: &[u8]) -> Result<Frame> {
    decode(b, Version::V9)
}
pub fn ipfix(b: &[u8]) -> Result<Frame> {
    decode(b, Version::Ipfix)
}

fn header(b: &[u8], v: Version) -> Result<Frame> {
    admit(b)?;
    need(
        b,
        v.header(),
        if v == Version::V9 {
            "netflow9"
        } else {
            "ipfix"
        },
    )?;
    if be16(b, 0) != v.version() {
        return Err(bad("netflow_version", "unexpected export version"));
    }
    let d = Frame::new(b.len()).num("version", v.version(), 0, 2);
    let word = be16(b, 2);
    let d = match v {
        Version::V9 => d
            .num("declared_record_count", word, 2, 4)
            .num("system_uptime", be32(b, 4), 4, 8)
            .num("export_unix_seconds", be32(b, 8), 8, 12)
            .num("sequence", be32(b, 12), 12, 16)
            .num("source_id", be32(b, 16), 16, 20),
        Version::Ipfix => {
            let declared = usize::from(word);
            if declared < v.header() || declared < b.len() {
                return Err(bad(
                    "ipfix_length",
                    "message length disagrees with datagram",
                ));
            }
            need(b, declared, "ipfix_length")?;
            d.num("message_length", word, 2, 4)
                .num("export_unix_seconds", be32(b, 4), 4, 8)
                .num("sequence", be32(b, 8), 8, 12)
                .num("observation_domain_id", be32(b, 12), 12, 16)
        }
    };
    Ok(d)
}

struct Set {
    id: u16,
    kind: Kind,
    start: usize,
    end: usize,
}
impl Set {
    fn fields(&self) -> Vec<(&'static str, Json)> {
        vec![
            ("id", self.id.into()),
            ("kind", self.kind.name().into()),
            ("start", Json::int(self.start)),
            ("end", Json::int(self.end)),
        ]
    }
}

fn sets(b: &[u8], v: Version) -> Result<Vec<Set>> {
    let mut p = v.header();
    let mut sets = Vec::new();
    while p < b.len() {
        if sets.len() == MAX_SETS {
            return Err(over_bound("netflow_flowsets", MAX_SETS));
        }
        need(b, p + 4, "netflow_flowset")?;
        let id = be16(b, p);
        let n = usize::from(be16(b, p + 2));
        let kind = v
            .kind(id)
            .ok_or_else(|| bad("netflow_flowset", "reserved Set ID"))?;
        if n <= 4 {
            return Err(bad("netflow_flowset", "empty or short Set"));
        }
        need(b, p + n, "netflow_flowset")?;
        sets.push(Set {
            id,
            kind,
            start: p,
            end: p + n,
        });
        p += n;
    }
    if sets.is_empty() && v == Version::V9 {
        return Err(bad("netflow_flowsets", "no Sets in datagram"));
    }
    Ok(sets)
}

fn decode(b: &[u8], v: Version) -> Result<Frame> {
    let mut frame = header(b, v)?;
    let sets = sets(b, v)?;
    let mut fields: Vec<_> = sets.iter().map(Set::fields).collect();
    let mut catalog = templates::Catalog::default();
    for (set, view) in sets.iter().zip(&mut fields) {
        if set.kind != Kind::Data {
            catalog.read(b, v, set, view)?;
        }
    }
    let mut data = data::Data::default();
    for (set, view) in sets.iter().zip(&mut fields) {
        if set.kind == Kind::Data {
            data.read(b, v, set, &catalog, view)?;
        }
    }
    if catalog.duplicate {
        frame.issues.push("flow_duplicate_template_id")
    }
    if catalog.withdrawals > 0 {
        frame.issues.push("ipfix_udp_withdrawal_ignored")
    }
    if catalog.unsupported_width {
        frame.issues.push("flow_field_width_unsupported")
    }
    if data.missing_template {
        frame
            .issues
            .push("data_records_require_exporter_scoped_template_history")
    }
    if data.ambiguous_padding {
        frame.issues.push("netflow_ambiguous_data_padding")
    }
    if v == Version::V9
        && data.opaque == 0
        && usize::from(be16(b, 2)) != catalog.definitions + catalog.options + data.records
    {
        frame.issues.push("netflow_record_count_mismatch");
    }
    // For an IPFIX header without Sets, the declared length witnesses every
    // zero count. All other summaries cover the entire Set sequence.
    let (first, end) = if sets.is_empty() {
        (2, 4)
    } else {
        (v.header(), b.len())
    };
    for (key, value) in [
        ("flowset_count", sets.len()),
        ("template_count", catalog.definitions),
        ("options_template_count", catalog.options),
        ("withdrawal_count", catalog.withdrawals),
        ("decoded_record_count", data.records),
        ("opaque_set_count", data.opaque),
    ] {
        frame = frame.num(key, value as u64, first, end);
    }
    add(
        &mut frame,
        "flow_sets",
        Json::array(fields.into_iter().map(Json::Object)),
        first,
        end,
    );
    if data.records > 0 {
        frame.support = "implemented-partial"
    }
    Ok(frame)
}
