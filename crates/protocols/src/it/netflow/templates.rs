//! First pass. Keep an ordered description of each template and index unique
//! IDs across both template kinds. A second definition makes that ID unusable.
use super::{values::Format, Kind, Set, Version};
use crate::{
    framing::{be16, be32, over_bound},
    json::Json,
    Result,
};
use pcap_evidence_core::depth::bad;
use std::collections::{btree_map::Entry, BTreeMap};

const MAX_TEMPLATES: usize = 512;
const MAX_FIELDS: usize = 512;
const MAX_SPECS: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    Flow,
    Scope,
    Option,
}
impl Role {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Flow => "flow",
            Self::Scope => "scope",
            Self::Option => "option",
        }
    }
}

pub(super) struct Spec {
    pub id: u16,
    pub enterprise: Option<u32>,
    pub start: usize,
    pub length: u16,
    pub variable: bool,
    pub role: Role,
    pub format: Format,
}

impl Spec {
    fn read(b: &[u8], p: &mut usize, v: Version, role: Role) -> Result<Self> {
        let start = *p;
        if start + 4 > b.len() {
            return Err(bad("flow_specifier", start, "short field specifier"));
        }
        let tag = be16(b, start);
        let length = be16(b, start + 2);
        if length == 0 {
            return Err(bad(
                "flow_field_length",
                start + 2,
                "zero fixed width outside subset",
            ));
        }
        *p += 4;
        let (id, enterprise) = if v == Version::Ipfix && tag & 0x8000 != 0 {
            if *p + 4 > b.len() {
                return Err(bad("ipfix_enterprise", *p, "missing enterprise number"));
            }
            let number = be32(b, *p);
            *p += 4;
            (tag & 0x7fff, Some(number))
        } else {
            (tag, None)
        };
        let variable = v == Version::Ipfix && length == u16::MAX;
        let format = Format::select(v, role, id, enterprise, length);
        Ok(Self {
            id,
            enterprise,
            start,
            length,
            variable,
            role,
            format,
        })
    }
    fn json(&self) -> Json {
        let mut fields = vec![
            ("id", self.id.into()),
            ("role", self.role.name().into()),
            ("length", self.length.into()),
            ("variable", self.variable.into()),
            ("start", Json::int(self.start)),
            (
                "end",
                Json::int(self.start + if self.enterprise.is_some() { 8 } else { 4 }),
            ),
            ("name", self.format.name().into()),
        ];
        if let Some(number) = self.enterprise {
            fields.push(("enterprise", number.into()))
        }
        Json::Object(fields)
    }
}

pub(super) struct Template {
    pub start: usize,
    pub end: usize,
    pub specs: Vec<Spec>,
    pub minimum: usize,
}

#[derive(Default)]
pub(super) struct Catalog {
    pub definitions: usize,
    pub options: usize,
    pub withdrawals: usize,
    pub duplicate: bool,
    pub unsupported_width: bool,
    total_specs: usize,
    entries: BTreeMap<u16, Option<Template>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum TemplateError {
    Missing,
    Duplicate,
    Later,
}

impl TemplateError {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing_template",
            Self::Duplicate => "duplicate_template",
            Self::Later => "later_template",
        }
    }
}

impl Catalog {
    pub(super) fn lookup(&self, s: &Set) -> std::result::Result<&Template, TemplateError> {
        match self.entries.get(&s.id) {
            None => Err(TemplateError::Missing),
            Some(None) => Err(TemplateError::Duplicate),
            Some(Some(t)) if t.end > s.start => Err(TemplateError::Later),
            Some(Some(t)) => Ok(t),
        }
    }

    pub(super) fn read(
        &mut self,
        b: &[u8],
        v: Version,
        s: &Set,
        fields: &mut Vec<(&'static str, Json)>,
    ) -> Result<()> {
        let b = &b[..s.end];
        let mut p = s.start + 4;
        let mut items = Vec::new();
        while s.end - p >= 4 {
            if self.definitions + self.options + self.withdrawals == MAX_TEMPLATES {
                return Err(over_bound("flow_templates", MAX_TEMPLATES));
            }
            let start = p;
            let id = be16(b, p);
            let count = usize::from(be16(b, p + 2));
            p += 4;
            if v == Version::Ipfix && count == 0 {
                if id < 256 && id != s.id {
                    return Err(bad("ipfix_withdrawal", start, "invalid withdrawal ID"));
                }
                self.withdrawals += 1;
                // RFC 7011 §8.4 requires UDP collectors to ignore withdrawals.
                items.push(Json::object([
                    ("id", id.into()),
                    ("start", Json::int(start)),
                    ("end", Json::int(p)),
                    (
                        "control",
                        if id == s.id {
                            "withdraw_all"
                        } else {
                            "withdraw"
                        }
                        .into(),
                    ),
                    ("applied", false.into()),
                ]));
                continue;
            }
            if id < 256 {
                return Err(bad("netflow_template", start, "reserved template ID"));
            }
            let (count, scopes) = counts(b, v, s.kind, count, &mut p)?;
            let t = self.definition(b, v, start, &mut p, count, scopes)?;
            items.push(Json::object([
                ("id", id.into()),
                ("start", Json::int(start)),
                ("end", Json::int(p)),
                ("control", "define".into()),
                ("scope_count", Json::int(scopes)),
                ("minimum_record_bytes", Json::int(t.minimum)),
                ("fields", Json::array(t.specs.iter().map(Spec::json))),
            ]));
            match self.entries.entry(id) {
                Entry::Vacant(e) => {
                    e.insert(Some(t));
                }
                Entry::Occupied(mut e) => {
                    self.duplicate = true;
                    e.insert(None);
                }
            }
        }
        if items.is_empty() {
            return Err(bad("netflow_template", p, "missing template record"));
        }
        if b[p..].iter().any(|&x| x != 0) {
            return Err(bad("netflow_padding", p, "nonzero template padding"));
        }
        fields.push(("templates", Json::Array(items)));
        fields.push(("padding_bytes", Json::int(s.end - p)));
        Ok(())
    }

    fn definition(
        &mut self,
        b: &[u8],
        v: Version,
        start: usize,
        p: &mut usize,
        count: usize,
        scopes: usize,
    ) -> Result<Template> {
        if count == 0 || count > MAX_FIELDS {
            return Err(bad(
                "netflow_template",
                start + 2,
                "invalid template field count",
            ));
        }
        self.total_specs += count;
        if self.total_specs > MAX_SPECS {
            return Err(over_bound("flow_specifiers", MAX_SPECS));
        }
        if scopes == 0 {
            self.definitions += 1
        } else {
            self.options += 1
        }
        let mut specs = Vec::with_capacity(count);
        let mut minimum = 0;
        for i in 0..count {
            let role = if scopes == 0 {
                Role::Flow
            } else if i < scopes {
                Role::Scope
            } else {
                Role::Option
            };
            let spec = Spec::read(b, p, v, role)?;
            self.unsupported_width |= spec.format == Format::WrongWidth;
            minimum += if spec.variable {
                1
            } else {
                usize::from(spec.length)
            };
            specs.push(spec);
        }
        Ok(Template {
            start,
            end: *p,
            specs,
            minimum,
        })
    }
}

fn counts(b: &[u8], v: Version, kind: Kind, first: usize, p: &mut usize) -> Result<(usize, usize)> {
    if kind != Kind::Options {
        return Ok((first, 0));
    }
    if *p + 2 > b.len() {
        return Err(bad("netflow_options", *p, "short options template header"));
    }
    let second = usize::from(be16(b, *p));
    *p += 2;
    match v {
        // In v9 these are two byte lengths. IPFIX uses a total count followed
        // by a scope count. Enterprise fields still contribute one element.
        Version::V9 if first > 0 && second > 0 && first % 4 == 0 && second % 4 == 0 => {
            Ok(((first + second) / 4, first / 4))
        }
        Version::Ipfix if second > 0 && second <= first => Ok((first, second)),
        _ => Err(bad(
            "netflow_options",
            *p - 4,
            "invalid scope or option extent",
        )),
    }
}
