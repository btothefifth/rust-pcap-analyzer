//! Parse a bounded operator document, then validate each register space and
//! each history independently. No file references or implicit defaults for
//! scope, validity, signedness or byte order.
use super::*;
use pcap_evidence_core::{depth::Limits, sealed, sha256};
use pcap_evidence_index::{config::IndexEncoder, receipt::Receipt};
use pcap_evidence_protocols::modbus::registers::{RegisterField, Scalar};
use std::str::FromStr;

const MAX_VALUES: usize = 65_536;

fn declaration(text: &str) -> Result<Receipt<'_>> {
    Receipt::declaration_with_width(text, MAX_VALUES, 12).map_err(|e| {
        if e.code == ErrorCode::LimitExceeded {
            Error::limit("map_values")
        } else {
            invalid("map_json")
        }
    })
}

pub(super) fn child<'a>(r: &Receipt<'a>, path: &str) -> Result<Receipt<'a>> {
    declaration(r.raw(path)?)
}

pub(super) fn keys(r: &Receipt<'_>, allowed: &[&str]) -> Result<()> {
    let actual = r.keys("")?;
    if actual.len() != allowed.len() || actual.iter().any(|k| !allowed.contains(k)) {
        return Err(invalid("map_keys"));
    }
    Ok(())
}

fn parse<T: FromStr + ToString>(text: &str) -> Result<T> {
    text.parse::<T>()
        .ok()
        .filter(|v| v.to_string() == text)
        .ok_or_else(|| invalid("map_number"))
}
pub(super) fn number<T: FromStr + ToString>(r: &Receipt<'_>, path: &str) -> Result<T> {
    parse(r.raw(path)?)
}
fn decimal<T: FromStr + ToString>(r: &Receipt<'_>, path: &str) -> Result<T> {
    parse(&r.string(path)?)
}

fn field(r: &Receipt<'_>) -> Result<RegisterField> {
    let scalar = match r.string("type")?.as_str() {
        "u16" => Scalar::U16,
        "i16" => Scalar::I16,
        "u32" => Scalar::U32,
        "i32" => Scalar::I32,
        "u64" => Scalar::U64,
        "i64" => Scalar::I64,
        "ieee754_binary32" => Scalar::F32,
        "ieee754_binary64" => Scalar::F64,
        _ => return Err(invalid("map_scalar")),
    };
    let mut expected = vec![
        "name",
        "address",
        "type",
        "swap_bytes_in_word",
        "scale_numerator",
        "scale_denominator",
        "offset_numerator",
        "offset_denominator",
        "unit",
    ];
    let word_order = if r.keys("")?.contains(&"word_order") {
        expected.push("word_order");
        if r.array_len("word_order")? != scalar.words() {
            return Err(invalid("map_word_order"));
        }
        (0..scalar.words())
            .map(|i| decimal(r, &format!("word_order.{i}")))
            .collect::<Result<Vec<_>>>()?
    } else if scalar.words() == 1 {
        vec![0]
    } else {
        return Err(invalid("map_word_order"));
    };
    keys(r, &expected)?;
    let f = RegisterField {
        name: r.string("name")?,
        address: number(r, "address")?,
        scalar,
        word_order,
        swap_bytes_in_word: match r.raw("swap_bytes_in_word")? {
            "true" => true,
            "false" => false,
            _ => return Err(invalid("map_byte_swap")),
        },
        scale_numerator: decimal(r, "scale_numerator")?,
        scale_denominator: decimal(r, "scale_denominator")?,
        offset_numerator: decimal(r, "offset_numerator")?,
        offset_denominator: decimal(r, "offset_denominator")?,
        unit: r.string("unit")?,
    };
    if f.scale_denominator == 0 || f.offset_denominator == 0 {
        return Err(invalid("map_denominator"));
    }
    Ok(f)
}

fn space(r: &Receipt<'_>, which: &str, identifier: &str, unit_id: u8) -> Result<DeviceMap> {
    let count = r.array_len(which)?;
    let limits = Limits::default();
    if count > limits.elements {
        return Err(Error::limit("map_fields"));
    }
    let mut fields = Vec::new();
    for i in 0..count {
        fields.push(field(&child(r, &format!("{which}.{i}"))?)?);
    }
    let map = DeviceMap {
        identifier: identifier.into(),
        unit_id,
        fields,
    };
    map.validate(&limits).map_err(|_| invalid("map_field"))?;
    let mut extents = map
        .fields
        .iter()
        .map(|f| (usize::from(f.address), f.scalar.words()))
        .collect::<Vec<_>>();
    extents.sort_unstable();
    if extents
        .windows(2)
        .any(|pair| pair[0].0 + pair[0].1 > pair[1].0)
    {
        return Err(invalid("map_field_overlap"));
    }
    Ok(map)
}

fn interval(r: &Receipt<'_>) -> Result<Option<(i128, i128)>> {
    if r.raw("validity")?.starts_with('"') {
        return if r.string("validity")? == "all_time" {
            Ok(None)
        } else {
            Err(invalid("map_interval"))
        };
    }
    let t = child(r, "validity")?;
    keys(&t, &["start_unix_ns", "end_unix_ns"])?;
    let start = decimal(&t, "start_unix_ns")?;
    let end = decimal(&t, "end_unix_ns")?;
    if start >= end {
        return Err(invalid("map_interval"));
    }
    Ok(Some((start, end)))
}

impl Maps {
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_MODEL_BYTES {
            return Err(Error::limit("map_bytes"));
        }
        let r = declaration(text)?;
        keys(&r, &["schema", "maps"])?;
        if r.string("schema")? != "pcap-evidence.register-model.v2" {
            return Err(invalid("map_schema"));
        }
        let count = r.array_len("maps")?;
        if count == 0 {
            return Err(invalid("map_empty"));
        }
        if count > 256 {
            return Err(Error::limit("map_versions"));
        }
        let mut maps = Self {
            devices: BTreeMap::new(),
            digest: sha256::digest(text.as_bytes()),
        };
        for i in 0..count {
            maps.add(&child(&r, &format!("maps.{i}"))?)?;
        }
        for history in maps.devices.values_mut().flat_map(|d| d.values_mut()) {
            history.sort_by_key(|v| v.interval);
            for pair in history.windows(2) {
                match (pair[0].interval, pair[1].interval) {
                    (Some((_, end)), Some((start, _))) if end <= start => (),
                    _ => return Err(invalid("map_interval_overlap")),
                }
            }
        }
        Ok(maps)
    }

    fn add(&mut self, r: &Receipt<'_>) -> Result<()> {
        let scope = Declared::parse(r)?;
        keys(
            r,
            &[
                "identifier",
                "version",
                "server",
                "unit_id",
                "scope",
                "validity",
                "holding",
                "input",
            ],
        )?;
        let server = child(r, "server")?;
        keys(&server, &["address", "port"])?;
        let server = Endpoint {
            address: server
                .string("address")?
                .parse()
                .map_err(|_| invalid("map_server"))?,
            port: number(&server, "port")?,
        };
        let unit_id = number(r, "unit_id")?;
        let identifier = r.string("identifier")?;
        let version = r.string("version")?;
        if identifier.is_empty()
            || identifier.len() > 128
            || version.is_empty()
            || version.len() > 128
        {
            return Err(invalid("map_identity"));
        }
        let holding = space(r, "holding", &identifier, unit_id)?;
        let input = space(r, "input", &identifier, unit_id)?;
        if holding.fields.is_empty() && input.fields.is_empty() {
            return Err(invalid("map_empty"));
        }
        let mut map = Version {
            identifier,
            version,
            sha256: [0; 32],
            holding,
            input,
            declaration: scope.json().encode(),
            interval: interval(r)?,
        };
        map.sha256 = map.fingerprint(server, &scope)?;
        self.devices
            .entry((server, unit_id))
            .or_default()
            .entry(scope)
            .or_default()
            .push(map);
        Ok(())
    }
}

impl Version {
    // Per-version identity covers the normalized typed declaration, not
    // another device in the same file or its JSON whitespace.
    fn fingerprint(&self, server: Endpoint, scope: &Declared) -> Result<Digest> {
        let mut e = IndexEncoder::default();
        e.u8(2);
        e.text(&self.identifier)?;
        e.text(&self.version)?;
        server.encode(&mut e);
        e.u8(self.holding.unit_id);
        scope.encode(&mut e)?;
        e.u8(u8::from(self.interval.is_some()));
        if let Some((start, end)) = self.interval {
            e.i128(start);
            e.i128(end);
        }
        for map in [&self.holding, &self.input] {
            e.u32(map.fields.len() as u32);
            for f in &map.fields {
                e.text(&f.name)?;
                e.u16(f.address);
                e.text(f.scalar.name())?;
                for &word in &f.word_order {
                    e.u8(word as u8);
                }
                e.u8(u8::from(f.swap_bytes_in_word));
                e.i64(f.scale_numerator);
                e.u64(f.scale_denominator);
                e.i64(f.offset_numerator);
                e.u64(f.offset_denominator);
                e.text(&f.unit)?;
            }
        }
        Ok(sealed::digest(&[
            b"pcap-evidence.register-model.v2\0",
            &e.0,
        ]))
    }
}
