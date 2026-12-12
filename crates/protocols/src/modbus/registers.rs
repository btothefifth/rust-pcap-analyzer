//! Explicit operator models. Wire values and model-dependent engineering values
//! are separate observations; a write acknowledgment never proves physical motion.
use crate::depth::model::*;
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, sha256, Error, Result};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scalar {
    U16,
    I16,
    U32,
    I32,
    U64,
    I64,
    F32,
    F64,
}
impl Scalar {
    pub fn words(self) -> usize {
        match self {
            Self::U16 | Self::I16 => 1,
            Self::U32 | Self::I32 | Self::F32 => 2,
            _ => 4,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::U16 => "u16",
            Self::I16 => "i16",
            Self::U32 => "u32",
            Self::I32 => "i32",
            Self::U64 => "u64",
            Self::I64 => "i64",
            Self::F32 => "ieee754_binary32",
            Self::F64 => "ieee754_binary64",
        }
    }
}
#[derive(Clone, Debug)]
pub struct RegisterField {
    pub name: String,
    /// Zero-based protocol address, not a human 4xxxx label.
    pub address: u16,
    pub scalar: Scalar,
    /// Output word i comes from input word `word_order[i]`. Must be a permutation.
    pub word_order: Vec<usize>,
    pub swap_bytes_in_word: bool,
    pub scale_numerator: i64,
    pub scale_denominator: u64,
    pub offset_numerator: i64,
    pub offset_denominator: u64,
    pub unit: String,
}
impl RegisterField {
    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty()
            || self.name.len() > 128
            || self.unit.len() > 64
            || self.scale_denominator == 0
            || self.offset_denominator == 0
            || self.word_order.len() != self.scalar.words()
        {
            return Err(bad("register_model", 0, "invalid model shape"));
        }
        let mut order = self.word_order.clone();
        order.sort_unstable();
        if order != (0..self.scalar.words()).collect::<Vec<_>>()
            || usize::from(self.address) + self.scalar.words() > 65536
        {
            return Err(bad("register_model", 0, "word order/address outside model"));
        }
        Ok(())
    }
    fn json(&self) -> Json {
        Json::object([
            ("name", self.name.clone().into()),
            ("address", self.address.into()),
            ("type", self.scalar.name().into()),
            (
                "word_order",
                Json::array(self.word_order.iter().copied().map(Json::int)),
            ),
            ("swap_bytes_in_word", self.swap_bytes_in_word.into()),
            ("scale_numerator", self.scale_numerator.to_string().into()),
            (
                "scale_denominator",
                self.scale_denominator.to_string().into(),
            ),
            ("offset_numerator", self.offset_numerator.to_string().into()),
            (
                "offset_denominator",
                self.offset_denominator.to_string().into(),
            ),
            ("unit", self.unit.clone().into()),
        ])
    }
}
#[derive(Clone, Debug)]
pub struct DeviceMap {
    pub identifier: String,
    pub unit_id: u8,
    pub fields: Vec<RegisterField>,
}
impl DeviceMap {
    pub fn validate(&self, limits: &Limits) -> Result<()> {
        if self.identifier.is_empty()
            || self.identifier.len() > 128
            || self.fields.len() > limits.elements
        {
            return Err(Error::limit("device_map"));
        }
        let mut names = std::collections::BTreeSet::new();
        for f in &self.fields {
            f.validate()?;
            if !names.insert(&f.name) {
                return Err(bad("device_map", 0, "duplicate field name"));
            }
        }
        Ok(())
    }
    pub fn json(&self) -> Json {
        Json::object([
            ("schema", "pcap-evidence.register-model.v1".into()),
            ("identifier", self.identifier.clone().into()),
            ("unit_id", self.unit_id.into()),
            (
                "fields",
                Json::array(self.fields.iter().map(RegisterField::json)),
            ),
        ])
    }
    pub fn fingerprint(&self, limits: &Limits) -> Result<[u8; 32]> {
        self.validate(limits)?;
        Ok(sha256::digest(
            self.json().encode_bounded(limits.output_bytes)?.as_bytes(),
        ))
    }
}

pub fn raw_registers(bytes: &EvidenceBytes, limits: &Limits) -> Result<Report> {
    let mut r = Report::new("modbus.registers", bytes, limits)?;
    if bytes.len() % 2 != 0 {
        r.note(
            Status::Incomplete,
            "odd_register_byte_count",
            bytes.len() - 1,
            bytes.len(),
        )?;
    }
    for (i, b) in bytes.data().chunks_exact(2).enumerate() {
        if i >= limits.elements {
            return Err(Error::limit("register_count"));
        }
        r.u(
            format!("register[{i}]"),
            u64::from(u16::from_be_bytes([b[0], b[1]])),
            i * 2..i * 2 + 2,
        )?;
    }
    Ok(r)
}
/// An operator register model and the request facts it is applied with.
/// `start_address` and `unit_id` come from the matched request or a separately
/// attributed operator assertion, never from a read response alone.
#[derive(Clone, Debug)]
pub struct RegisterMapping {
    pub map: DeviceMap,
    pub start_address: u16,
    pub unit_id: u8,
}

/// Register data under the caller's [`RegisterMapping`]; without one there is
/// no engineering interpretation to report.
pub fn modelled(bytes: &EvidenceBytes, context: &Context, limits: &Limits) -> Result<Report> {
    let Some(m) = &context.register_map else {
        return Err(bad("device_map", 0, "operator register map required"));
    };
    apply_register_map(bytes, m.start_address, m.unit_id, &m.map, limits)
}

/// `start_address` must come from the matched request or a separately attributed
/// operator assertion. Callers must not invent it from a read response alone.
pub fn apply_register_map(
    bytes: &EvidenceBytes,
    start_address: u16,
    unit_id: u8,
    map: &DeviceMap,
    limits: &Limits,
) -> Result<Report> {
    map.validate(limits)?;
    if map.unit_id != unit_id {
        return Err(bad("device_map", 0, "unit identity mismatch"));
    }
    if bytes.len() % 2 != 0 || usize::from(start_address) + bytes.len() / 2 > 65536 {
        return Err(bad("register_data", 0, "invalid register range"));
    }
    let mut r = Report::new("modbus.modelled", bytes, limits)?;
    r.add(
        "model_sha256",
        sha256::hex(&map.fingerprint(limits)?).into(),
        0..0,
        "operator_configuration",
    )?;
    r.add(
        "address_basis",
        "matched_request_or_explicit_operator_assertion".into(),
        0..0,
        "caller_contract",
    )?;
    for f in &map.fields {
        // Field and observed registers as half-open ranges of register
        // addresses; a field that only partly overlaps the observation, on
        // either side, is noted over the octets that were observed.
        let observed = usize::from(start_address)..usize::from(start_address) + bytes.len() / 2;
        let field = usize::from(f.address)..usize::from(f.address) + f.scalar.words();
        let first = field.start.max(observed.start);
        let last = field.end.min(observed.end);
        if first >= last {
            continue;
        }
        if first != field.start || last != field.end {
            r.note(
                Status::Incomplete,
                "model_field_not_fully_observed",
                (first - observed.start) * 2,
                (last - observed.start) * 2,
            )?;
            continue;
        }
        let at = (field.start - observed.start) * 2;
        let n = f.scalar.words() * 2;
        let (bits, converted) = convert(f, &bytes.data()[at..at + n])?;
        let value = converted.json(bits);
        r.add(
            f.name.clone(),
            Json::object(
                [
                    ("raw_wire_hex", hex(&bytes.data()[at..at + n])),
                    ("ordered_bits", format!("{bits:016x}").into()),
                    ("interpretation", value),
                    ("unit", f.unit.clone().into()),
                    ("address", f.address.into()),
                ]
                .into_iter()
                .chain(crate::claims::members(crate::claims::PHYSICAL_EFFECT)),
            ),
            at..at + n,
            "operator_model_not_wire_self_description",
        )?;
    }
    Ok(r)
}
/// Interpret exactly one complete field, without deciding which device,
/// address or map version the observation belongs to.
pub fn convert(f: &RegisterField, wire: &[u8]) -> Result<(u64, Conversion)> {
    f.validate()?;
    let n = f.scalar.words() * 2;
    if wire.len() != n {
        return Err(bad(
            "register_data",
            0,
            "expected one complete register field",
        ));
    }
    let mut ordered = [0u8; 8];
    for (i, &source) in f.word_order.iter().enumerate() {
        let w = &wire[2 * source..2 * source + 2];
        ordered[2 * i] = w[usize::from(f.swap_bytes_in_word)];
        ordered[2 * i + 1] = w[usize::from(!f.swap_bytes_in_word)];
    }
    let bits = uint(&ordered[..n], false)?;
    let value = match f.scalar {
        Scalar::U16 | Scalar::U32 | Scalar::U64 => integer_value(i128::from(bits), f),
        Scalar::I16 | Scalar::I32 | Scalar::I64 => {
            integer_value(i128::from(signed(&ordered[..n], false)?), f)
        }
        Scalar::F32 => Ok(float_value(f64::from(f32::from_bits(bits as u32)), f)),
        Scalar::F64 => Ok(float_value(f64::from_bits(bits), f)),
    }?;

    Ok((bits, value))
}

#[derive(Debug, PartialEq)]
pub enum Conversion {
    Rational {
        raw: i128,
        numerator: i128,
        denominator: i128,
    },
    Float {
        raw: f64,
        scaled: Option<f64>,
    },
}
impl Conversion {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Rational { .. } => "exact_rational",
            Self::Float { .. } => "binary_float_with_rounding",
        }
    }
    fn json(&self, bits: u64) -> Json {
        match self {
            Self::Rational {
                raw,
                numerator,
                denominator,
            } => Json::object([
                ("kind", self.label().into()),
                ("raw", raw.to_string().into()),
                ("numerator", numerator.to_string().into()),
                ("denominator", denominator.to_string().into()),
            ]),
            Self::Float { raw, scaled } => Json::object([
                ("kind", self.label().into()),
                ("raw_bits", format!("{bits:016x}").into()),
                (
                    "raw_decimal",
                    if raw.is_finite() {
                        raw.to_string().into()
                    } else {
                        Json::Null
                    },
                ),
                (
                    "scaled_decimal",
                    scaled.map_or(Json::Null, |n| n.to_string().into()),
                ),
                ("finite", raw.is_finite().into()),
            ]),
        }
    }
}
fn integer_value(raw: i128, f: &RegisterField) -> Result<Conversion> {
    let den = i128::from(f.scale_denominator)
        .checked_mul(i128::from(f.offset_denominator))
        .ok_or_else(|| Error::limit("model_rational"))?;
    let num = raw
        .checked_mul(i128::from(f.scale_numerator))
        .and_then(|n| n.checked_mul(i128::from(f.offset_denominator)))
        .and_then(|n| {
            i128::from(f.offset_numerator)
                .checked_mul(i128::from(f.scale_denominator))
                .and_then(|v| n.checked_add(v))
        })
        .ok_or_else(|| Error::limit("model_rational"))?;
    let g = gcd(num.unsigned_abs(), den as u128) as i128;
    Ok(Conversion::Rational {
        raw,
        numerator: num / g,
        denominator: den / g,
    })
}
fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let v = a % b;
        a = b;
        b = v;
    }
    a.max(1)
}
fn float_value(raw: f64, f: &RegisterField) -> Conversion {
    let computed = raw * (f.scale_numerator as f64 / f.scale_denominator as f64)
        + f.offset_numerator as f64 / f.offset_denominator as f64;
    Conversion::Float {
        raw,
        scaled: computed.is_finite().then_some(computed),
    }
}
