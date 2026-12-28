//! What the messages of DNP3 and IEC 104 say: `point_rows` in another language. The two share
//! nothing, and the tests compare them.
use super::project::{identity, optional, reported, require, Beside, Kind, Members, Packets, Pair};
use super::tree::Tree;
use crate::bad;
use pcap_evidence_core::{json::Json as J, Result};
use std::collections::HashMap;

const ROW: Kind = Kind {
    schema: "pcap-evidence.point-row.v2",
    name: "pcap-evidence.point-row.v1",
};

type References<'a> = HashMap<&'a str, &'a J>;

/// The names of the bits of a flag octet of DNP3. The first one says that the point is online.
fn flags(group: i64, bits: i64) -> Vec<J> {
    let more: [&str; 2] = match group {
        1..=4 => ["chatter_filter", ""],
        20..=23 => ["rollover", "discontinuity"],
        30..=33 | 40 | 42 => ["over_range", "reference_error"],
        _ => ["", ""],
    };
    let names = [
        "offline",
        "restart",
        "comm_lost",
        "remote_forced",
        "local_forced",
        more[0],
        more[1],
    ];
    let set = |i: usize| ((bits >> i) & 1 == 1) != (i == 0);
    let told = names.iter().enumerate();
    told.filter(|(i, name)| !name.is_empty() && set(*i))
        .map(|(_, name)| (*name).into())
        .collect()
}

fn group_kind(group: i64) -> &'static str {
    match group {
        0 => "attribute",
        1 | 2 => "binary_input",
        3 | 4 => "double_bit_input",
        10 | 11 => "binary_output",
        12 | 13 => "binary_command",
        20 | 22 => "counter",
        21 | 23 => "frozen_counter",
        30 | 32 => "analog_input",
        31 | 33 => "frozen_analog_input",
        34 => "parameter",
        40 | 42 => "analog_output",
        41 | 43 => "analog_command",
        50..=52 => "time",
        60 => "class",
        70 => "file",
        80 => "internal_indication",
        102 | 110 | 111 => "octets",
        _ => "other",
    }
}

/// The kind of an IEC 104 object, and the field with its value.
fn object_kind(record: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match record {
        "single_point" => ("binary_input", Some("spi")),
        "packed_single_point" => ("binary_input", Some("status_bits")),
        "double_point" => ("double_bit_input", Some("dpi")),
        "step_position" => ("step_position", Some("step_value")),
        "bitstring32" => ("bitstring", Some("bitstring32")),
        "normalized" | "normalized_no_quality" => ("analog_input", Some("numerator")),
        "scaled" => ("analog_input", Some("scaled")),
        "float32" => ("analog_input", Some("float32_bits")),
        "integrated_total" => ("counter", Some("counter")),
        "protection_event" => ("protection", Some("event_state")),
        "packed_protection_start" | "packed_protection_output" => ("protection", Some("flags")),
        "single_command" => ("binary_command", Some("scs")),
        "double_command" | "regulating_command" => ("binary_command", Some("command_state")),
        "set_normalized" => ("analog_command", Some("numerator")),
        "set_scaled" => ("analog_command", Some("scaled")),
        "set_float32" => ("analog_command", Some("float32_bits")),
        "bitstring_command" => ("bitstring_command", Some("bitstring32")),
        "param_normalized" => ("parameter", Some("numerator")),
        "param_scaled" => ("parameter", Some("scaled")),
        "param_float32" => ("parameter", Some("float32_bits")),
        "param_activation" => ("parameter", None),
        "end_initialization" => ("initialization", None),
        "interrogation" | "counter_interrogation" | "read_command" => ("interrogation", None),
        "clock_sync" | "delay_acquisition" => ("time", None),
        "test_command" => ("test", None),
        "reset_process_command" => ("reset", None),
        _ => return None,
    })
}

/// A decimal number like `1.5e-7` without its exponent.
fn plain(text: &str) -> Result<String> {
    let odd = || bad("rows_float");
    let (number, exponent) = text.split_once('e').ok_or_else(odd)?;
    let exponent: i64 = exponent.parse().map_err(|_| odd())?;
    let (sign, number) = match number.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", number),
    };
    let (whole, part) = number.split_once('.').unwrap_or((number, ""));
    let digits = format!("{whole}{part}");
    let digits = digits.trim_end_matches('0');
    // Where the point is, counted from the start of the digits.
    let point = whole.len() as i64 + exponent;
    let zeros = |n: i64| "0".repeat(n.max(0) as usize);
    let len = digits.len() as i64;
    Ok(if point <= 0 {
        format!("{sign}0.{}{digits}", zeros(-point))
    } else if point >= len {
        format!("{sign}{digits}{}", zeros(point - len))
    } else {
        let (a, b) = digits.split_at(point as usize);
        format!("{sign}{a}.{b}")
    })
}

/// The number with the fewest digits that is read back as the same one.
fn shortest(number: f64, digits: usize, same: impl Fn(f64) -> bool) -> Result<J> {
    if !number.is_finite() {
        return Ok(J::Null);
    }
    if number == 0.0 {
        let text = if number.is_sign_negative() { "-0" } else { "0" };
        return Ok(text.into());
    }
    for n in 0..digits {
        let text = format!("{number:.n$e}");
        if text.parse().is_ok_and(&same) {
            return Ok(plain(&text)?.into());
        }
    }
    Err(bad("rows_float"))
}

/// The exact value as a decimal number, and what kind of number the message has.
fn exact(value: &J, form: &str) -> Result<(J, &'static str)> {
    let odd = |_| bad("rows_float");
    Ok(match form {
        "boolean" => (
            J::string(u8::from(*value == J::Bool(true)).to_string()),
            "boolean",
        ),
        "signed" => (J::string(value.text()?), "signed"),
        "unsigned" | "wire_milliseconds_48" => {
            let text = match value {
                J::Number(n) => n.to_string(),
                _ => value.text()?.to_owned(),
            };
            (text.into(), "unsigned")
        }
        "ieee754_binary32_bits" => {
            let bits = u32::from_str_radix(value.text()?, 16).map_err(odd)?;
            let same = |read: f64| (read as f32).to_bits() == bits;
            let number = f64::from(f32::from_bits(bits));
            (shortest(number, 9, same)?, "float32")
        }
        "ieee754_binary64_bits" => {
            let bits = u64::from_str_radix(value.text()?, 16).map_err(odd)?;
            let same = |read: f64| read.to_bits() == bits;
            (shortest(f64::from_bits(bits), 17, same)?, "float64")
        }
        "octets_sha256" => (J::Null, "octets"),
        _ => return Err(bad("rows_value")),
    })
}

/// A share of the full range, in steps of 1/32768. Each step has fifteen decimal places.
fn share(numerator: i64) -> J {
    let scaled = numerator.unsigned_abs() * 5u64.pow(15);
    let unit = 10u64.pow(15);
    let text = format!("{}.{:015}", scaled / unit, scaled % unit);
    let text = text.trim_end_matches('0').trim_end_matches('.');
    let sign = if numerator < 0 { "-" } else { "" };
    format!("{sign}{text}").into()
}

struct Field<'a> {
    name: &'a str,
    form: &'a str,
    json: &'a J,
}

/// The fields that describe one object, one header or one message.
struct Record<'a> {
    kind: &'a str,
    fields: Vec<Field<'a>>,
}

impl<'a> Record<'a> {
    fn field(&self, name: &str) -> Option<&Field<'a>> {
        self.fields.iter().find(|f| f.name == name)
    }
    fn value(&self, name: &str) -> Result<Option<&'a J>> {
        self.field(name).map(|f| f.json.at("value")).transpose()
    }
    fn number(&self, name: &str) -> Result<Option<i64>> {
        self.value(name)?.map(Tree::int).transpose()
    }
    fn holds(&self, name: &str) -> Result<bool> {
        Ok(self.value(name)? == Some(&J::Bool(true)))
    }
    fn exact(&self, name: Option<&str>) -> Result<(J, J)> {
        match name.and_then(|name| self.field(name)) {
            Some(field) => {
                let (value, form) = exact(field.json.at("value")?, field.form)?;
                Ok((value, form.into()))
            }
            None => Ok((J::Null, J::Null)),
        }
    }
    /// What no other member of the row says.
    fn rest(&self, used: impl Fn(&str) -> bool) -> Result<Vec<J>> {
        let rest = self.fields.iter().filter(|f| !used(f.name));
        rest.map(|f| Ok(detail(f.name, f.json.at("value")?.clone())))
            .collect()
    }
    /// The first of these fields that is there, or else the first of all.
    fn which(&self, names: &[&str]) -> Result<&'a J> {
        let found = names.iter().find_map(|name| self.field(name));
        let found = found
            .or(self.fields.first())
            .ok_or_else(|| bad("rows_field"));
        Ok(found?.json)
    }
}

fn detail(name: &str, value: J) -> J {
    J::object([("name", name.into()), ("value", value)])
}

/// One object of a message, one range that it asks for, or the message.
struct Item<'a> {
    kind: J,
    key: (J, J),
    status: J,
    reports: bool,
    members: Members,
    reference: &'a J,
}

struct Shape {
    item: &'static str,
    name: J,
    kind: &'static str,
    operation: &'static str,
    point: Option<i64>,
    last: Option<i64>,
}

impl Shape {
    fn item(
        self,
        (value, form): (J, J),
        quality: J,
        status: Option<i64>,
        (time, details): (J, Vec<J>),
        reference: &J,
    ) -> Result<Item<'_>> {
        let number = |n: Option<i64>| n.map_or(Ok(J::Null), super::number);
        let point = number(self.point)?;
        Ok(Item {
            kind: self.item.into(),
            key: (self.name.clone(), point.clone()),
            status: number(status)?,
            reports: self.operation == "report",
            members: vec![
                ("type", self.name),
                ("kind", self.kind.into()),
                ("operation", self.operation.into()),
                ("point", point),
                ("last_point", number(self.last)?),
                ("value", value),
                ("value_type", form),
                ("quality", quality),
                ("device_time", time),
                ("details", J::Array(details)),
            ],
            reference,
        })
    }
}

/// What all rows of one message have in common.
struct Said<'a> {
    common: Members,
    station: &'a J,
    head: &'a J,
    refused: bool,
    items: Vec<Item<'a>>,
}

fn stamp(basis: &str, value: J, invalid: J, summer: J) -> J {
    J::object([
        ("basis", basis.into()),
        ("value", value),
        ("invalid", invalid),
        ("summer", summer),
    ])
}

struct Dnp3<'a> {
    function: Option<i64>,
    items: Vec<Item<'a>>,
}

impl<'a> Dnp3<'a> {
    fn operation(&self, group: Option<i64>) -> &'static str {
        match self.function {
            Some(129 | 130) if matches!(group, None | Some(12 | 41)) => "answer",
            Some(129 | 130) => "report",
            Some(0) => "confirm",
            Some(1) => "read",
            Some(2) => "write",
            Some(3) => "select",
            Some(4..=6) => "command",
            _ => "other",
        }
    }

    fn shape(&self, item: &'static str, header: &Record<'a>) -> Result<(i64, Shape)> {
        let number = |name| header.number(name)?.ok_or_else(|| bad("rows_header"));
        let group = number("group")?;
        let shape = Shape {
            item,
            name: format!("g{group}v{}", number("variation")?).into(),
            kind: group_kind(group),
            operation: self.operation(Some(group)),
            point: None,
            last: None,
        };
        Ok((group, shape))
    }

    fn range(&mut self, header: &Record<'a>) -> Result<()> {
        let (_, mut shape) = self.shape("range", header)?;
        shape.point = header.number("range_start")?;
        shape.last = header.number("range_stop")?;
        let details = header.rest(|name| {
            matches!(
                name,
                "group" | "variation" | "qualifier" | "range_start" | "range_stop"
            )
        })?;
        let nothing = (J::Null, J::Null);
        let reference = header.which(&["range_start"])?;
        let item = shape.item(nothing, J::Null, None, (J::Null, details), reference)?;
        self.items.push(item);
        Ok(())
    }

    fn object(
        &mut self,
        header: &Record<'a>,
        record: &Record<'a>,
        common: &mut Option<i64>,
    ) -> Result<()> {
        let (group, mut shape) = self.shape("point", header)?;
        if group == 51 {
            *common = record.number("time")?;
        }
        shape.point = record.number("point_index")?;
        shape.last = shape.point;
        let crob = group == 12;
        let name = if crob { "control_code" } else { "value" };
        let (value, mut form) = record.exact(Some(name))?;
        if crob {
            form = "control_code".into();
        }
        let bits = record.number("flags")?;
        let (status, quality) = match bits {
            Some(bits) if matches!(group, 13 | 43) => (Some(bits & 0x7f), J::Null),
            Some(bits) => (
                record.number("command_status")?,
                J::Array(flags(group, bits)),
            ),
            None if crob => (record.number("status")?, J::Null),
            None => (record.number("command_status")?, J::Null),
        };
        let time = match (record.field("time"), record.number("time")?) {
            (Some(field), Some(time)) => {
                let (basis, time) = match (field.form, *common) {
                    ("wire_milliseconds_48", _) => ("utc_ms", time),
                    (_, Some(common)) => ("common_time_ms", common + time),
                    (_, None) => ("relative_ms", time),
                };
                stamp(basis, J::int(time), J::Null, J::Null)
            }
            _ => J::Null,
        };
        let known = value != J::Null;
        let details = record.rest(|field| {
            matches!(field, "point_index" | "flags" | "time" | "command_status")
                || crob && field == "status"
                || known && field == name
        })?;
        let reference = record.which(&[name, "point_index"])?;
        let item = shape.item((value, form), quality, status, (time, details), reference)?;
        self.items.push(item);
        Ok(())
    }
}

fn dnp3<'a>(records: &[Record<'a>]) -> Result<Said<'a>> {
    let find = |kind: &str| records.iter().find(|r| r.kind == kind);
    let link = find("primary_link_control").or(find("secondary_link_control"));
    let link = link.ok_or_else(|| bad("rows_link"))?;
    let header = find("application_header");
    let (station, partner) = match link.holds("direction_bit")? {
        true => ("destination", "source"),
        false => ("source", "destination"),
    };
    let told = |name| match header {
        Some(header) => header.number(name),
        None => Ok(None),
    };
    let number = |n: Option<i64>| n.map_or(Ok(J::Null), super::number);
    let (function, iin) = (told("function")?, told("iin")?);
    let mut all = Dnp3 {
        function,
        items: vec![],
    };
    let (mut of, mut waits, mut common) = (None, false, None);
    for record in records {
        match (record.kind, of) {
            ("object_header", _) => {
                if let (Some(of), true) = (of, waits) {
                    all.range(of)?;
                }
                (of, waits) = (Some(record), true);
            }
            (
                "object_value" | "attribute_value" | "file_object" | "read_point_selector",
                Some(of),
            ) => {
                waits = false;
                all.object(of, record, &mut common)?;
            }
            _ => {}
        }
    }
    let place = link.which(&[station])?;
    let head = header.map_or(Ok(place), |header| header.which(&["function"]))?;
    match of {
        Some(of) if waits => all.range(of)?,
        Some(_) => {}
        None => {
            let shape = Shape {
                item: "message",
                name: J::Null,
                kind: "message",
                operation: all.operation(None),
                point: None,
                last: None,
            };
            let nothing = (J::Null, J::Null);
            let item = shape.item(nothing, J::Null, None, (J::Null, vec![]), head)?;
            all.items.push(item);
        }
    }
    Ok(Said {
        common: vec![
            ("station", number(link.number(station)?)?),
            ("partner", number(link.number(partner)?)?),
            ("function", number(function)?),
            ("sequence", number(told("sequence")?)?),
            ("iin", number(iin)?),
        ],
        station: place,
        head,
        refused: iin.unwrap_or(0) & 0x0700 != 0,
        items: all.items,
    })
}

/// The time that an IEC 104 station gave to an object. It can lack the date and the hour.
fn clock(record: &Record<'_>) -> Result<J> {
    let part = |name: &str| record.number(&format!("time_{name}"));
    let (Some(ms), Some(minute)) = (part("ms")?, part("minute")?) else {
        return Ok(J::Null);
    };
    let mut right = ms < 60_000 && minute < 60;
    let mut text = format!("{minute:02}:{:02}.{:03}", ms / 1000, ms % 1000);
    let mut basis = "minute_of_hour";
    if let Some(hour) = part("hour")? {
        let date = |name| part(name)?.ok_or_else(|| bad("rows_time"));
        let (day, month, year) = (date("day")?, date("month")?, date("year_two_digits")?);
        right &= hour < 24 && day > 0 && (1..=12).contains(&month) && year < 100;
        text = format!("20{year:02}-{month:02}-{day:02}T{hour:02}:{text}");
        basis = "station_clock";
    }
    let value = if right { text.into() } else { J::Null };
    let bit = |name| -> Result<J> { Ok(optional(record.value(name)?)) };
    Ok(stamp(
        basis,
        value,
        bit("time_invalid")?,
        bit("time_summer")?,
    ))
}

const QUALITY: [&str; 5] = [
    "overflow",
    "blocked",
    "substituted",
    "not_topical",
    "invalid",
];

struct Iec104<'a> {
    apci: &'a Record<'a>,
    header: Option<&'a Record<'a>>,
    function: Option<i64>,
}

impl Iec104<'_> {
    fn operation(&self, kind: &str, record: Option<&Record<'_>>) -> Result<&'static str> {
        let code = self.function.unwrap_or(-1);
        if self.header.is_none() {
            let confirms = matches!(code, 0x0b | 0x23 | 0x83);
            return Ok(if confirms { "answer" } else { "other" });
        }
        let monitored = matches!(
            kind,
            "binary_input"
                | "double_bit_input"
                | "step_position"
                | "bitstring"
                | "analog_input"
                | "counter"
                | "protection"
                | "initialization"
        );
        Ok(match code {
            7 | 9 | 10 | 44..=47 => "answer",
            8 => "cancel",
            1..=4 | 11 | 12 | 20..=41 => "report",
            5 if monitored => "report",
            5 | 6 if kind == "interrogation" => "read",
            6 => {
                let select = match record {
                    Some(record) => record.holds("select")?,
                    None => false,
                };
                match kind {
                    _ if select => "select",
                    "time" | "parameter" => "write",
                    "reset" | "binary_command" | "analog_command" | "bitstring_command" => {
                        "command"
                    }
                    _ => "other",
                }
            }
            _ => "other",
        })
    }

    fn object<'r>(&self, record: &Record<'r>) -> Result<Item<'r>> {
        let (kind, name) = object_kind(record.kind).ok_or_else(|| bad("rows_kind"))?;
        let (mut value, mut form) = record.exact(name)?;
        if name == Some("numerator") {
            value = share(
                record
                    .number("numerator")?
                    .ok_or_else(|| bad("rows_value"))?,
            );
            form = "normalized".into();
        }
        let there: Vec<&str> = QUALITY
            .into_iter()
            .filter(|name| record.field(name).is_some())
            .collect();
        let mut quality = J::Null;
        if !there.is_empty() {
            let mut set = vec![];
            for name in &there {
                if record.holds(name)? {
                    set.push((*name).into());
                }
            }
            quality = J::Array(set);
        } else if let Some(bits) = record.number("qdp")? {
            let set = (1..5).filter(|i| (bits >> (i + 3)) & 1 == 1);
            quality = J::Array(set.map(|i| QUALITY[i].into()).collect());
        }
        let known = value != J::Null;
        let operation = self.operation(kind, Some(record))?;
        let mut details = self.test()?;
        if operation != "select" && record.holds("select")? {
            details.push(detail("select", true.into()));
        }
        details.extend(record.rest(|field| {
            matches!(field, "ioa" | "quality_raw" | "select")
                || field.starts_with("time_")
                || there.contains(&field)
                || known && Some(field) == name
        })?);
        let point = record.number("ioa")?;
        let shape = Shape {
            item: "point",
            name: self.name()?,
            kind,
            operation,
            point,
            last: point,
        };
        let names = [name.unwrap_or("ioa"), "ioa"];
        let time = clock(record)?;
        shape.item(
            (value, form),
            quality,
            None,
            (time, details),
            record.which(&names)?,
        )
    }

    fn name(&self) -> Result<J> {
        let Some(header) = self.header else {
            return Ok("U".into());
        };
        Ok(header.number("type_id")?.map_or(J::Null, J::int))
    }

    fn test(&self) -> Result<Vec<J>> {
        let test = match self.header {
            Some(header) => header.holds("test")?,
            None => false,
        };
        Ok(Vec::from_iter(test.then(|| detail("test", true.into()))))
    }
}

fn iec104<'a>(records: &[Record<'a>]) -> Result<Said<'a>> {
    let find = |kind: &str| records.iter().find(|r| r.kind == kind);
    let apci = find("apci").ok_or_else(|| bad("rows_apci"))?;
    let header = find("asdu_header");
    let told = |name| match header {
        Some(header) => header.number(name),
        None => Ok(None),
    };
    let cause = told("cause")?;
    let of = Iec104 {
        apci,
        header,
        function: match header {
            Some(_) => cause,
            None => apci.number("u_function")?,
        },
    };
    let said = header.unwrap_or(apci);
    let head = said.which(&["cause", "u_function"])?;
    let mut items = vec![];
    // Any other frame only acknowledges what the other side has sent.
    if header.is_some() || of.function.is_some() {
        for record in records.iter().filter(|r| object_kind(r.kind).is_some()) {
            items.push(of.object(record)?);
        }
        if items.is_empty() {
            let kind = if header.is_some() { "message" } else { "link" };
            let shape = Shape {
                item: "message",
                name: of.name()?,
                kind,
                operation: of.operation(kind, None)?,
                point: None,
                last: None,
            };
            let nothing = (J::Null, J::Null);
            let details = (J::Null, of.test()?);
            items.push(shape.item(nothing, J::Null, None, details, head)?);
        }
    }
    let negative = match header {
        Some(header) => header.holds("negative_confirmation")?,
        None => false,
    };
    let number = |n: Option<i64>| n.map_or(Ok(J::Null), super::number);
    Ok(Said {
        common: vec![
            ("station", number(told("common_address")?)?),
            ("partner", number(told("originator")?)?),
            ("function", number(of.function)?),
            ("sequence", number(of.apci.number("send_sequence")?)?),
            ("iin", J::Null),
        ],
        station: said.which(&["common_address", "u_function"])?,
        head,
        refused: negative || matches!(cause, Some(44..=47)),
        items,
    })
}

struct Message<'a> {
    role: &'a str,
    records: Vec<Record<'a>>,
}

/// Divide the fields of a bundle into messages and records. They are in that order.
fn messages<'a>(bundle: &'a J, refs: &References<'a>) -> Result<Vec<Message<'a>>> {
    let mut found: Vec<Message<'a>> = vec![];
    let mut last: Option<((&str, &str, &str), i64)> = None;
    for json in bundle.at("fields")?.list()? {
        let recipe = refs.get(json.at("reference")?.text()?);
        let recipe = recipe.ok_or_else(|| bad("rows_reference"))?;
        let (mut kind, mut ordinal, mut form, mut position) = ("", "", "", -1);
        for said in recipe.at("parameters")?.list()? {
            let value = said.at("value")?;
            match said.at("name")?.text()? {
                "record" => kind = value.text()?,
                "ordinal" => ordinal = value.text()?,
                "value_type" => form = value.text()?,
                "position" => position = value.int()?,
                _ => {}
            }
        }
        let role = json.at("role")?.text()?;
        let place = (role, kind, ordinal);
        if last.is_none_or(|(before, at)| before != place || at >= position) {
            if matches!(
                kind,
                "primary_link_control" | "secondary_link_control" | "apci"
            ) {
                found.push(Message {
                    role,
                    records: vec![],
                });
            }
            let message = found.last_mut().ok_or_else(|| bad("rows_record"))?;
            message.records.push(Record {
                kind,
                fields: vec![],
            });
        }
        last = Some((place, position));
        let record = found.last_mut().and_then(|m| m.records.last_mut());
        let record = record.ok_or_else(|| bad("rows_record"))?;
        record.fields.push(Field {
            name: json.at("name")?.text()?,
            form,
            json,
        });
    }
    Ok(found)
}

/// A message with its place in the capture.
struct Seen<'a> {
    role: &'a str,
    event: &'a J,
    said: Said<'a>,
    /// The packet with its first byte, and where that is in it.
    place: [(&'static str, J); 3],
    /// The first captured packet with some of its bytes, and where they begin in it.
    first: i64,
    offset: J,
    packet: &'a J,
    framing: &'static str,
    /// The sequence number of its first byte.
    sequence: u32,
    /// What the planner calls the requests that it can answer.
    answers: Vec<String>,
    reported: bool,
}

impl Seen<'_> {
    fn time(&self, name: &str) -> Result<J> {
        let stamp = self.packet.at("metadata")?.at("timestamp")?;
        match stamp.known() {
            Some(stamp) => stamp.at(name).cloned(),
            None => Ok(J::Null),
        }
    }

    /// What a response says about one item of its request, which can name a point more than once.
    /// None if the response names it another number of times, and not with the same state.
    fn echo(&self, asked: &[Item<'_>], ordinal: usize) -> Option<J> {
        let same = |item: &&Item<'_>| item.key == asked[ordinal].key;
        let told: Vec<_> = self.said.items.iter().filter(same).collect();
        let before = asked[..ordinal].iter().filter(same).count();
        let after = asked[ordinal..].iter().filter(same).count();
        let status = match told.first() {
            Some(_) if told.len() == before + after => &told[before].status,
            Some(first) if told.iter().all(|one| one.status == first.status) => &first.status,
            Some(_) => return None,
            None => &J::Null,
        };
        Some(status.clone())
    }
}

pub(super) struct Reader<'a, 'p> {
    pub analysis: &'a J,
    pub packets: &'p Packets<'a>,
    pub beside: &'p Beside,
}

impl<'a> Reader<'a, '_> {
    /// The first packet that has these bytes.
    fn place(&self, field: &J, refs: &References<'a>) -> Result<&'a J> {
        let mut found: Option<((i64, i64), &'a J)> = None;
        for id in field.at("witnesses")?.list()? {
            let span = refs.get(id.text()?).copied();
            let span = span.ok_or_else(|| bad("rows_reference"))?;
            let at = (self.packets.at(span)?.0, span.at("packet_offset")?.int()?);
            if found.is_none_or(|(before, _)| at < before) {
                found = Some((at, span));
            }
        }
        Ok(found.ok_or_else(|| bad("rows_witness"))?.1)
    }

    fn seen(
        &self,
        bundle: &'a J,
        message: &Message<'a>,
        event: &'a J,
        reported: bool,
    ) -> Result<Seen<'a>> {
        let app = nth(self.analysis.at("applications")?, event.at("application")?)?;
        let protocol = bundle.at("protocol")?;
        require(app.at("flow")? == bundle.at("flow")? && app.at("protocol")? == protocol)?;
        let told = app.at("data")?;
        let data = nth(told.at("messages")?, event.at("message")?)?;
        // Where its first captured bytes are. A later part can have been captured first.
        let mut earliest: Option<((i64, i64), &J)> = None;
        // The piece with its first byte, whenever that was captured.
        let mut start: Option<(i64, &J)> = None;
        for piece in pieces(told, data)? {
            for span in piece.at("raw")?.at("spans")?.list()? {
                let (n, packet) = self.packets.at(span)?;
                let at = (n, span.at("packet_start")?.int()?);
                if earliest.is_none_or(|(before, _)| at < before) {
                    earliest = Some((at, packet));
                }
            }
            let at = piece.at("stream_offset")?.int()?;
            if start.is_none_or(|(before, _)| at < before) {
                start = Some((at, piece));
            }
        }
        let ((first, place), packet) = earliest.ok_or_else(|| bad("rows_packets"))?;
        let (offset, start) = start.ok_or_else(|| bad("rows_frames"))?;
        // The name of a row has the place of the first byte. That is not the first field, which
        // comes some bytes later and can be in another packet.
        let spans = start.at("raw")?.at("spans")?.list()?;
        let begin = spans
            .iter()
            .find(|s| s.at("start").is_ok_and(|n| n.int().is_ok_and(|n| n == 0)));
        let begin = begin.ok_or_else(|| bad("rows_span"))?;
        let framed = data
            .get("boundary_verified")
            .is_none_or(|v| *v == J::Bool(true));
        let direction = app.at("direction")?;
        let stream = nth(
            nth(self.analysis.at("flows")?, bundle.at("flow")?)?.at("streams")?,
            direction,
        )?;
        let sequence = stream.at("base_sequence")?.int()?.checked_add(offset);
        let sequence = sequence.ok_or_else(|| bad("rows_sequence"))?;
        let said = match protocol.text()? {
            "dnp3" => dnp3(&message.records)?,
            _ => iec104(&message.records)?,
        };
        Ok(Seen {
            sequence: sequence.rem_euclid(1 << 32) as u32,
            answers: match message.role {
                "response" => answers(data, &said, direction.int()?)?,
                _ => vec![],
            },
            reported,
            role: message.role,
            event,
            said,
            place: [
                ("member", begin.at("member")?.clone()),
                ("frame", begin.at("frame")?.clone()),
                ("offset", super::number(begin.at("packet_start")?.int()?)?),
            ],
            first,
            offset: super::number(place)?,
            packet,
            framing: if framed { "verified" } else { "candidate" },
        })
    }

    pub(super) fn rows(
        &self,
        bundle: &'a J,
        candidate: &'a J,
        refs: &References<'a>,
        pair: &Pair<'a>,
        base: &Members,
    ) -> Result<Vec<J>> {
        let messages = messages(bundle, refs)?;
        let mut events = vec![];
        for (role, side) in [
            ("request", "requests"),
            ("response", "responses"),
            ("unknown", "unclassified_messages"),
        ] {
            if let Some(all) = candidate.get(side) {
                for (i, event) in all.list()?.iter().enumerate() {
                    events.push((role, event, reported(bundle, side, i)?));
                }
            }
        }
        require(
            messages
                .iter()
                .map(|m| m.role)
                .eq(events.iter().map(|e| e.0)),
        )?;
        let mut seen = vec![];
        for (message, (_, event, reported)) in messages.iter().zip(events) {
            seen.push(self.seen(bundle, message, event, reported)?);
        }
        let side = |role: &str| seen.iter().find(|one| one.role == role);
        let mut sides = (None, None);
        if pair.status.text()? == "paired" {
            sides = (side("request"), side("response"));
            require(seen.len() == 2 && sides.0.is_some() && sides.1.is_some())?;
        }
        let mut rows = vec![];
        for one in seen.iter().filter(|one| one.reported) {
            let (asked, told) = match one.role {
                "request" => (Some(one), sides.1),
                "response" => (sides.0, Some(one)),
                _ => sides,
            };
            for (ordinal, item) in one.said.items.iter().enumerate() {
                let status = match (one.role, told) {
                    ("request", Some(told)) => told.echo(&one.said.items, ordinal),
                    ("request", None) => Some(J::Null),
                    _ => Some(item.status.clone()),
                };
                rows.push(self.row(
                    bundle,
                    refs,
                    pair,
                    base,
                    one,
                    (asked, told),
                    ordinal,
                    status,
                )?);
            }
        }
        Ok(rows)
    }

    #[allow(clippy::too_many_arguments)]
    fn row(
        &self,
        bundle: &'a J,
        refs: &References<'a>,
        pair: &Pair<'a>,
        base: &Members,
        one: &Seen<'a>,
        (asked, told): (Option<&Seen<'a>>, Option<&Seen<'a>>),
        ordinal: usize,
        status: Option<J>,
    ) -> Result<J> {
        let item = &one.said.items[ordinal];
        let span = self.place(item.reference, refs)?;
        // The station answers a part of the request, and an error is about the rest of it.
        let refused = !item.reports && told.is_some_and(|told| told.said.refused);
        let time = |one: Option<&Seen<'_>>| one.map_or(Ok(J::Null), |one| one.time("unix_ns"));
        let head = |one: Option<&Seen<'a>>| match one {
            Some(one) => one.said.head.at("reference").cloned(),
            None => Ok(J::Null),
        };
        let refused = refused || !matches!(status, None | Some(J::Null | J::Number(0)));
        let sure = status.is_some();
        let flow = bundle.at("flow")?;
        let outcome = outcome(pair, flow, one, refused, sure, self.beside)?;
        // What a station reports by itself is no reply.
        let reply = told.filter(|_| outcome != "reported").map(|_| match sure {
            _ if refused => "rejected",
            true => "accepted",
            false => "unclear",
        });
        let mut row = Vec::with_capacity(56);
        row.push(("schema", ROW.schema.into()));
        row.extend(base.iter().cloned());
        row.extend([
            (
                "id",
                identity(ROW, base, one.role, &one.place, Some(ordinal)),
            ),
            ("flow", super::number(bundle.at("flow")?.int()?)?),
            (
                "transaction",
                super::number(bundle.at("transaction")?.int()?)?,
            ),
            ("message", one.event.clone()),
            ("role", one.role.into()),
            ("ordinal", J::Number(ordinal as u64)),
            ("protocol", bundle.at("protocol")?.clone()),
            ("source", one.packet.at("source")?.clone()),
            ("destination", one.packet.at("destination")?.clone()),
            ("item", item.kind.clone()),
            ("outcome", outcome.into()),
            ("reply", reply.map_or(J::Null, J::from)),
            ("command_status", status.unwrap_or(J::Null)),
            ("framing", one.framing.into()),
            ("first_frame", J::int(one.first)),
            ("offset", one.offset.clone()),
            ("member", span.at("member")?.clone()),
            ("frame", span.at("frame")?.clone()),
            ("time_ns", one.time("unix_ns")?),
            ("clock", one.time("raw")?),
            ("request_time_ns", time(asked)?),
            ("response_time_ns", time(told)?),
            ("reference", item.reference.at("reference")?.clone()),
            (
                "station_reference",
                one.said.station.at("reference")?.clone(),
            ),
            ("function_reference", one.said.head.at("reference")?.clone()),
            ("request_reference", head(asked)?),
            ("response_reference", head(told)?),
            ("bundle_sha256", bundle.at("bundle_sha256")?.clone()),
        ]);
        row.extend(one.said.common.iter().cloned());
        row.extend(item.members.iter().cloned());
        row.extend(pair.json());
        Ok(J::Object(row))
    }
}

fn nth<'a>(list: &'a J, n: &J) -> Result<&'a J> {
    let n = usize::try_from(n.int()?).map_err(|_| bad("rows_index"))?;
    list.list()?.get(n).ok_or_else(|| bad("rows_index"))
}

/// What has the bytes of a message: the message itself, or its DNP3 link frames.
fn pieces<'a>(told: &'a J, message: &'a J) -> Result<Vec<&'a J>> {
    if message.get("stream_offset").is_some() {
        return Ok(vec![message]);
    }
    let mut frames = vec![];
    for fragment in message.at("fragments")?.list()? {
        let fragment = nth(told.at("application_fragments")?, fragment)?;
        for frame in fragment.at("link_frames")?.list()? {
            frames.push(nth(told.at("link_frames")?, frame)?);
        }
    }
    Ok(frames)
}

/// The identifiers of the requests that a response from this direction can belong to.
fn answers(message: &J, said: &Said<'_>, direction: i64) -> Result<Vec<String>> {
    let number = |name| message.at(name)?.int();
    let asker = 1 - direction;
    let Some(format) = message.get("format") else {
        return Ok(match message.at("class")?.text()? {
            "response" => vec![format!(
                "d{}:{}:{}",
                number("destination")?,
                number("source")?,
                number("first_sequence")?
            )],
            _ => vec![],
        });
    };
    if format.text()? != "I" {
        return Ok(match message.at("u_function")?.known() {
            Some(function) => match function.int()? {
                0x0b => vec![format!("u0:{asker}")],
                0x23 => vec![format!("u1:{asker}")],
                0x83 => vec![format!("u2:{asker}")],
                _ => vec![],
            },
            None => vec![],
        });
    }
    let kinds = match number("cause")? {
        7 => "c",
        9 => "s",
        44..=47 => "cs",
        _ => "",
    };
    let members = said.items.first().map_or(&[][..], |item| &item.members);
    let object = match members.iter().find(|(name, _)| *name == "point") {
        Some((_, J::Null)) | None => String::new(),
        Some((_, object)) => format!(":{}", object.int()?),
    };
    let mut keys = vec![];
    for kind in kinds.chars() {
        for station in [number("common_address")?, 0xffff] {
            keys.push(format!(
                "{kind}{asker}:{station}:{}:{}{object}",
                number("type_id")?,
                number("originator")?
            ));
        }
    }
    Ok(keys)
}

/// What became of the request that a row is about. A reply that can belong to another one says
/// nothing certain about it, but a row of that reply keeps what the reply itself says.
fn outcome(
    pair: &Pair<'_>,
    flow: &J,
    one: &Seen<'_>,
    refused: bool,
    sure: bool,
    beside: &Beside,
) -> Result<&'static str> {
    if pair.is_candidate() && !(refused && one.role == "response") {
        return Ok("candidate");
    }
    if refused {
        return Ok("rejected");
    }
    if !sure {
        return Ok("unresolved");
    }
    Ok(match (pair.status.text()?, one.role, pair.reason.text()?) {
        ("paired", ..) => "answered",
        ("ambiguous", ..) => "ambiguous",
        (_, "unknown", _) => "unresolved",
        (_, _, "response_not_observed") => beside.reply_to(flow, one.sequence)?,
        (_, _, "request_not_observed") => beside.request_of(&one.answers),
        (
            ..,
            "captured_function_explicitly_suppresses_response"
            | "fragment_confirmation_observed_pairing_not_implemented",
        ) => "no_response_expected",
        (
            ..,
            "no_request_required"
            | "interrogation_reply_not_correlated"
            | "activation_termination_not_correlated",
        ) => "reported",
        _ => "unresolved",
    })
}
