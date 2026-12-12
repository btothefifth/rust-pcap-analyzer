//! Operator register maps reach `depth::decode` through `Context`
//! (DEPTH_CONTRACT: "caller-supplied register/device maps with explicit
//! word/byte order and rational scaling").
use pcap_evidence_core::json::Json;
use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
use pcap_evidence_core::ErrorCode;
use pcap_evidence_protocols::depth::{self, Context, Limits, Status};
use pcap_evidence_protocols::modbus::registers::{
    DeviceMap, RegisterField, RegisterMapping, Scalar,
};

fn evidence(bytes: &[u8]) -> EvidenceBytes {
    EvidenceBytes::from_packet(
        bytes,
        PacketId {
            capture: [2; 32],
            frame: 4,
            record_offset: 24,
        },
        60,
    )
}
fn field(name: &str, address: u16, scalar: Scalar, word_order: Vec<usize>) -> RegisterField {
    RegisterField {
        name: name.into(),
        address,
        scalar,
        word_order,
        swap_bytes_in_word: false,
        scale_numerator: 1,
        scale_denominator: 10,
        offset_numerator: -5,
        offset_denominator: 1,
        unit: "degC".into(),
    }
}
fn context(fields: Vec<RegisterField>, start_address: u16, unit_id: u8) -> Context {
    Context {
        register_map: Some(RegisterMapping {
            map: DeviceMap {
                identifier: "boiler-7".into(),
                unit_id: 1,
                fields,
            },
            start_address,
            unit_id,
        }),
        ..Context::default()
    }
}
fn value<'a>(report: &'a depth::Report, name: &str) -> &'a Json {
    &report
        .fields
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("missing field {name}"))
        .value
}
fn member<'a>(json: &'a Json, key: &str) -> &'a Json {
    let Json::Object(members) = json else {
        panic!("not an object: {json:?}");
    };
    &members.iter().find(|(k, _)| *k == key).unwrap().1
}

#[test]
fn modelled_registers_apply_word_order_and_exact_scaling() {
    // Registers 100..=102: 0x00fa, then a u32 stored low word first.
    let bytes = evidence(&[0x00, 0xfa, 0x00, 0x02, 0x00, 0x01]);
    let ctx = context(
        vec![
            field("temperature", 100, Scalar::U16, vec![0]),
            field("counter", 101, Scalar::U32, vec![1, 0]),
        ],
        100,
        1,
    );
    let report = depth::decode("modbus.modelled", &bytes, &ctx, &Limits::default()).unwrap();
    assert_eq!(report.protocol, "modbus.modelled");
    // 250 / 10 - 5 = 20 exactly.
    let temperature = member(value(&report, "temperature"), "interpretation");
    assert_eq!(member(temperature, "numerator"), &Json::from("20"));
    assert_eq!(member(temperature, "denominator"), &Json::from("1"));
    // Word order [1, 0] reads 0x0001_0002 = 65538; 65538 / 10 - 5 = 32744 / 5.
    let counter = value(&report, "counter");
    assert_eq!(
        member(counter, "ordered_bits"),
        &Json::from("0000000000010002")
    );
    let counter = member(counter, "interpretation");
    assert_eq!(member(counter, "raw"), &Json::from("65538"));
    assert_eq!(member(counter, "numerator"), &Json::from("32744"));
    assert_eq!(member(counter, "denominator"), &Json::from("5"));
    let temperature_field = report
        .fields
        .iter()
        .find(|f| f.name == "temperature")
        .unwrap();
    assert_eq!(temperature_field.range, 0..2);
}

#[test]
fn partially_observed_fields_are_incomplete_not_guessed() {
    let bytes = evidence(&[0x00, 0x01, 0x00, 0x02]);
    let ctx = context(vec![field("wide", 101, Scalar::U32, vec![0, 1])], 100, 1);
    let report = depth::decode("modbus.modelled", &bytes, &ctx, &Limits::default()).unwrap();
    assert!(report.fields.iter().all(|f| f.name != "wide"));
    let partial: Vec<_> = report
        .notes
        .iter()
        .filter(|n| n.status == Status::Incomplete && n.code == "model_field_not_fully_observed")
        .map(|n| n.range.clone())
        .collect();
    // Register 101 is observed at octets 2..4; register 102 is not.
    assert_eq!(partial, vec![2usize..4]);
}

#[test]
fn fields_starting_before_the_observation_are_incomplete_too() {
    // A u32 at registers 100..=101 when the observation starts at 101: only
    // its second word was seen, at octets 0..2.
    let bytes = evidence(&[0x00, 0x01, 0x00, 0x02]);
    let ctx = context(vec![field("wide", 100, Scalar::U32, vec![0, 1])], 101, 1);
    let report = depth::decode("modbus.modelled", &bytes, &ctx, &Limits::default()).unwrap();
    assert!(report.fields.iter().all(|f| f.name != "wide"));
    let partial: Vec<_> = report
        .notes
        .iter()
        .filter(|n| n.status == Status::Incomplete && n.code == "model_field_not_fully_observed")
        .map(|n| n.range.clone())
        .collect();
    assert_eq!(partial, vec![0usize..2]);
    // A field wholly before the observation is not mentioned.
    let ctx = context(vec![field("early", 90, Scalar::U16, vec![0])], 101, 1);
    let report = depth::decode("modbus.modelled", &bytes, &ctx, &Limits::default()).unwrap();
    assert!(report
        .notes
        .iter()
        .all(|n| n.code != "model_field_not_fully_observed"));
}

#[test]
fn modelled_registers_need_an_operator_map_for_the_same_unit() {
    let bytes = evidence(&[0, 1]);
    let missing = depth::decode(
        "modbus.modelled",
        &bytes,
        &Context::default(),
        &Limits::default(),
    )
    .unwrap_err();
    assert_eq!(
        (missing.code, missing.field),
        (ErrorCode::ProtocolFraming, "device_map")
    );
    let ctx = context(vec![field("t", 0, Scalar::U16, vec![0])], 0, 2);
    let mismatch = depth::decode("modbus.modelled", &bytes, &ctx, &Limits::default()).unwrap_err();
    assert_eq!(mismatch.detail, "unit identity mismatch");
    let ctx = context(vec![field("t", 0, Scalar::U16, vec![0, 0])], 0, 1);
    let invalid = depth::decode("modbus.modelled", &bytes, &ctx, &Limits::default()).unwrap_err();
    assert_eq!(invalid.field, "register_model");
}

#[test]
fn register_model_matches_its_pinned_sample() {
    let scalars = [
        Scalar::U16,
        Scalar::I16,
        Scalar::U32,
        Scalar::I32,
        Scalar::U64,
        Scalar::I64,
        Scalar::F32,
        Scalar::F64,
    ];
    let fields = scalars
        .iter()
        .enumerate()
        .map(|(i, scalar)| {
            let words = scalar.words();
            field(
                &format!("field-{i}"),
                u16::try_from(i * 4).unwrap(),
                *scalar,
                (0..words).rev().collect(),
            )
        })
        .collect();
    let map = DeviceMap {
        identifier: "boiler-7".into(),
        unit_id: 1,
        fields,
    };
    map.validate(&Limits::default()).unwrap();
    let output = map.json().encode();
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/schema_samples/register-model.json");
    if std::env::var("UPDATE_SCHEMA_SAMPLES").as_deref() == Ok("1") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &output).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&path).unwrap_or_default(),
        output,
        "{} differs; rerun with UPDATE_SCHEMA_SAMPLES=1 if intended",
        path.display()
    );
}

#[test]
fn scalar_conversion_preserves_exact_bit_and_arithmetic_evidence() {
    use pcap_evidence_protocols::modbus::registers::{convert, Conversion};
    let mut sensor = field("temp", 100, Scalar::I32, vec![0, 1]);
    sensor.offset_numerator = -40;
    assert_eq!(
        convert(&sensor, &(-15i32).to_be_bytes()).unwrap().1,
        Conversion::Rational {
            raw: -15,
            numerator: -83,
            denominator: 2
        }
    );
    let mut meter = field("meter", 20, Scalar::U32, vec![1, 0]);
    meter.swap_bytes_in_word = true;
    assert_eq!(convert(&meter, &[4, 3, 2, 1]).unwrap().0, 0x01020304);
    let mut wide = field("total", 100, Scalar::U64, vec![0, 1, 2, 3]);
    wide.scale_numerator = i64::MAX;
    wide.offset_denominator = 3;
    let e = convert(&wide, &u64::MAX.to_be_bytes()).unwrap_err();
    assert_eq!(
        (e.code, e.field),
        (ErrorCode::LimitExceeded, "model_rational")
    );
    let mut float = field("volts", 12, Scalar::F32, vec![0, 1]);
    float.scale_denominator = 1;
    float.offset_numerator = 0;
    for bits in [0x7fc0_0042u32, f32::INFINITY.to_bits()] {
        let (raw, val) = convert(&float, &bits.to_be_bytes()).unwrap();
        assert_eq!(raw, u64::from(bits));
        assert!(matches!(val, Conversion::Float { scaled: None, .. }));
    }
    let (_, val) = convert(&float, &0.1f32.to_be_bytes()).unwrap();
    let Conversion::Float { raw, scaled } = val else {
        panic!()
    };
    assert_eq!(raw.to_string(), "0.10000000149011612");
    assert_eq!(scaled, Some(f64::from(0.1f32)));
}
