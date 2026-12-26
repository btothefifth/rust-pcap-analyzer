//! What a DNP3 master sends: commands, writes, and requests that only name objects.
use pcap_evidence_core::provenance::{EvidenceBytes, PacketId};
use pcap_evidence_protocols::dnp3::workflow;
use pcap_evidence_protocols::report::{Limits, Report, Status, Value};

fn evidence(function: u8, objects: &[u8]) -> EvidenceBytes {
    EvidenceBytes::from_packet(
        &[&[0xc1, function], objects].concat(),
        PacketId {
            capture: [3; 32],
            frame: 1,
            record_offset: 24,
        },
        54,
    )
}
fn decode(raw: &EvidenceBytes) -> Report<'_> {
    workflow::application(raw, Limits::default()).unwrap()
}
/// The fields with this name: their values, and the bytes that they were read from.
fn fields(report: &Report<'_>, name: &str) -> Vec<(Value, Vec<u8>)> {
    let fields = report.records().iter().flat_map(|r| r.fields());
    let raw = report.source().data();
    let found = fields.filter(|f| f.name() == name);
    found
        .map(|f| (f.value().clone(), raw[f.range()].to_vec()))
        .collect()
}
fn last_issue(report: &Report<'_>) -> &'static str {
    report.issues().last().unwrap().code
}

const CROB: [u8; 17] = [12, 1, 0x28, 1, 0, 5, 0, 0x41, 1, 100, 0, 0, 0, 200, 0, 0, 0];
/// A header for one point with a number of two bytes.
fn one(group: u8, variation: u8) -> Vec<u8> {
    vec![group, variation, 0x28, 1, 0, 0x34, 0x12]
}

#[test]
fn a_command_to_an_analog_output_has_its_value_and_status() {
    let double = 1e300_f64;
    let cases = [
        (
            1,
            (-70000_i32).to_le_bytes().to_vec(),
            Value::Signed(-70000),
        ),
        (2, (-3_i16).to_le_bytes().to_vec(), Value::Signed(-3)),
        (
            3,
            1.5_f32.to_le_bytes().to_vec(),
            Value::Float32Bits(0x3fc0_0000),
        ),
        (
            4,
            double.to_le_bytes().to_vec(),
            Value::Float64Bits(double.to_bits()),
        ),
    ];
    for function in [3, 4, 5, 6] {
        for (variation, bytes, value) in &cases {
            let objects = [one(41, *variation), bytes.clone(), vec![9]].concat();
            let raw = evidence(function, &objects);
            let report = decode(&raw);
            assert_eq!(report.status(), Status::DecodedSubset);
            assert_eq!(fields(&report, "value"), [(value.clone(), bytes.clone())]);
            let status = (Value::Unsigned(9), vec![9]);
            assert_eq!(fields(&report, "command_status"), [status]);
            let point = (Value::Unsigned(0x1234), vec![0x34, 0x12]);
            assert_eq!(fields(&report, "point_index"), [point]);
            for end in 7..objects.len() {
                let raw = evidence(function, &objects[..end]);
                let report = decode(&raw);
                assert_eq!(report.status(), Status::Incomplete, "cut at {end}");
                assert_eq!(fields(&report, "value"), []);
            }
        }
    }
}

#[test]
fn a_command_can_name_both_kinds_of_output_and_nothing_else() {
    let analog = [one(41, 2), vec![7, 0, 0]].concat();
    let both = [&CROB[..], &[0], &analog[..]].concat();
    let raw = evidence(5, &both);
    let report = decode(&raw);
    assert_eq!(report.status(), Status::DecodedSubset);
    assert_eq!(fields(&report, "control_code").len(), 1);
    assert_eq!(fields(&report, "value"), [(Value::Signed(7), vec![7, 0])]);
    // An analog input is no output. What comes before it stays.
    let raw = evidence(5, &[&analog[..], &[30, 4, 0x17, 1, 3, 1, 0]].concat());
    let report = decode(&raw);
    assert_eq!(report.status(), Status::Unsupported);
    assert_eq!(last_issue(&report), "dnp3_control_function_object_mismatch");
    assert_eq!(fields(&report, "value").len(), 1);
}

#[test]
fn a_write_has_the_values_that_it_sets() {
    let time = [1, 2, 3, 4, 5, 6];
    let cases: [(Vec<u8>, &str, Value); 9] = [
        // The usual way to say that the restart of a station was noticed.
        (vec![80, 1, 0, 7, 7, 0], "value", Value::Boolean(false)),
        (vec![10, 1, 0, 0, 0, 1], "value", Value::Boolean(true)),
        (
            vec![34, 1, 0, 2, 2, 0xfa, 0xff],
            "value",
            Value::Unsigned(65530),
        ),
        (
            vec![34, 2, 0, 2, 2, 1, 0, 0, 0x80],
            "value",
            Value::Unsigned(0x8000_0001),
        ),
        (
            vec![34, 3, 0, 2, 2, 0, 0, 0xc0, 0x3f],
            "value",
            Value::Float32Bits(0x3fc0_0000),
        ),
        (vec![102, 1, 0, 4, 4, 200], "value", Value::Unsigned(200)),
        (
            vec![0, 240, 0, 0, 0, 2, 1, 12],
            "value",
            Value::Unsigned(12),
        ),
        (
            [&[50, 1, 7, 1], &time[..]].concat(),
            "time",
            Value::Milliseconds48(0x0605_0403_0201),
        ),
        (
            [&[50, 3, 7, 1], &time[..]].concat(),
            "time",
            Value::Milliseconds48(0x0605_0403_0201),
        ),
    ];
    for (objects, name, value) in cases {
        let raw = evidence(2, &objects);
        let report = decode(&raw);
        assert_eq!(report.status(), Status::DecodedSubset, "{objects:?}");
        let found = fields(&report, name);
        assert_eq!(found.len(), 1, "{objects:?}");
        assert_eq!(found[0].0, value);
    }
    // Text is kept as its length and digest, as in a response.
    let raw = evidence(2, &[110, 3, 0, 1, 1, b'a', b'b', b'c']);
    let report = decode(&raw);
    assert_eq!(report.status(), Status::DecodedSubset);
    let [(Value::OctetsSha256 { length: 3, .. }, bytes)] = &fields(&report, "value")[..] else {
        panic!("{:?}", fields(&report, "value"))
    };
    assert_eq!(bytes, b"abc");
}

#[test]
fn a_write_of_anything_else_stops_there() {
    let time = [50, 1, 7, 1, 1, 2, 3, 4, 5, 6];
    let values = |group, variation| vec![group, variation, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7];
    for objects in [
        values(1, 2),
        values(10, 2),
        values(20, 1),
        values(30, 1),
        values(41, 1),
    ] {
        let raw = evidence(2, &[&time[..], &objects].concat());
        let report = decode(&raw);
        assert_eq!(report.status(), Status::Unsupported, "{objects:?}");
        assert_eq!(last_issue(&report), "dnp3_write_object_outside_subset");
        assert_eq!(fields(&report, "time").len(), 1);
        assert_eq!(fields(&report, "value"), []);
    }
    // Names of objects without values cannot be written.
    for header in [[34, 0, 6], [0, 254, 6], [110, 0, 6]] {
        let raw = evidence(2, &header);
        assert_eq!(
            last_issue(&decode(&raw)),
            "dnp3_write_object_outside_subset"
        );
    }
    let twice = [&[50, 1, 7, 2], &time[4..], &time[4..]].concat();
    let raw = evidence(2, &twice);
    assert_eq!(
        last_issue(&decode(&raw)),
        "dnp3_time_write_requires_count_one"
    );
}

#[test]
fn freezes_and_classes_only_name_objects() {
    for function in [7, 8, 9, 10] {
        let raw = evidence(function, &[20, 0, 6, 30, 0, 0, 2, 9, 20, 0, 0x17, 2, 4, 6]);
        let report = decode(&raw);
        assert_eq!(report.status(), Status::DecodedSubset);
        let groups = fields(&report, "group");
        let groups: Vec<_> = groups.iter().map(|(_, bytes)| bytes[0]).collect();
        assert_eq!(groups, [20, 30, 20]);
        let points = fields(&report, "point_index");
        assert_eq!(points.len(), 2);
        assert_eq!(points[1], (Value::Unsigned(6), vec![6]));
        assert!(report
            .records()
            .iter()
            .any(|r| r.kind() == "freeze_request"));
    }
    let raw = evidence(22, &[60, 3, 6, 1, 0, 6, 30, 0, 1, 0, 0, 5, 0]);
    let report = decode(&raw);
    assert_eq!(report.status(), Status::DecodedSubset);
    let class = [(Value::Unsigned(2), vec![3])];
    assert_eq!(fields(&report, "class"), class);
    assert_eq!(
        fields(&report, "range_stop"),
        [(Value::Unsigned(5), vec![5, 0])]
    );
    for function in [7, 9, 22] {
        let raw = evidence(function, &[]);
        assert_eq!(last_issue(&decode(&raw)), "dnp3_workflow_objects_required");
    }
    // A freeze at a time begins with a value, which is not decoded.
    let raw = evidence(11, &[50, 2, 7, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 20, 0, 6]);
    assert_eq!(last_issue(&decode(&raw)), "dnp3_workflow_outside_subset");
}
