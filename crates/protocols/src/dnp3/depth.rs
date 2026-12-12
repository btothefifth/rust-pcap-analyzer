//! Additional DNP3 value/control/file observations, not endpoint emulation.
//! Object bytes are scoped to ONE application fragment. Application fragments
//! keep their own object headers; their raw object regions are never concatenated.
use crate::depth::model::*;
use pcap_evidence_core::{json::Json, provenance::EvidenceBytes, Error, Result};

#[derive(Clone, Copy)]
struct Shape {
    width: usize,
    flags: bool,
    signed: bool,
    float: bool,
    time: usize,
    packed: usize,
    time_interval: bool,
    status_last: bool,
}
/// Binary values share the flags octet. Group 52 delays are scalar values.
/// Group 12 CROBs are decoded separately before this lookup.
fn shape(g: u8, v: u8, function: u8) -> Option<Shape> {
    use super::objects::Shape as Root;
    let s = Shape {
        width: 0,
        flags: false,
        signed: false,
        float: false,
        time: 0,
        packed: 0,
        time_interval: false,
        status_last: false,
    };
    if g == 34 && !matches!(function, 0x81 | 0x82) {
        return None;
    }
    Some(match super::objects::shape(g, v)? {
        Root::Packed { bits } => Shape {
            packed: usize::from(bits),
            ..s
        },
        Root::Binary { time, .. } => Shape {
            flags: true,
            time,
            ..s
        },
        Root::Counter { width, flags, time } => Shape {
            width,
            flags,
            time,
            ..s
        },
        Root::Analog {
            width,
            flags,
            float,
            signed,
            time,
            status_last,
        } => Shape {
            width,
            flags,
            signed,
            float,
            time,
            status_last,
            ..s
        },
        Root::Time { width: 6 } => Shape { time: 6, ..s },
        Root::Time { width } | Root::Octets { width } => Shape { width, ..s },
        Root::TimeAndInterval { width } if matches!(function, 0x81 | 0x82) => Shape {
            width,
            time_interval: true,
            ..s
        },
        Root::TimeAndInterval { .. } | Root::Attribute | Root::ControlRelayOutput => return None,
    })
}

pub fn objects(bytes: &EvidenceBytes, function: u8, l: &Limits) -> Result<Report> {
    let b = bytes.data();
    let mut r = Report::new("dnp3.objects", bytes, l)?;
    r.add(
        "application_function",
        function.into(),
        0..0,
        "caller_application_header",
    )?;
    if !matches!(function,1..=6|0x81|0x82|25..=30) {
        r.note(
            Status::Unsupported,
            "application_function_not_in_depth_subset",
            0,
            b.len(),
        )?;
        return Ok(r);
    }
    let mut p = 0;
    let mut total = 0usize;
    let mut header_index = 0;
    while p < b.len() {
        let start = p;
        if b.len() - p < 3 {
            r.note(Status::Incomplete, "object_header_truncated", p, b.len())?;
            break;
        }
        let (g, v, q) = (b[p], b[p + 1], b[p + 2]);
        p += 3;
        header_index += 1;
        r.add(
            format!("header[{header_index}]"),
            Json::object([
                ("group", g.into()),
                ("variation", v.into()),
                ("qualifier", q.into()),
            ]),
            start..p,
            "dnp3_object_header",
        )?;
        if q == 0x5b {
            if g != 70 {
                r.note(
                    Status::Unsupported,
                    "free_format_group_not_supported",
                    start,
                    b.len(),
                )?;
                break;
            }
            need(b, p + 1, "dnp3_freeformat_count")?;
            let count = usize::from(b[p]);
            p += 1;
            if count > l.elements {
                return Err(Error::limit("dnp3_objects"));
            }
            for i in 0..count {
                let at = p;
                let n = usize::from(le16(b, p)?);
                p += 2;
                need(b, p + n, "dnp3_freeformat_object")?;
                file(&mut r, g, v, &b[p..p + n], p, i, l)?;
                p += n;
                r.charge(p - at)?;
            }
            continue;
        }
        let prefix_code = q >> 4;
        let prefix = match prefix_code {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 4,
            _ => {
                r.note(
                    Status::Unsupported,
                    "object_prefix_format_unknown",
                    start,
                    b.len(),
                )?;
                break;
            }
        };
        let range = q & 15;
        let mut first = 0u64;
        let count = match range {
            0..=2 => {
                if prefix != 0 {
                    r.note(
                        Status::Unsupported,
                        "index_prefix_with_start_stop",
                        start,
                        b.len(),
                    )?;
                    break;
                }
                let n = 1usize << range;
                need(b, p + 2 * n, "dnp3_start_stop")?;
                first = uint(&b[p..p + n], true)?;
                let stop = uint(&b[p + n..p + 2 * n], true)?;
                if stop < first {
                    return Err(bad("dnp3_range", p, "inverted start/stop"));
                }
                p += 2 * n;
                usize::try_from(stop - first + 1).map_err(|_| Error::limit("dnp3_count"))?
            }
            6 => {
                if function == 1 && prefix == 0 {
                    r.add(
                        format!("header[{header_index}].all_objects"),
                        true.into(),
                        start..p,
                        "read_selector_not_value_count",
                    )?;
                    continue;
                }
                r.note(
                    Status::Unsupported,
                    "all_objects_without_value_count",
                    start,
                    b.len(),
                )?;
                break;
            }
            7..=9 => {
                let n = 1usize << (range - 7);
                need(b, p + n, "dnp3_count")?;
                let c = usize::try_from(uint(&b[p..p + n], true)?)
                    .map_err(|_| Error::limit("dnp3_count"))?;
                p += n;
                c
            }
            _ => {
                r.note(
                    Status::Unsupported,
                    "range_qualifier_unknown",
                    start,
                    b.len(),
                )?;
                break;
            }
        };
        total = total
            .checked_add(count)
            .ok_or_else(|| Error::limit("dnp3_objects"))?;
        if total > l.elements {
            return Err(Error::limit("dnp3_objects"));
        }
        if function == 1 {
            if prefix != 0 {
                need(b, p + count * prefix, "dnp3_read_indices")?;
                for i in 0..count {
                    r.u(
                        format!("read_index[{i}]"),
                        uint(&b[p..p + prefix], true)?,
                        p..p + prefix,
                    )?;
                    p += prefix;
                }
            }
            continue;
        }
        if (3..=6).contains(&function) && !matches!(g, 12 | 41) {
            r.note(
                Status::Unsupported,
                "control_function_object_mismatch",
                start,
                b.len(),
            )?;
            break;
        }
        if g == 120 || g == 121 || g == 122 {
            r.note(
                Status::Unsupported,
                "secure_authentication_requires_reviewed_security_context",
                start,
                b.len(),
            )?;
            break;
        }
        if g == 12 && v == 1 {
            for i in 0..count {
                let mut index = first + i as u64;
                if prefix > 0 {
                    need(b, p + prefix, "crob_index")?;
                    index = uint(&b[p..p + prefix], true)?;
                    p += prefix;
                }
                need(b, p + 11, "crob")?;
                r.add(
                    format!("control[{i}]"),
                    Json::object(
                        [
                            ("point_index", Json::int(index)),
                            ("control_code", b[p].into()),
                            ("operation_type", (b[p] & 15).into()),
                            ("queue", (b[p] & 16 != 0).into()),
                            ("clear", (b[p] & 32 != 0).into()),
                            ("trip_close", (b[p] >> 6).into()),
                            ("count", b[p + 1].into()),
                            ("on_time_ms", le32(b, p + 2)?.into()),
                            ("off_time_ms", le32(b, p + 6)?.into()),
                            ("status", b[p + 10].into()),
                        ]
                        .into_iter()
                        .chain(crate::claims::members(crate::claims::CONTROL_OPERATION)),
                    ),
                    p..p + 11,
                    "control_relay_output_block",
                )?;
                p += 11;
            }
            continue;
        }
        let Some(s) = shape(g, v, function) else {
            r.note(
                Status::Unsupported,
                "unknown_object_width_no_resynchronization",
                start,
                b.len(),
            )?;
            break;
        };
        if s.packed > 0 {
            if prefix != 0 || range > 2 {
                r.note(
                    Status::Unsupported,
                    "packed_requires_start_stop",
                    start,
                    b.len(),
                )?;
                break;
            }
            let n = (count * s.packed).div_ceil(8);
            need(b, p + n, "packed_points")?;
            for i in 0..count {
                let bit = i * s.packed;
                let at = p + bit / 8;
                let mask = (1u8 << s.packed) - 1;
                r.add(
                    format!("point[{i}]"),
                    Json::object([
                        ("index", (first + i as u64).to_string().into()),
                        ("value", ((b[at] >> (bit % 8)) & mask).into()),
                        ("bit", ((bit % 8) as u8).into()),
                        // One or two bits: the width fits a u8.
                        ("width", (s.packed as u8).into()),
                    ]),
                    at..at + 1,
                    "packed_point",
                )?;
            }
            p += n;
            continue;
        }
        for i in 0..count {
            let mut index = first + i as u64;
            if prefix > 0 {
                need(b, p + prefix, "dnp3_index")?;
                index = uint(&b[p..p + prefix], true)?;
                p += prefix;
            }
            let size = s.width + usize::from(s.flags) + s.time + usize::from(s.status_last);
            need(b, p + size, "dnp3_value")?;
            let mut at = p;
            let mut fields = vec![
                ("point_index", index.to_string().into()),
                ("group", g.into()),
                ("variation", v.into()),
            ];
            if s.flags {
                fields.push(("flags_or_command_status", b[at].into()));
                at += 1;
            }
            if s.time_interval {
                let (time, interval, units) = super::objects::time_interval(&b[at..at + s.width]);
                fields.push(("raw_time_ms48", time.to_string().into()));
                fields.push(("interval", interval.to_string().into()));
                if let Some(units) = units {
                    fields.push(("interval_units", units.into()));
                }
            } else if g == 110 || g == 111 {
                fields.push((
                    "octet_string_sha256",
                    pcap_evidence_core::sha256::hex(&pcap_evidence_core::sha256::digest(
                        &b[at..at + s.width],
                    ))
                    .into(),
                ));
            } else if s.width > 0 {
                let value = if s.float {
                    Json::object([
                        ("kind", "ieee754_bits".into()),
                        ("bits", hex(&b[at..at + s.width])),
                        ("byte_order", "little".into()),
                    ])
                } else if s.signed {
                    signed(&b[at..at + s.width], true)?.to_string().into()
                } else {
                    uint(&b[at..at + s.width], true)?.to_string().into()
                };
                fields.push(("value", value));
            }
            at += s.width;
            if s.time > 0 {
                fields.push((
                    if s.time == 6 {
                        "raw_time_ms48"
                    } else {
                        "relative_time_ms_unresolved"
                    },
                    uint(&b[at..at + s.time], true)?.to_string().into(),
                ));
                at += s.time;
            }
            if s.status_last {
                fields.push(("command_status", b[at].into()));
            }
            r.add(
                format!("point[{i}]"),
                Json::Object(fields),
                p..p + size,
                "object_group_variation_layout",
            )?;
            p += size;
        }
    }
    Ok(r)
}
fn file(r: &mut Report, _g: u8, v: u8, b: &[u8], base: usize, i: usize, _l: &Limits) -> Result<()> {
    use super::file_object::{parse, FileObject, FileObjectError};
    let digest = |range: std::ops::Range<usize>| -> Json {
        pcap_evidence_core::sha256::hex(&pcap_evidence_core::sha256::digest(&b[range])).into()
    };
    let object = match parse(v, b) {
        Ok(object) => object,
        Err(FileObjectError::Short { minimum }) => {
            let field = match v {
                3 => "file_command",
                4 => "file_status",
                5 | 6 => "file_transport",
                _ => "file_descriptor",
            };
            need(b, minimum, field)?;
            unreachable!("a short body fails `need`");
        }
        Err(FileObjectError::NameRange) => {
            return Err(bad("file_name_range", base, "invalid filename range"))
        }
        Err(FileObjectError::Variation) => {
            r.note(
                Status::Unsupported,
                "file_object_variation_opaque",
                base,
                base + b.len(),
            )?;
            return Ok(());
        }
    };
    let mut fields = vec![("variation", v.into())];
    match object {
        FileObject::Authentication => {
            r.note(
                Status::Unsupported,
                "file_authentication_credentials_not_extracted",
                base,
                base + b.len(),
            )?;
            return Ok(());
        }
        FileObject::Command {
            name,
            creation_ms,
            permissions,
            auth_key: _,
            file_size,
            mode,
            maximum_block_size,
            request_id,
        } => fields.extend([
            ("file_name_offset", name.start.to_string().into()),
            ("file_name_length", name.len().to_string().into()),
            ("creation_time_ms48", creation_ms.to_string().into()),
            ("permissions", permissions.into()),
            ("authentication_key_present_not_extracted", true.into()),
            ("file_size", file_size.into()),
            ("mode", mode.into()),
            ("maximum_block", maximum_block_size.into()),
            ("request_id", request_id.into()),
            ("filename_sha256", digest(name)),
        ]),
        FileObject::CommandStatus {
            handle,
            file_size,
            maximum_block_size,
            request_id,
            status,
            text,
        } => {
            fields.extend([
                ("file_handle", handle.into()),
                ("file_size", file_size.into()),
                ("maximum_block", maximum_block_size.into()),
                ("request_id", request_id.into()),
                ("status", status.into()),
            ]);
            if !text.is_empty() {
                let length = text.len().to_string();
                fields.push(("status_text_sha256", digest(text)));
                fields.push(("status_text_bytes", length.into()));
            }
        }
        FileObject::Transport {
            handle,
            block,
            content,
        } => fields.extend([
            ("file_handle", handle.into()),
            ("block_number", block.into()),
            ("content_sha256", digest(content.clone())),
            ("content_bytes", content.len().to_string().into()),
        ]),
        FileObject::TransportStatus {
            handle,
            block,
            status,
            text,
        } => {
            fields.extend([
                ("file_handle", handle.into()),
                ("block_number", block.into()),
                ("status", status.into()),
            ]);
            if !text.is_empty() {
                let length = text.len().to_string();
                fields.push(("status_text_sha256", digest(text)));
                fields.push(("status_text_bytes", length.into()));
            }
        }
        FileObject::Descriptor {
            name,
            file_type,
            file_size,
            creation_ms,
            permissions,
            request_id,
        } => fields.extend([
            ("file_name_offset", name.start.to_string().into()),
            ("file_name_length", name.len().to_string().into()),
            ("file_type", file_type.into()),
            ("file_size", file_size.into()),
            ("creation_time_ms48", creation_ms.to_string().into()),
            ("permissions", permissions.into()),
            ("request_id", request_id.into()),
            ("filename_sha256", digest(name)),
        ]),
        FileObject::Specification { bytes } => fields.extend([
            ("file_specification_bytes", bytes.len().to_string().into()),
            ("file_specification_sha256", digest(bytes)),
        ]),
    }
    r.add(
        format!("file_object[{i}]"),
        Json::Object(fields),
        base..base + b.len(),
        "file_object_metadata_no_file_path_execution",
    )
}

/// Application-message sequence tracking without splicing object-header regions.
/// The caller feeds CRC-validated, transport-reassembled application fragments.
pub struct ApplicationSequence {
    sequence: Option<u8>,
    function: Option<u8>,
    fragments: usize,
    limit: usize,
    tainted: bool,
}
impl ApplicationSequence {
    pub fn new(limit: usize) -> Result<Self> {
        if limit == 0 {
            return Err(Error::limit("dnp_fragment_count"));
        }
        Ok(Self {
            sequence: None,
            function: None,
            fragments: 0,
            limit,
            tainted: false,
        })
    }
    pub fn observe(
        &mut self,
        control: u8,
        function: u8,
        fragment: &EvidenceBytes,
        l: &Limits,
    ) -> Result<Report> {
        let first = control & 128 != 0;
        let final_fragment = control & 64 != 0;
        let seq = control & 15;
        let mut report = if first && final_fragment {
            objects(fragment, function, l)?
        } else {
            let mut incomplete = Report::new("dnp3.objects", fragment, l)?;
            incomplete.note(
                Status::Incomplete,
                "application_fragment_needs_verified_message_assembly",
                0,
                fragment.len(),
            )?;
            incomplete
        };
        if first {
            if self.sequence.is_some() {
                report.note(
                    Status::Incomplete,
                    "new_first_interrupts_application_message",
                    0,
                    fragment.len(),
                )?;
            }
            self.sequence = Some(seq);
            self.function = Some(function);
            self.fragments = 0;
            self.tainted = false;
        } else if self.sequence.is_none() {
            self.tainted = true;
            report.note(
                Status::Incomplete,
                "missing_first_application_fragment",
                0,
                fragment.len(),
            )?;
        } else if self.sequence != Some(seq) || self.function != Some(function) {
            self.tainted = true;
            report.note(
                Status::Ambiguous,
                "application_sequence_or_function_conflict",
                0,
                fragment.len(),
            )?;
        }
        self.fragments += 1;
        if self.fragments > self.limit {
            return Err(Error::limit("dnp_fragment_count"));
        }
        self.sequence = Some((seq + 1) & 15);
        self.function = Some(function);
        report.add(
            "application_sequence",
            Json::object([
                ("fragment_count", self.fragments.to_string().into()),
                ("final", final_fragment.into()),
                ("sequence_consistent", (!self.tainted).into()),
                ("object_regions_spliced", false.into()),
            ]),
            0..0,
            "observed_application_control_sequence",
        )?;
        if final_fragment {
            self.sequence = None;
            self.function = None;
            self.fragments = 0;
        }
        Ok(report)
    }
    pub fn gap(&mut self) {
        self.sequence = None;
        self.function = None;
        self.fragments = 0;
        self.tainted = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_evidence_core::provenance::PacketId;

    #[test]
    fn time_interval_is_scoped_to_responses_and_advances_to_the_next_header() {
        let bytes = EvidenceBytes::from_packet(
            &[
                50, 4, 7, 1, 1, 2, 0, 0, 0, 0, 4, 3, 0, 0, 5, 52, 1, 7, 1, 8, 0,
            ],
            PacketId {
                capture: [1; 32],
                frame: 1,
                record_offset: 0,
            },
            0,
        );
        for function in [0x81, 0x82] {
            let text = objects(&bytes, function, &Limits::default())
                .unwrap()
                .json()
                .encode();
            for member in [
                r#""raw_time_ms48":"513""#,
                r#""interval":"772""#,
                r#""interval_units":5"#,
                r#""value":"8""#,
            ] {
                assert!(text.contains(member), "{member} in {text}");
            }
        }
        let write = objects(&bytes, 2, &Limits::default())
            .unwrap()
            .json()
            .encode();
        assert!(write.contains("unknown_object_width_no_resynchronization"));
        assert!(!write.contains("interval_units"));
    }

    #[test]
    fn response_deadbands_keep_unsigned_and_float_bits_after_an_interval() {
        let raw = [
            50, 2, 7, 1, 1, 2, 0, 0, 0, 0, 4, 3, 0, 0, 34, 1, 0x17, 1, 7, 0xfa, 0xff, 34, 2, 0x17,
            1, 8, 0xfd, 0xff, 0xff, 0xff, 34, 3, 0x17, 1, 9, 0, 0, 0xc0, 0x3f,
        ];
        let data = |b: &[u8]| {
            EvidenceBytes::from_packet(
                b,
                PacketId {
                    capture: [1; 32],
                    frame: 2,
                    record_offset: 25,
                },
                10,
            )
        };
        for function in [0x81, 0x82] {
            let text = objects(&data(&raw), function, &Limits::default())
                .unwrap()
                .json()
                .encode();
            for field in [
                r#""raw_time_ms48":"513""#,
                r#""interval":"772""#,
                r#""value":"65530""#,
                r#""value":"4294967293""#,
                r#""bits":"0000c03f""#,
                r#""point_index":"9""#,
            ] {
                assert!(text.contains(field), "{field} missing in {text}");
            }
            assert!(!text.contains("interval_units"));
            assert!(!text.contains("flags_or_command_status"));
        }
        for start in [0, 14, 21, 30] {
            let write = objects(&data(&raw[start..]), 2, &Limits::default())
                .unwrap()
                .json()
                .encode();
            assert!(write.contains("unknown_object_width_no_resynchronization"));
        }
        for end in [13, 20, 29, 38] {
            assert!(objects(&data(&raw[..end]), 0x81, &Limits::default()).is_err());
        }
    }

    #[test]
    fn a_control_relay_output_block_renders_numbers_and_its_claim_from_the_table() {
        // SELECT (function 3): group 12 variation 1, qualifier 0x17 (one-octet
        // count and index), one block for point 5: latch on, count 1, on 7 ms,
        // off 8 ms, status 0.
        let object = [12, 1, 0x17, 1, 5, 0x41, 1, 7, 0, 0, 0, 8, 0, 0, 0, 0];
        let bytes = EvidenceBytes::from_packet(
            &object,
            PacketId {
                capture: [1; 32],
                frame: 1,
                record_offset: 0,
            },
            0,
        );
        let text = objects(&bytes, 3, &Limits::default())
            .unwrap()
            .json()
            .encode();
        for member in [
            "\"point_index\":\"5\"",
            "\"on_time_ms\":7",
            "\"off_time_ms\":8",
            "\"physical_operation_verified\":false",
        ] {
            assert!(text.contains(member), "{member} in {text}");
        }
    }
}
