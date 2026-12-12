//! Synthetic confirmed MMS PDUs, without negotiated context or live endpoints.
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    ErrorCode,
};
use pcap_evidence_product::{
    deep::{self, Limits, Status},
    protocols::Protocol::Mms,
};
use pcap_evidence_protocols::iso::depth;
use pcap_evidence_testkit::{
    hex::{decode as hex, encode},
    json::{self, Value},
    sha256,
};

fn report(b: &[u8], limits: &Limits) -> pcap_evidence_core::Result<deep::Report> {
    let ev = EvidenceBytes::from_packet(
        b,
        PacketId {
            capture: [1; 32],
            frame: 1,
            record_offset: 24,
        },
        54,
    );
    depth::mms(&ev, limits)
}

#[track_caller]
fn decoded(b: &[u8]) -> Value {
    let d = Mms.decode(b).unwrap();
    assert_eq!(d.consumed, b.len());
    assert_eq!(d.support, "implemented-partial");
    let v = json::document(d.json().encode_bounded(1024 * 1024).unwrap());
    assert_eq!(v.str_at("decoder_version"), "product-framing/3");
    assert!(!v.bool_at("endpoint_behavior_established"));
    assert!(!v.bool_at("payload_semantics_complete"));
    let r = report(b, &Limits::default()).unwrap();
    let service = r.fields.iter().find(|f| f.name == "service").unwrap();
    let service = json::document(service.value.encode());
    let node = if service.has("tree.preorder") {
        service.at("tree.preorder[0]")
    } else {
        service.at("tree")
    };
    assert_eq!(node.u64_at("tag"), v.dec_at("fields.mms_service"));
    let content = node.dec_at("value_start") as usize..node.dec_at("value_end") as usize;
    assert_eq!(node.str_at("raw_value_sha256"), sha256::hex(&b[content]));
    for f in &d.fields {
        assert!(f.start < f.end && f.end <= b.len());
        if f.name != "pdu_tag" {
            let depth = r.fields.iter().find(|other| other.name == f.name).unwrap();
            assert_eq!(depth.range, f.start..f.end);
            assert_eq!(depth.value, f.value);
        }
        let Value::Array(rows) = v.at("fields").at(f.name) else {
            continue;
        };
        let mut previous = f.start;
        for row in rows {
            assert!(!row.bool_at("device_effect_established"));
            let start = row.dec_at("start") as usize;
            let end = row.dec_at("end") as usize;
            assert!(previous <= start && start < end && end <= f.end);
            previous = end;
            for field in row.array_at("field_ranges") {
                let key = field.str_at("name");
                assert!(row.has(key));
                let lo = field.dec_at("start") as usize;
                let hi = field.dec_at("end") as usize;
                assert!(start <= lo && lo < hi && hi <= end);
                if key.ends_with("_sha256") {
                    assert_eq!(row.str_at(key), sha256::hex(&b[lo..hi]));
                }
            }
        }
    }
    v
}

// Read-Request with specificationWithResult, one domain-specific variable.
const READ: &str = "a0 1d 0201 07 a4 18 8001 ff a1 13 a0 11
                    30 0f a0 0d a1 0b 1a03 4c4431 1a04 54656d70";
const WRITE: &str = "a0 14 0201 07 a5 0f a0 07 30 05 a0 03 8001 58 a0 04 8602 00ff";
const REPLY: &str = "a1 0a 0201 07 a5 05 8100 8001 03";

#[test]
fn read_digests_each_identifier_and_keeps_exact_ranges() {
    let b = hex(READ);
    let v = decoded(&b);
    let f = v.at("fields");
    assert_eq!(f.dec_at("pdu_tag"), 0xa0);
    assert_eq!(f.dec_at("invoke_id"), 7);
    assert_eq!(f.dec_at("mms_service"), 4);
    assert_eq!(f.str_at("mms_direction"), "request");
    assert_eq!(f.str_at("mms_service_name"), "read");
    assert!(f.bool_at("mms_specification_with_result"));
    assert_eq!(f.str_at("mms_access_specification"), "list_of_variable");
    assert_eq!(f.dec_at("mms_variable_count"), 1);
    let item = f.at("mms_variables[0]");
    assert_eq!(item.str_at("scope"), "domain_specific");
    assert_eq!(item.dec_at("domain_bytes"), 3);
    assert_eq!(item.dec_at("name_bytes"), 4);
    assert_eq!(item.str_at("domain_sha256"), sha256::hex(b"LD1"));
    assert_eq!(item.str_at("name_sha256"), sha256::hex(b"Temp"));
    for (key, lo, hi) in [("domain_sha256", 22, 25), ("name_sha256", 27, 31)] {
        let range = json::where_str(item.array_at("field_ranges"), "name", key)[0];
        assert_eq!(range.dec_at("start")..range.dec_at("end"), lo..hi);
    }
    let v = decoded(&hex("a0 0c 0201 07 a4 07 a1 05 a1 03 8201 58"));
    assert_eq!(v.str_at("fields.mms_variables[0].scope"), "aa_specific");
    assert!(!v.has("fields.mms_specification_with_result"));
    assert!(!v.has("fields.mms_variable_count"));
}

#[test]
fn write_data_is_ordered_and_never_reveals_strings() {
    let v = decoded(&hex(WRITE));
    assert_eq!(v.str_at("fields.mms_service_name"), "write");
    assert_eq!(v.str_at("fields.mms_variables[0].scope"), "vmd_specific");
    assert_eq!(v.dec_at("fields.mms_data[0].value"), 255);
    assert!(!v.has("fields.mms_data[0].result"));
    // A named variable list can refer to several entries.
    let b = hex("a0 23 0201 02 a5 1e a1 08 8006 536563726574
                  a0 12 8301 00 8a06 507269766174 9003 616263 8900");
    let v = decoded(&b);
    let f = v.at("fields");
    assert_eq!(f.str_at("mms_access_specification"), "variable_list_name");
    assert!(!f.has("mms_variable_count"));
    assert_eq!(f.dec_at("mms_data_count"), 4);
    assert!(!f.bool_at("mms_data[0].value"));
    assert_eq!(f.str_at("mms_data[1].value_sha256"), sha256::hex(b"Privat"));
    assert_eq!(f.str_at("mms_data[2].value_sha256"), sha256::hex(b"abc"));
    assert_eq!(f.dec_at("mms_data[3].value_bytes"), 0);
    assert!(!f.has("mms_data[3].value_sha256"));
    let text = v.to_string();
    for sensitive in ["Secret", "Privat"] {
        assert!(!text.contains(sensitive) && !text.contains(&encode(sensitive.as_bytes())));
    }
}

#[test]
fn read_results_use_data_choices_directly_and_preserve_failures() {
    let b = hex("a1 24 0205 00ffffffff a4 1b
                  a0 05 a1 03 8001 58
                  a1 12 8502 ff7f 8609 00ffffffffffffffff 8001 0b");
    let v = decoded(&b);
    let f = v.at("fields");
    assert_eq!(f.dec_at("invoke_id"), u64::from(u32::MAX));
    assert_eq!(f.str_at("mms_direction"), "response");
    assert_eq!(f.dec_at("mms_result_count"), 3);
    assert_eq!(f.str_at("mms_results[0].result"), "success");
    assert_eq!(f.str_at("mms_results[0].data_type"), "integer");
    assert_eq!(f.str_at("mms_results[0].value"), "-129");
    assert_eq!(f.dec_at("mms_results[1].value"), u64::MAX);
    assert_eq!(f.str_at("mms_results[2].result"), "failure");
    assert_eq!(f.u64_at("mms_results[2].data_access_error"), 11);
    assert!(!f.has("mms_results[2].value"));
    let v = decoded(&hex(REPLY));
    assert_eq!(v.dec_at("fields.mms_service"), 5);
    assert_eq!(v.str_at("fields.mms_results[0].result"), "success");
    assert!(!v.has("fields.mms_results[0].data_tag"));
    assert_eq!(v.u64_at("fields.mms_results[1].data_access_error"), 3);
}

#[test]
fn unsupported_items_stay_opaque_without_losing_neighbors() {
    let b = hex("a1 12 0201 01 a4 0d a1 0b a2 03 8301 01 8301 ff 9201 00");
    let d = Mms.decode(&b).unwrap();
    assert_eq!(d.issues, ["mms_data_choice_opaque"]);
    let v = decoded(&b);
    let rows = v.array_at("fields.mms_results");
    for i in [0, 2] {
        assert_eq!(rows[i].str_at("data_type"), "opaque");
        assert!(!rows[i].has("value") && !rows[i].has("result"));
    }
    assert!(rows[1].bool_at("value"));
    let r = report(&b, &Limits::default()).unwrap();
    assert_eq!(r.notes.len(), 2);
    assert_eq!(r.notes[0].status, Status::Unsupported);
    assert_eq!(r.notes[0].range, 9..14);
    assert_eq!(r.notes[1].range, 17..20);

    let b = hex("a0 15 0201 01 a4 10 a1 0e a0 0c 30 0a a1 03 8001 05 a5 03 8101 02");
    let d = Mms.decode(&b).unwrap();
    assert!(d.issues.contains(&"mms_alternate_access_opaque"));
    assert!(d.issues.contains(&"mms_variable_specification_opaque"));
    let v = decoded(&b);
    assert!(!v.has("fields.mms_variables[0].scope"));
    assert_eq!(
        v.u64_at("fields.mms_variables[0].variable_specification"),
        1
    );
}

#[test]
fn unsupported_pdus_never_promote_nested_service_tags() {
    for b in [
        include_bytes!("../fixtures/mms.bin").to_vec(),
        hex("a3 07 a0 05 a5 03 8001 01"),
        hex("a2 05 8001 01 a2 00"),
        hex("a0 05 0201 01 af 00"),
    ] {
        let d = Mms.decode(&b).unwrap();
        assert_eq!(d.support, "metadata-only");
        assert!(d
            .issues
            .contains(&"mms_service_and_iso_presentation_layers_not_decoded"));
        assert!(!d.fields.iter().any(|f| f.name == "mms_service"));
        let r = report(&b, &Limits::default()).unwrap();
        assert!(!r.fields.iter().any(|f| f.name == "mms_service"));
        if b[0] == 0xa0 {
            let note = r
                .notes
                .iter()
                .find(|n| n.code == "mms_service_body_opaque")
                .unwrap();
            assert!(!note.range.is_empty());
        }
    }
}

#[test]
fn bad_wrappers_invoke_values_and_item_shapes_cannot_consume_the_next_pdu() {
    for bad in [
        "a0 03 0201 01",                                                 // absent service
        "a0 07 0201 01 a4 00 a5 00",                                     // two services
        "a1 07 0201 ff a5 02 8100",                                      // negative invoke ID
        "a1 08 0202 0001 a5 02 8100",                                    // redundant sign
        "a1 0b 0205 0100000000 a5 02 8100",                              // oversized invoke ID
        "a0 0a 0201 01 a4 05 a1 03 8001 58", // missing explicit access wrapper
        "a0 10 0201 01 a4 0b a1 09 a0 07 30 05 a0 03 a1 01 00", // truncated domain TLV
        "a0 14 0201 01 a4 0f a1 0d a0 0b 30 09 a0 07 a1 05 1a03 414243", // missing item ID
        "a0 0f 0201 01 a5 0a a1 03 8001 58 a0 03 8001 02", // failure is not Data
        "a0 16 0201 07 a5 11 a0 07 30 05 a0 03 8001 58 a0 06 8301 00 8301 ff", // counts
        "a1 0a 0201 01 a4 05 a1 03 8a01 00", // invalid VisibleString
        "a1 0a 0201 01 a4 05 a1 03 9001 ff", // invalid UTF-8
        "a1 0a 0201 01 a4 05 a1 03 8601 ff", // unsigned with sign bit
        "a1 0a 0201 01 a4 05 a1 03 8401 08", // invalid bit-string padding
        "a1 09 0201 01 a4 04 a1 02 8300",    // empty boolean
        "a1 09 0201 01 a4 04 a1 02 8000",    // empty error
        "a1 09 0201 01 a4 04 a1 02 8100",    // write success in read
        "a1 08 0201 01 a5 03 8101 01",       // nonempty NULL
        "a1 08 0201 01 a5 03 8301 01",       // read success in write
    ] {
        let mut b = hex(bad);
        assert!(report(&b, &Limits::default()).is_err(), "{bad}");
        b.extend(hex(REPLY));
        assert!(Mms.decode(&b).is_err(), "{bad}");
    }
    for pdu in [READ, WRITE, REPLY] {
        let b = hex(pdu);
        for end in 0..b.len() {
            assert_eq!(
                Mms.decode(&b[..end]).unwrap_err().code,
                ErrorCode::Truncated
            );
            assert!(report(&b[..end], &Limits::default()).is_err());
        }
        let mut pair = b.clone();
        pair.extend(hex(REPLY));
        assert_eq!(Mms.decode(&pair).unwrap().consumed, b.len());
    }
}

#[test]
fn list_caps_depth_budgets_and_ber_profiles_remain_explicit() {
    for n in [128u16, 129] {
        let mut b = vec![0xa1, 0x82];
        b.extend((2 * n + 7).to_be_bytes());
        b.extend([2, 1, 1, 0xa5, 0x82]);
        b.extend((2 * n).to_be_bytes());
        b.extend([0x81, 0].repeat(usize::from(n)));
        if n == 128 {
            assert_eq!(decoded(&b).dec_at("fields.mms_result_count"), 128);
        } else {
            assert_eq!(Mms.decode(&b).unwrap_err().code, ErrorCode::ProtocolFraming);
            assert!(report(&b, &Limits::default()).is_err());
        }
    }
    for limits in [
        Limits {
            fields: 3,
            ..Limits::default()
        },
        Limits {
            elements: 4,
            ..Limits::default()
        },
        Limits {
            depth: 3,
            ..Limits::default()
        },
    ] {
        assert_eq!(
            report(&hex(READ), &limits).unwrap_err().code,
            ErrorCode::LimitExceeded
        );
    }
    let indefinite = hex("a1 80 0201 01 a5 80 8100 0000 0000");
    assert_eq!(
        Mms.decode(&indefinite).unwrap_err().code,
        ErrorCode::UnsupportedTransport
    );
    let r = report(&indefinite, &Limits::default()).unwrap();
    let result = r.fields.iter().find(|f| f.name == "mms_results").unwrap();
    assert_eq!(result.range, 7..9);
    assert_eq!(
        json::document(result.value.encode()).str_at("[0].result"),
        "success"
    );
}

#[test]
fn optional_modifiers_and_companion_detail_are_never_additional_services() {
    // The request modifier encloses a misleading [5] child.
    let b = hex("a0 12 0201 07 3004 a002 a500 a407 a105 a103 8201 58");
    let v = decoded(&b);
    assert_eq!(v.dec_at("fields.mms_service"), 4);
    assert_eq!(v.str_at("issues[0]"), "mms_modifiers_opaque");
    let b = hex("a1 0f 0201 07 a505 8100 8001 03 bf4f 02 a400");
    let r = report(&b, &Limits::default()).unwrap();
    assert_eq!(r.fields.iter().filter(|f| f.name == "service").count(), 1);
    assert_eq!(r.notes[0].code, "mms_companion_detail_opaque");
    assert_eq!(r.notes[0].range, 12..17);
    assert_eq!(
        Mms.decode(&b).unwrap_err().code,
        ErrorCode::UnsupportedTransport
    );
}
