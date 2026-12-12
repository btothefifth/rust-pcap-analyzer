//! Literal, synthetic link-layer units exercise both public observer paths.
use super::bounded_events::analyze;
use pcap_evidence_core::{
    provenance::{EvidenceBytes, PacketId},
    ErrorCode,
};
use pcap_evidence_product::{
    deep::{self, Context, Limits},
    output::EventFormat,
    protocols::Protocol::{self, Ethercat, Profinet},
};
use pcap_evidence_testkit::{
    hex::decode as hex,
    json::{self, Value},
    packet::Ethernet,
    sha256,
    tiny_capture::capture,
};

fn ethercat() -> Vec<u8> {
    // FPRD with three bytes and LRW with one. Different counters and IRQs.
    hex("1c10 04 23 3412 3001 0380 0200 112233 0700
              0c 24 78563412 0140 0001 44 0201")
}

fn dcp(header: &str, blocks: &[u8]) -> Vec<u8> {
    let mut b = hex(header);
    assert_eq!(b.len(), 10);
    b.extend(u16::try_from(blocks.len()).unwrap().to_be_bytes());
    b.extend(blocks);
    b
}

const GET: &str = "fefd 0300 01020304 0000";
const IDENTIFY: &str = "fefe 0500 01020304 0020";
const RESPONSE: &str = "feff 0501 01020304 0000";

fn discovery() -> Vec<u8> {
    dcp(
        RESPONSE,
        &hex("0202 0007 0000 6e6f646531 00
         0203 0006 0000 0102 0304
         0102 000e 0001 c0000201 ffffff00 c00002fe
         0204 0004 0000 03 00
         0205 0006 0000 0102 0202"),
    )
}

fn decoded(p: Protocol, b: &[u8]) -> Value {
    let d = p.decode(b).unwrap();
    assert_eq!(d.consumed, b.len());
    let v = json::document(d.json().encode_bounded(1024 * 1024).unwrap());
    assert_eq!(v.str_at("decoder_version"), "product-framing/3");
    assert!(!v.bool_at("endpoint_behavior_established"));
    assert!(!v.bool_at("payload_semantics_complete"));
    for entry in v.array_at("field_ranges") {
        let name = entry.str_at("name");
        let (start, end) = (entry.dec_at("start"), entry.dec_at("end"));
        assert!(start < end && end <= b.len() as u64);
        if let Value::Array(items) = v.at("fields").at(name) {
            let mut previous = start;
            for item in items {
                let (a, z) = (item.dec_at("start"), item.dec_at("end"));
                assert!(previous <= a && a < z && z <= end);
                previous = z;
                for inner in item.array_at("field_ranges") {
                    let key = inner.str_at("name");
                    assert!(item.has(key));
                    let (i, j) = (inner.dec_at("start"), inner.dec_at("end"));
                    assert!(a <= i && i < j && j <= z);
                    if key.ends_with("_sha256") {
                        assert_eq!(item.str_at(key), sha256::hex(&b[i as usize..j as usize]));
                    }
                }
            }
        }
    }
    v
}

fn depth(b: &[u8], limits: &Limits) -> pcap_evidence_core::Result<deep::Report> {
    depth_for("profinet_rt", b, limits)
}
fn depth_for(
    protocol: &str,
    b: &[u8],
    limits: &Limits,
) -> pcap_evidence_core::Result<deep::Report> {
    let raw = EvidenceBytes::from_packet(
        b,
        PacketId {
            capture: [1; 32],
            frame: 1,
            record_offset: 24,
        },
        22,
    );
    deep::decode(protocol, &raw, &Context::default(), limits)
}

#[test]
fn datagrams_retain_order_mixed_address_modes_and_counter_ranges() {
    let b = ethercat();
    let v = decoded(Ethercat, &b);
    assert_eq!(v.str_at("support"), "implemented-partial");
    assert_eq!(v.dec_at("fields.datagrams"), 2);
    assert_eq!(v.dec_at("fields.frame_length"), 28);
    let rows = v.array_at("fields.ethercat_datagrams");
    assert_eq!(rows.len(), 2);
    let first = &rows[0];
    assert_eq!(first.str_at("command_name"), "FPRD");
    assert_eq!(first.u64_at("station_address"), 0x1234);
    assert_eq!(first.u64_at("address_offset"), 0x130);
    assert!(!first.has("logical_address"));
    assert!(first.bool_at("more"));
    assert_eq!(first.u64_at("working_counter"), 7);
    let second = &rows[1];
    assert_eq!(second.str_at("command_name"), "LRW");
    assert_eq!(second.u64_at("logical_address"), 0x12345678);
    assert_eq!(second.u64_at("index"), 0x24);
    assert_eq!(second.u64_at("irq"), 256);
    assert!(second.bool_at("circulating"));
    assert!(!second.bool_at("more"));
    assert_eq!(second.u64_at("working_counter"), 258);
    let report = depth_for("ethercat", &b, &Limits::default()).unwrap();
    let datagram = |name| {
        json::document(
            report
                .fields
                .iter()
                .find(|f| f.name == name)
                .unwrap()
                .value
                .encode(),
        )
    };
    let physical = datagram("datagram[1]");
    assert!(!physical.has("logical_address"));
    assert_eq!(
        physical.u64_at("station_address"),
        first.u64_at("station_address")
    );
    assert_eq!(
        physical.u64_at("address_offset"),
        first.u64_at("address_offset")
    );
    assert_eq!(
        datagram("datagram[2]").u64_at("logical_address"),
        second.u64_at("logical_address")
    );
    for row in rows {
        assert!(!row.bool_at("device_process_state_verified"));
        assert!(!row.has("payload_hex"));
        let range = json::where_str(row.array_at("field_ranges"), "name", "working_counter")[0];
        let at = range.dec_at("start") as usize;
        assert_eq!(range.dec_at("end"), row.dec_at("end"));
        assert_eq!(
            at as u64,
            row.dec_at("start") + 10 + row.u64_at("data_length")
        );
        assert_eq!(
            &b[at..at + 2],
            &(row.u64_at("working_counter") as u16).to_le_bytes()
        );
    }
}

#[test]
fn ethercat_nonlogical_modes_unknown_commands_and_reserved_length_bits() {
    let mut b = ethercat();
    for (cmd, mode, word) in [
        (13, "auto_increment", "position"),
        (7, "broadcast", "position"),
        (14, "configured", "station_address"),
    ] {
        b[2] = cmd;
        let v = decoded(Ethercat, &b);
        let row = v.at("fields.ethercat_datagrams[0]");
        assert_eq!(row.str_at("address_mode"), mode);
        assert_eq!(row.u64_at(word), 0x1234);
    }
    b[2] = 0xff;
    b[9] |= 0x08;
    let v = decoded(Ethercat, &b);
    assert_eq!(v.str_at("support"), "metadata-only");
    assert_eq!(v.array_at("issues").len(), 2);
    let row = v.at("fields.ethercat_datagrams[0]");
    assert!(!row.has("address_mode") && !row.has("command_name"));
    assert_eq!(row.u64_at("command"), 255);
    assert_eq!(row.u64_at("reserved_bits"), 1);
    b[9] &= 0x7f;
    assert_eq!(Ethercat.decode(&b).unwrap_err().field, "ethercat_more");
    let mut b = ethercat();
    b[0] -= 1;
    assert_eq!(Ethercat.decode(&b).unwrap_err().field, "ethercat_data");
}

#[test]
fn dcp_discovery_is_bound_to_the_declared_unit_and_matches_depth() {
    let b = discovery();
    let v = decoded(Profinet, &b);
    assert_eq!(v.str_at("support"), "implemented-partial");
    let fields = v.at("fields");
    assert_eq!(fields.str_at("dcp_service_name"), "identify");
    assert_eq!(fields.dec_at("transaction_id"), 0x01020304);
    assert_eq!(fields.dec_at("dcp_block_count"), 5);
    assert!(!fields.has("response_delay"));
    let blocks = fields.array_at("dcp_blocks");
    let station = &blocks[0];
    assert_eq!((station.dec_at("start"), station.dec_at("end")), (12, 23));
    assert_eq!(station.str_at("station_name_sha256"), sha256::hex(b"node1"));
    assert_eq!(blocks[1].dec_at("start"), 24);
    assert_eq!(blocks[1].u64_at("vendor_id"), 258);
    assert_eq!(blocks[1].u64_at("device_id"), 772);
    assert_eq!(blocks[2].str_at("ip_address"), "192.0.2.1");
    assert_eq!(blocks[2].str_at("subnet"), "255.255.255.0");
    assert_eq!(blocks[2].str_at("gateway"), "192.0.2.254");
    assert_eq!(blocks[2].u64_at("block_info"), 1);
    assert_eq!(blocks[3].u64_at("device_role"), 3);
    assert_eq!(blocks[4].dec_at("device_option_count"), 2);
    for block in blocks {
        assert!(!block.bool_at("device_effect_established"));
        assert!(!block.has("raw") && !block.has("station_name_bytes"));
    }
    let report = depth(&b, &Limits::default()).unwrap();
    let rendered = report.encode().unwrap();
    assert!(!rendered.contains("node1") && !rendered.contains("6e6f646531"));
    for (i, block) in blocks.iter().enumerate() {
        let label = format!("dcp_block[{}]", i + 1);
        let f = report.fields.iter().find(|f| f.name == label).unwrap();
        assert_eq!(&json::document(f.value.encode()), block);
        assert_eq!(
            f.range,
            block.dec_at("start") as usize..block.dec_at("end") as usize
        );
    }
    let mut hello = b;
    hello[..4].copy_from_slice(&hex("fefc 0600"));
    assert_eq!(
        decoded(Profinet, &hello).str_at("fields.dcp_service_name"),
        "hello"
    );
}

#[test]
fn get_pairs_identify_filters_set_qualifiers_and_control_replies_are_distinct() {
    let get = dcp(GET, &hex("0102 0202 0203"));
    let v = decoded(Profinet, &get);
    assert_eq!(v.dec_at("fields.dcp_selector_count"), 3);
    assert!(!v.has("fields.dcp_blocks"));
    let selectors = v.array_at("fields.dcp_selectors");
    assert_eq!(selectors[1].str_at("name"), "name_of_station");
    assert!(!selectors[1].has("block_length"));
    let report = depth(&get, &Limits::default()).unwrap();
    assert!(report
        .fields
        .iter()
        .any(|f| f.name == "dcp_selector[3]" && f.range == (16..18)));
    let all = decoded(Profinet, &dcp(IDENTIFY, &hex("ffff 0000")));
    assert_eq!(all.str_at("fields.dcp_blocks[0].name"), "all");
    assert_eq!(all.dec_at("fields.response_delay"), 32);
    let filtered = decoded(Profinet, &dcp(IDENTIFY, &hex("0202 0005 6e6f646531 00")));
    let set = decoded(
        Profinet,
        &dcp(
            "fefd 0400 01020304 0000",
            &hex("0202 0007 0001 6e6f646531 00"),
        ),
    );
    let filter = filtered.at("fields.dcp_blocks[0]");
    let request = set.at("fields.dcp_blocks[0]");
    assert_eq!(request.u64_at("block_qualifier"), 1);
    assert!(!filter.has("block_info") && !request.has("block_info"));
    assert_eq!(
        filter.str_at("station_name_sha256"),
        request.str_at("station_name_sha256")
    );
    let reply = decoded(
        Profinet,
        &dcp("fefd 0401 01020304 0000", &hex("0504 0003 0202 03 00")),
    );
    let status = reply.at("fields.dcp_blocks[0]");
    assert_eq!(status.u64_at("response_suboption"), 2);
    assert_eq!(status.u64_at("block_error"), 3);
    assert!(!status.has("block_qualifier"));
}

#[test]
fn tails_unknown_service_pairs_and_opaque_blocks_do_not_supply_missing_data() {
    for (p, b) in [(Ethercat, ethercat()), (Profinet, discovery())] {
        for end in 0..b.len() {
            assert!(p.decode(&b[..end]).is_err(), "{p:?} {end}");
        }
        let mut padded = b.clone();
        padded.extend([0x33; 24]);
        assert_eq!(p.decode(&padded).unwrap(), p.decode(&b).unwrap());
    }
    for (header, wire) in [
        (GET, "0102 02"),
        (RESPONSE, "0202 0003 0000 41"),
        (RESPONSE, "0203 0004 0000 1234 0202 0002 0000"),
        (RESPONSE, "0102 000e 0000 11223344"),
        (RESPONSE, "0205 0003 0000 12 00"),
        (IDENTIFY, "ffff 0002 0000"),
    ] {
        let mut b = dcp(header, &hex(wire));
        b.extend([0; 32]);
        assert_eq!(
            Profinet.decode(&b).unwrap_err().code,
            ErrorCode::ProtocolFraming,
            "{wire}"
        );
        assert!(depth(&b, &Limits::default()).is_err());
    }
    for header in [
        "feff 0500 01020304 0000",
        "fefd 0305 01020304 0000",
        "fefc 0101 01020304 0000",
    ] {
        let v = decoded(Profinet, &dcp(header, &hex("0203 0006 0000 0102 0304")));
        assert_eq!(v.str_at("support"), "metadata-only");
        assert!(!v.has("fields.dcp_blocks"));
        assert!(!v.array_at("issues").is_empty());
    }
    let b = dcp(RESPONSE, &hex("8001 0003 616263 01"));
    let opaque = decoded(Profinet, &b);
    assert_eq!(opaque.str_at("support"), "metadata-only");
    assert_eq!(opaque.array_at("issues").len(), 2);
    assert!(!depth(&b, &Limits::default())
        .unwrap()
        .encode()
        .unwrap()
        .contains("616263"));
    assert_eq!(
        Profinet.decode(&hex("fc01 0000 0000")).unwrap_err().code,
        ErrorCode::UnsupportedTransport
    );
}

#[test]
fn selector_budget_and_legacy_cyclic_fields() {
    let mut selectors = hex("0202").repeat(128);
    let good = dcp(GET, &selectors);
    assert_eq!(
        decoded(Profinet, &good).dec_at("fields.dcp_selector_count"),
        128
    );
    let limits = Limits {
        elements: 127,
        ..Limits::default()
    };
    assert_eq!(
        depth(&good, &limits).unwrap_err().code,
        ErrorCode::LimitExceeded
    );
    selectors.extend([2, 2]);
    assert_eq!(
        Profinet.decode(&dcp(GET, &selectors)).unwrap_err().field,
        "dcp_blocks"
    );
    let rt = decoded(Profinet, &hex("8000 1234 8000"));
    assert_eq!(rt.str_at("support"), "metadata-only");
    assert_eq!(rt.dec_at("fields.cycle_counter"), 0x1234);
    assert_eq!(rt.dec_at("fields.data_status"), 128);
    assert_eq!(rt.dec_at("fields.transfer_status"), 0);
}

#[test]
fn tagged_product_events_resolve_to_link_spans_excluding_padding() {
    for (p, ty, b) in [
        (Ethercat, 0x88a4, ethercat()),
        (Profinet, 0x8892, discovery()),
    ] {
        let mut frame = Ethernet::new(ty).vlan(2).vlan(3).frame(&b);
        frame.extend([0x55; 12]);
        let bytes = capture(&[frame]);
        let rows = json::lines(analyze(&bytes, "ics-full", EventFormat::Ndjson));
        let candidates = json::where_str(&rows, "event.data.protocol", p.name());
        assert_eq!(candidates.len(), 1);
        let e = candidates[0].at("event");
        assert_eq!(e.str_at("kind"), "network.observed");
        assert_eq!(e.str_at("status"), "candidate");
        assert_eq!(e.dec_at("evidence.spans[0].packet_start"), 22);
        assert_eq!(e.dec_at("evidence.byte_length"), b.len() as u64);
        assert_eq!(e.str_at("evidence.reconstructed_sha256"), sha256::hex(&b));
        assert_eq!(e.at("data"), &decoded(p, &b));
        #[cfg(feature = "binary")]
        {
            let tlv = analyze(&bytes, "ics-full", EventFormat::Tlv);
            assert!(tlv.starts_with(pcap_evidence_product::tlv::MAGIC));
            let key = if p == Ethercat {
                "working_counter"
            } else {
                "station_name_sha256"
            };
            assert!(tlv.windows(key.len()).any(|v| v == key.as_bytes()));
        }
    }
}
