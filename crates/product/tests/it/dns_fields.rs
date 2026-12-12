//! Normal product profiles carry DNS metadata and source coordinates unchanged.
use super::bounded_events;
use pcap_evidence_product::output::EventFormat;
use pcap_evidence_testkit::{
    hex,
    json::{self, Value},
    packet::{Ethernet, Ipv4, Udp, ETHERTYPE_IPV4},
    tiny_capture::{capture, tcp},
};
use std::ops::Range;

// DNS over unrelated ports. The second owner points to the CNAME's RDATA
// at 31, which in turn points to the question at 12 (RFC 1035 §4.1.4).
fn packets() -> Vec<Vec<u8>> {
    let body = hex::decode(
        "1234 8180 0001 0002 0000 0000
         01 61 00 0001 0001
         c00c 0005 0001 0000001e 0004 0162 c00c
         c01f 0001 0001 0000003c 0004 c0000207",
    );
    assert_eq!(body.len(), 51);
    let src = [192, 0, 2, 1];
    let dst = [192, 0, 2, 2];
    let datagram = Udp::new(2000, 1000).datagram_ipv4(src, dst, &body);
    let udp = Ethernet::new(ETHERTYPE_IPV4).frame(&Ipv4::new(src, dst, 17).packet(&datagram));
    let mut framed = vec![0, 51];
    framed.extend(body);
    let mut packets = vec![udp, tcp(false, 100, 0, 2, &[])];
    // Split the length, both pointers and address. The segments containing
    // the CNAME pointer arrive out of order.
    for r in [0..1, 1..2, 2..36, 38..51, 36..38, 51..53] {
        packets.push(tcp(false, 101 + r.start as u32, 0, 0x18, &framed[r]));
    }
    packets
}

fn events(packets: &[Vec<u8>], profile: &str, format: EventFormat) -> Vec<u8> {
    bounded_events::analyze(&capture(packets), profile, format)
}

fn range(v: &Value) -> Range<usize> {
    v.dec_at("start") as usize..v.dec_at("end") as usize
}

// Resolve message ranges independently against the original Ethernet packets.
fn witness(packets: &[Vec<u8>], event: &Value, field: &Value) -> Vec<u8> {
    let field = range(field);
    let mut result = vec![];
    for span in event.array_at("evidence.spans") {
        let extent = range(span);
        let start = extent.start.max(field.start);
        let end = extent.end.min(field.end);
        if start < end {
            let frame = &packets[span.dec_at("frame") as usize - 1];
            let at = span.dec_at("packet_start") as usize + start - extent.start;
            result.extend_from_slice(&frame[at..at + end - start]);
        }
    }
    assert_eq!(result.len(), field.len());
    result
}

#[test]
fn product_reports_dns_names_and_addresses_backed_by_both_transports() {
    let packets = packets();
    for profile in ["it-light", "it-full", "ics-core", "ics-full"] {
        let rows = json::lines(events(&packets, profile, EventFormat::Ndjson));
        assert_eq!(
            rows.last().unwrap().str_at("event.kind"),
            "capture.complete"
        );
        let messages: Vec<_> = json::where_str(&rows, "event.kind", "protocol.message")
            .into_iter()
            .map(|row| row.at("event"))
            .filter(|e| e.str_at("protocol") == "dns")
            .collect();
        assert_eq!(messages.len(), 2, "{profile}");
        let udp = messages
            .iter()
            .find(|m| m.at("stream_range").is_null())
            .unwrap();
        let tcp = messages
            .iter()
            .find(|m| !m.at("stream_range").is_null())
            .unwrap();
        assert_eq!(range(tcp.at("stream_range")), 2..53);
        assert_eq!(tcp.at("data"), udp.at("data"));
        assert_eq!(
            tcp.at("evidence.reconstructed_sha256"),
            udp.at("evidence.reconstructed_sha256")
        );
        assert_eq!(tcp.array_at("evidence.spans").len(), 4);
        for message in messages {
            let record = message.at("data.records[1]");
            assert_eq!(record.str_at("name"), "b.a");
            let pieces: Vec<_> = record
                .array_at("name_ranges")
                .iter()
                .map(|r| witness(&packets, message, r))
                .collect();
            assert_eq!(
                pieces,
                [vec![0xc0, 31], vec![1, b'b', 0xc0, 12], vec![1, b'a', 0]]
            );
            assert_eq!(record.str_at("value.address"), "192.0.2.7");
            assert_eq!(
                witness(&packets, message, record.at("rdata_range")),
                [192, 0, 2, 7]
            );
        }
    }
}

#[cfg(feature = "binary")]
#[test]
fn product_tlv_can_publish_the_same_witness() {
    let output = events(&packets(), "it-full", EventFormat::Tlv);
    assert!(output.starts_with(pcap_evidence_product::tlv::MAGIC));
    for field in ["192.0.2.7", "name_ranges", "capture.complete"] {
        assert!(output
            .windows(field.len())
            .any(|bytes| bytes == field.as_bytes()));
    }
}
