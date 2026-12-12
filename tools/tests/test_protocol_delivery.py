"""Check product delivery and packet witnesses through both public encodings."""

import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from scripts.check_schemas import BY_DECODER, SCHEMAS
from scripts.compare_instruments import configuration_frame, unit
from scripts.compare_protocols import CASES
from scripts.product_fixtures import conversation_packets, packet, pcap
from scripts.wire_comparison import compare_field
from tools.desktop.investigation.common import Problem
from tools.evidence.containers import Reader
from tools.evidence.index import ChainReader
from tools.product.tlv import events
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import require_binary, run

CAP = 65536
NETWORK = {
    "lldp",
    "bacnet_mstp",
    "goose",
    "sampled_values",
    "ethercat",
    "profinet_rt",
    "powerlink",
    "stp",
    "arp",
    "icmp",
    "icmpv6",
    "sctp",
}


class ReferenceValues(unittest.TestCase):
    def test_repeated_values_need_all_occurrences_in_order(self):
        field = "mqtt.prop_number"
        compare_field(4, field, [60, 16], "60,0x10")
        for actual, rendered in [
            ([], ""),
            ([60, 16], "60,,16"),
            ([60, 16], "16,60"),
            ([60, 16], "60"),
        ]:
            with self.subTest(rendered=rendered), self.assertRaises(Problem):
                compare_field(4, field, actual, rendered)

    def test_digest_and_utf8_octet_count_must_both_match(self):
        text = "café"
        digest = hashlib.sha256(text.encode()).hexdigest()
        compare_field(4, "name", (5, digest), text)
        for value in [(4, digest), (5, "0" * 64)]:
            with self.subTest(value=value), self.assertRaises(Problem):
                compare_field(4, "name", value, text)


class ProtocolDelivery(unittest.TestCase):
    def setUp(self):
        self.bin = require_binary(self, "pcap-product")
        self.validators = {
            version: Validator(json.loads((SCHEMAS / schema).read_bytes()))
            for version, schema in BY_DECODER.items()
        }

    def analyze(self, path):
        def output(fmt):
            return io.BytesIO(
                run(
                    self.bin,
                    "analyze",
                    path,
                    "--max-source-bytes",
                    str(CAP),
                    "--max-output-bytes",
                    "1048576",
                    "--max-packets",
                    "32",
                    "--window-bytes",
                    str(CAP),
                    "--format",
                    fmt,
                ).stdout
            )

        source = path.read_bytes()
        self.assertLessEqual(len(source), CAP)
        nd = [e for _, e in ChainReader(output("ndjson"))]
        self.assertEqual(nd, list(events(output("tlv"))))
        self.assertEqual(nd[-1]["data"]["source_sha256"], hashlib.sha256(source).hexdigest())
        packets = {p.frame: p for p in Reader(io.BytesIO(source)).packets()}
        self.assertEqual(int(nd[-1]["data"]["packets"]), len(packets))
        for event in nd:
            if event["kind"] not in ("network.observed", "protocol.message"):
                continue
            data = event["data"]
            version = data.get("decoder_version")
            if version in self.validators:
                self.assertEqual(self.validators[version].errors(data), [])
            if event["kind"] == "protocol.message" or event["protocol"] in NETWORK:
                self.witness(packets, event)
        return nd

    def witness(self, packets, event):
        evidence = event["evidence"]
        body = bytearray()
        for s in evidence["spans"]:
            pkt = packets[int(s["frame"])]
            self.assertEqual(pkt.record_offset, int(s["record_offset"]))
            start = int(s["packet_start"])
            length = int(s["end"]) - int(s["start"])
            self.assertGreater(length, 0)
            self.assertEqual(int(s["start"]), len(body))
            self.assertGreaterEqual(start, 0)
            self.assertLessEqual(start + length, len(pkt.data))
            body.extend(pkt.data[start : start + length])
        self.assertEqual(len(body), int(evidence["byte_length"]))
        self.assertEqual(hashlib.sha256(body).hexdigest(), evidence["reconstructed_sha256"])
        for field in event["data"].get("field_ranges", []):
            self.assertIn(field["name"], event["data"]["fields"])
            self.assertTrue(0 <= int(field["start"]) <= int(field["end"]) <= len(body))

    def test_catalog_outputs(self):
        catalog = json.loads((ROOT / "crates/product/research/catalog.json").read_bytes())
        for case in catalog["cases"]:
            if case["kind"] != "conformance":
                continue
            name = case["family"]
            with self.subTest(family=name):
                capture = case["capture"]
                result = self.analyze(ROOT / capture["path"])
                self.assertEqual(result[-1]["data"]["source_sha256"], capture["identity"]["sha256"])
                if name in NETWORK or case["layer"] == "protocol_message":
                    kind = "network.observed" if name in NETWORK else "protocol.message"
                    self.assertIn(name, {e["protocol"] for e in result if e["kind"] == kind})

    def synthetic(self, frames):
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "frames.pcap"
        path.write_bytes(pcap(frames))
        return self.analyze(path)

    def test_reference_capture_projections(self):
        expected = {
            "stp": (4, "mstp.msti.msti_id", [1, 2]),
            "powerlink": (2, "epl.preq.size", 4),
            "tftp": (1, "tftp.option.value", [1024, 3, 0, 12]),
            "c37118": (1, "synphasor.idcode_data_source", [37, 22]),
            "dns": (2, "dns.resp.ttl", [30, 60]),
            "http1": (5, "http.response.code", 200),
            "tls": (4, "tls.handshake.extensions.supported_version", [772, 771]),
            "modbus": (5, "modbus.regval_uint16", [0x1234, 0x5678]),
            "iec104": (5, "iec60870_104.utype", 2),
            "dnp3": (4, "dnp3.src", 2),
            "goose": (1, "goose.timeAllowedtoLive", 1000),
            "sampled_values": (1, "sv.confRev", 1),
            "ethercat": (1, "ecat.idx", 53),
            "profinet_rt": (2, "pn_rt.frame_id", 65278),
            "bacnet_ip": (6, "bacapp.property_identifier", [85, 85, 76]),
            "enip_cip": (10, "cip.service", 14),
            "opcua_tcp": (
                4,
                "opcua.transport.suri",
                (
                    len(b"urn:example.invalid:West"),
                    hashlib.sha256(b"urn:example.invalid:West").hexdigest(),
                ),
            ),
            "lldp": (1, "lldp.tlv.type", [1, 2, 3, 5, 7, 8, 0]),
            "sip": (2, "sip.CSeq.method", "OPTIONS"),
            "mqtt": (4, "mqtt.prop_number", [60, 16]),
            "smb2": (4, "smb2.dialect", [0x0202, 0x0210]),
            "rtp": (2, "rtcp.pt", [200, 202]),
        }
        self.assertEqual(set(expected), set(CASES))
        for name, case in CASES.items():
            with self.subTest(name=name):
                rows = case.project_events(self.synthetic(case.packets()), name)
                frame, key, value = expected[name]
                self.assertEqual(rows[frame][key], value)

    def test_vlan_spanning_tree_records_match_exact_bridge_and_instance_bytes(self):
        wire = CASES["stp"].packets()[-1]
        (event,) = [
            e
            for e in self.synthetic([wire])
            if e["protocol"] == "stp" and e["kind"] == "network.observed"
        ]
        (span,) = event["evidence"]["spans"]
        self.assertEqual(int(span["packet_start"]), 21)
        bpdu = wire[21:]
        data = event["data"]
        f = data["fields"]
        self.assertEqual(f["cist_regional_root_id"], "8000020000000002")
        self.assertEqual(f["cist_bridge_id"], "90000200000000aa")
        self.assertEqual(
            f["mst_configuration_name_sha256"], hashlib.sha256(bpdu[39:71]).hexdigest()
        )
        for i, instance in enumerate(f["mst_instances"]):
            self.assertEqual(
                (int(instance["start"]), int(instance["end"])), (102 + 16 * i, 118 + 16 * i)
            )
            raw = {
                r["name"]: bpdu[int(r["start"]) : int(r["end"])] for r in instance["field_ranges"]
            }
            self.assertEqual(raw["regional_root_id"].hex(), instance["regional_root_id"])
            self.assertEqual(
                int.from_bytes(raw["internal_root_path_cost"], "big"),
                instance["internal_root_path_cost"],
            )
        for key, value in [
            ("mstid", 4096),
            ("regional_root_id", "abc"),
            ("master", 0),
            ("device_effect_established", True),
            ("field_ranges", "wrong"),
        ]:
            with self.subTest(key=key):
                changed = json.loads(json.dumps(data))
                changed["fields"]["mst_instances"][0][key] = value
                self.assertTrue(self.validators[changed["decoder_version"]].errors(changed))

    def test_configuration_over_tcp_keeps_the_same_fields_and_original_device_spans(self):
        frame = configuration_frame()
        tcp = conversation_packets(
            [(True, frame[:37]), (True, frame[37:99]), (True, frame[99:] + frame)], 4713, False
        )

        def messages(frames):
            return [
                event
                for event in self.synthetic(frames)
                if event["kind"] == "protocol.message" and event["protocol"] == "c37118"
            ]

        first, second = messages(tcp)
        (datagram,) = messages([packet(frame, "udp", dst_port=4713)])
        for event, expected in [(first, [4, 5, 6]), (second, [6]), (datagram, [1])]:
            self.assertEqual(event["data"], datagram["data"])
            self.assertEqual([int(s["frame"]) for s in event["evidence"]["spans"]], expected)
            self.assertEqual(
                event["evidence"]["reconstructed_sha256"], hashlib.sha256(frame).hexdigest()
            )
        one, two = first["data"]["fields"]["phasor_units"]
        self.assertEqual([one["nominal_frequency_hz"], two["nominal_frequency_hz"]], [60, 50])
        for key, value in [
            ("nominal_frequency_hz", 59),
            ("id_code", 65536),
            ("station_sha256", "wrong"),
            ("phasors_float", 1),
            ("field_ranges", "wrong"),
        ]:
            with self.subTest(key=key):
                changed = json.loads(json.dumps(first["data"]))
                changed["fields"]["phasor_units"][0][key] = value
                self.assertTrue(self.validators[changed["decoder_version"]].errors(changed))

        self.assertEqual(
            [one["station_sha256"], two["station_sha256"]],
            [hashlib.sha256(name.ljust(16)).hexdigest() for name in (b"Unit A", b"Unit B")],
        )
        self.assertEqual(
            (int(one["start"]), int(one["end"]), int(two["start"]), int(two["end"])),
            (20, 70, 70, 380),
        )

    def test_configuration_larger_than_probe_budget_survives_udp_and_split_tcp(self):
        large = configuration_frame([unit(b"Unit", i + 1, 3, 2, 0, 0, 0, i) for i in range(64)])
        self.assertEqual(len(large), 4504)
        small = configuration_frame()
        for wire, n in [(large, 64), (small, 2)]:
            corrupt = wire[:-1] + bytes([wire[-1] ^ 1])
            for frames, counts in [
                ([packet(wire, "udp", dst_port=4713)], [n]),
                (
                    conversation_packets(
                        [(True, wire[:3072]), (True, wire[3072:] + small)], 4713, False
                    ),
                    [n, 2],
                ),
                ([packet(corrupt, "udp", dst_port=4713)], []),
            ]:
                with self.subTest(units=n, expected=counts):
                    result = self.synthetic(frames)
                    values = [
                        r["data"]["fields"]
                        for r in result
                        if r["kind"] == "protocol.message" and r["protocol"] == "c37118"
                    ]
                    self.assertEqual([len(d["phasor_units"]) for d in values], counts)

    def test_tftp_oack_ranges_are_exact_and_unknown_option_is_private(self):
        payload = b"\x00\x06timeout\x0003\x00Unknown\x00private\x00BLKSIZE\x00512\x00"
        events = self.synthetic([packet(payload, "udp", src_port=39940, dst_port=40010)])
        (message,) = [
            e for e in events if e["kind"] == "protocol.message" and e["protocol"] == "tftp"
        ]
        data = message["data"]
        self.assertEqual(data["fields"]["packet_kind"], "oack")
        self.assertEqual(data["fields"]["unknown_option_count"], "1")
        self.assertNotIn("private", json.dumps(data))
        ranges = {r["name"]: payload[int(r["start"]) : int(r["end"])] for r in data["field_ranges"]}
        self.assertEqual(ranges["timeout_seconds"], b"03")
        self.assertEqual(ranges["block_size"], b"512")

    def test_dns_same_answer_over_udp_and_reordered_tcp(self):
        answer = bytes.fromhex(
            "1234 8180 0001 0002 0000 0000 01 61 00 0001 0001 "
            "c00c 0005 0001 0000001e 0004 0162 c00c c01f 0001 0001 0000003c 0004 c0000207"
        )
        msg = len(answer).to_bytes(2, "big") + answer
        frames = [packet(answer, "udp"), packet(b"", "tcp", seq=1000, ack=0, flags=2)]
        frames.extend(
            packet(msg[a:b], "tcp", seq=1001 + a)
            for a, b in [(0, 1), (1, 2), (2, 36), (38, 51), (36, 38), (51, 53)]
        )
        result = self.synthetic(frames)
        dns = [e for e in result if e["protocol"] == "dns" and e["kind"] == "protocol.message"]
        self.assertEqual(len(dns), 2)
        digest = hashlib.sha256(answer).hexdigest()
        for e in dns:
            self.assertEqual(e["evidence"]["reconstructed_sha256"], digest)
            self.assertIn("192.0.2.7", json.dumps(e["data"]))
        self.assertEqual(dns[0]["data"], dns[1]["data"])
        self.assertEqual(
            [[int(s["frame"]) for s in e["evidence"]["spans"]] for e in dns], [[1], [5, 7, 6, 8]]
        )

    def test_large_publish_needs_an_eligible_topic_and_port_at_detection(self):
        for port, topic, expected in [
            (1883, b"ab", True),
            (2000, b"ab", False),
            (1883, b"a#", False),
        ]:
            with self.subTest(port=port, topic=topic):
                wire = bytes.fromhex("30 8020 0002") + topic + bytes(4092)
                result = self.synthetic(
                    [
                        packet(b"", "tcp", seq=1000, ack=0, flags=2, dst_port=port),
                        packet(wire[:3000], "tcp", dst_port=port),
                        packet(wire[3000:], "tcp", seq=4001, dst_port=port),
                    ]
                )
                (detection,) = [e["data"] for e in result if e["kind"] == "protocol.detection"]
                self.assertEqual("mqtt" in detection["selected"], expected)

    def test_ambiguous_datagram_retains_both_structural_readings(self):
        # The DNS identifier 3 and flags also form a TFTP DATA header.
        wire = bytes.fromhex("0003 0100 0001 0000 0000 0000 046c697665 0474657374 00 0001 0001")
        rows = self.synthetic([packet(wire, "udp")])
        messages = [e for e in rows if e["kind"] == "protocol.message"]
        self.assertEqual({e["protocol"] for e in messages}, {"dns", "tftp"})
        for e in messages:
            self.assertEqual(e["status"], "ambiguous")

    def test_full_datagram_padding_can_exclude_rtp_without_testing_a_clipped_tail(self):
        question = bytes.fromhex(
            "a001 0100 0001 0000 0000 0001 0161 00 0001 0001 00 0029 04d0 00000000 0000"
        )
        media = bytes.fromhex("a0 60 0011 00000001 12345678")
        for wire, expected in [
            (question, False),
            (media + bytes(4512) + bytes([1]), True),
            (media + bytes([1]), True),
        ]:
            result = self.synthetic([packet(wire, "udp")])
            (detection,) = [e["data"] for e in result if e["kind"] == "protocol.detection"]
            if not expected:
                self.assertIn("dns", detection["selected"])
            self.assertEqual("rtp" in detection["selected"], expected)
            self.assertEqual(
                any(e["kind"] == "protocol.message" and e["protocol"] == "rtp" for e in result),
                expected,
            )

    def test_dcp_selectors_and_identify_blocks_have_typed_link_evidence(self):
        ethernet = bytes.fromhex("010ecf000000 020000000001 8892")
        get = bytes.fromhex("fefd 0300 01020304 0000 0006 0102 0202 0203")
        identify = bytes.fromhex("fefe 0500 01020304 0020 0004 ffff 0000")
        result = self.synthetic([ethernet + get, ethernet + identify])
        records = [
            e["data"]["fields"]
            for e in result
            if e["kind"] == "network.observed" and e["protocol"] == "profinet_rt"
        ]
        self.assertEqual(len(records), 2)
        self.assertEqual(len(records[0]["dcp_selectors"]), 3)
        self.assertEqual(records[1]["dcp_blocks"][0]["name"], "all")
