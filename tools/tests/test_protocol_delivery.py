"""Check product delivery and packet witnesses through both public encodings."""

import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from scripts.check_schemas import BY_DECODER, SCHEMAS
from scripts.product_fixtures import packet, pcap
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
            if event["kind"] == "protocol.message":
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
