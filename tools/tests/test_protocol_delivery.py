"""Check product delivery and packet witnesses through both public encodings."""

import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from scripts.check_schemas import BY_DECODER, SCHEMAS
from scripts.compare_instruments import configuration_frame, unit
from scripts.compare_protocols import CASES, COMPARED
from scripts.compare_serial import bit
from scripts.product_fixtures import (
    ber,
    confirmed_mms,
    conversation_packets,
    cotp_handshake,
    packet,
    pcap,
    presentation_connection,
    session_mms,
    tpkt,
)
from scripts.wire_comparison import compare_field
from tools.compare_tshark import depth_field_map, mms_invokes
from tools.desktop.investigation.common import Problem
from tools.evidence.containers import Reader
from tools.evidence.index import ChainReader
from tools.product.tlv import events
from tools.research import cases as research_cases
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import require_binary, run

CAP = 65536
NETWORK = {
    "lldp",
    "bacnet_mstp",
    "ieee802154",
    "socketcan",
    "ptp",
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


STANDALONE = {
    "iso_cotp": (
        "0300 0019 14 e0 0000 1234 00 c0010a c105616c706861 c2020102",
        (),
        "source_reference",
        "4660",
        8,
        10,
    ),
    "zigbee": (
        "019c 2a 3412 efcdab8967452301 efbe 7516 0900 3412 7856 1e9a 41e0",
        ("--fcs",),
        "nwk_sequence",
        "154",
        24,
        25,
    ),
}


class ReferenceValues(unittest.TestCase):
    def test_matrix_names_have_explicit_delivery_and_comparison_coverage(self):
        matrix = (
            (ROOT / "docs/PROTOCOL_MATRIX.md")
            .read_text()
            .split("<!-- BEGIN GENERATED: protocol matrix -->")[1]
            .split("<!-- END GENERATED: protocol matrix -->")[0]
        )
        rows = [line.split("|") for line in matrix.splitlines() if line.startswith("| `")]
        capture = {
            row[1].strip(" `")
            for row in rows
            if {"stream", "product"} & set(row[2].strip().split(", "))
        }
        self.assertEqual({r[1].strip(" `") for r in rows} - capture, set(STANDALONE))
        self.assertEqual(capture - COMPARED, {"melsec_3e"})
        self.assertFalse(COMPARED - capture)
        report = research_cases.audit(ROOT, required_families=capture)
        self.assertEqual(report["findings"], [])
        catalog = json.loads((ROOT / research_cases.CATALOG).read_bytes())
        positive = {
            c["family"] for c in catalog["cases"] if c["capture"] and c["kind"] == "conformance"
        }
        self.assertFalse(capture - positive)

    def test_radio_flags_must_be_bits(self):
        with self.assertRaises(Problem):
            bit("2")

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
            if event["protocol"] in {"bacnet_mstp", "ieee802154", "ptp"}:
                self.assertEqual(version, "product-framing/3")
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

    def depth(self, frames, link=1):
        return [e for e in self.depth_events(pcap(frames, link)) if e["kind"] == "protocol.message"]

    def depth_events(self, source):
        binary = require_binary(self, "pcap-depth")
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        capture = root / "wire.pcap"
        self.assertLessEqual(len(source), CAP)
        capture.write_bytes(source)
        for fmt in ("ndjson", "tlv"):
            run(
                binary,
                "analyze",
                capture,
                "--workspace",
                root / fmt,
                "--max-index-bytes",
                "16777216",
                "--max-source-bytes",
                str(CAP),
                "--max-output-bytes",
                "1048576",
                "--format",
                fmt,
            )
        with (root / "ndjson/events.ndjson").open("rb") as f:
            rows = [event for _, event in ChainReader(f)]
        with (root / "tlv/events.tlv").open("rb") as f:
            self.assertEqual(rows, list(events(f)))
        self.assertEqual(rows[-1]["data"]["source_sha256"], hashlib.sha256(source).hexdigest())
        return rows

    def test_radio_depth_requires_a_complete_record(self):
        for link, wire in [(195, bytes.fromhex("02002ae03b")), (230, bytes.fromhex("02002a"))]:
            with self.subTest(link=link):
                source = bytearray(pcap([wire, wire], link))
                source[36:40] = (len(wire) + 1).to_bytes(4, "little")
                events = self.depth_events(bytes(source))
                packets = [e["data"] for e in events if e["kind"] == "packet.observed"]
                self.assertTrue(packets[0]["snaplen_truncated"])
                self.assertNotIn("depth_observation", packets[0])
                observation = packets[1]["depth_observation"]
                self.assertEqual(depth_field_map(observation)["mac_sequence"], "42")
                self.assertEqual(observation["evidence"]["spans"][0]["frame"], "2")
                self.assertEqual(
                    [
                        e["evidence"]["spans"][0]["frame"]
                        for e in events
                        if e["protocol"] == "ieee802154"
                    ],
                    ["2"],
                )

    def test_mstp_acknowledgment_has_a_witness_before_the_crc(self):
        frames = CASES["bacnet_mstp"].packets()
        events = self.depth_events(pcap(frames, 165))
        reports = [e["data"]["depth_observation"] for e in events if e["protocol"] == "bacnet_mstp"]
        self.assertEqual(len(reports), 3)
        value = next(f for f in reports[2]["fields"] if f["name"] == "property_value")
        self.assertEqual(value["value"]["value"], "46.4")
        self.assertEqual(
            frames[2][int(value["start"]) : int(value["end"])], bytes.fromhex("444239999a")
        )
        self.assertEqual(reports[2]["evidence"]["spans"][0]["frame"], "3")
        self.assertEqual(
            reports[2]["evidence"]["reconstructed_sha256"], hashlib.sha256(frames[2]).hexdigest()
        )
        source = bytearray(pcap(frames, 165))
        source[36:40] = (len(frames[0]) + 1).to_bytes(4, "little")
        retained = self.depth_events(bytes(source))
        self.assertEqual(
            [
                r["evidence"]["spans"][0]["frame"]
                for r in retained
                if r["protocol"] == "bacnet_mstp"
            ],
            ["2", "3"],
        )

    def test_depth_mms_uses_bounded_ber_and_retains_both_source_spans(self):
        exchanges = confirmed_mms()
        reply = session_mms(exchanges[1][1])
        split = reply.index(b"\xff\x7f") + 1
        frames = conversation_packets(
            cotp_handshake()
            + [
                (True, presentation_connection()),
                (True, session_mms(exchanges[0][1])),
                (False, reply[:split]),
                (False, reply[split:]),
                (True, session_mms(exchanges[2][1])),
                (False, session_mms(exchanges[3][1])),
            ],
            102,
            False,
        )
        reports = [
            e["data"]["depth_observation"] for e in self.depth(frames) if e["protocol"] == "mms"
        ]
        self.assertEqual([v for r in reports for v in mms_invokes(r)], [17, 17, 18, 18])
        tree = depth_field_map(depth_field_map(reports[0])["iso_upper"])["presentation_ber"][0][
            "preorder"
        ]
        stack = []
        for row in tree:
            start, end = map(int, (row["start"], row["end"]))
            while stack and stack[-1][0] == 0:
                stack.pop()
            if stack:
                self.assertLessEqual(end, stack[-1][1])
                self.assertGreater(start, stack[-1][2])
                stack[-1][0] -= 1
            else:
                self.assertEqual(start, 0)
            stack.append([int(row["child_count"]), end, start])
        self.assertEqual(sum(x[0] for x in stack), 0)
        nested = depth_field_map(depth_field_map(reports[1])["iso_upper"])["mms_candidate"]
        self.assertEqual(list(mms_invokes(nested)), [17])
        spans = nested["evidence"]["spans"]
        self.assertEqual([int(x["frame"]) for x in spans], [8, 9])
        raw = b"".join(
            frames[int(x["frame"]) - 1][
                int(x["packet_start"]) : int(x["packet_start"]) + int(x["end"]) - int(x["start"])
            ]
            for x in spans
        )
        self.assertEqual(raw, exchanges[1][1])
        result = depth_field_map(nested)["mms_results"][0]
        (witness,) = [r for r in result["field_ranges"] if r["name"] == "value"]
        wire = raw[int(witness["start"]) : int(witness["end"])]
        self.assertEqual(wire, b"\xff\x7f")
        self.assertEqual(int(result["value"]), int.from_bytes(wire, "big", signed=True))

    def test_direct_mms_preserves_ber_boundaries_on_service_error(self):
        request = confirmed_mms()[0][1]
        bad = bytes.fromhex("a0 05 0201 02 a4 00")
        follow = confirmed_mms()[2][1]
        for prefix, expected in [(b"", ["18"]), (request, ["17", "18"])]:
            with self.subTest(prefix=prefix):
                frames = conversation_packets([(True, prefix + bad + follow)], 102, False)
                stream = [row for row in self.synthetic(frames) if row["protocol"] == "mms"]
                self.assertEqual(
                    [
                        r["data"]["fields"]["invoke_id"]
                        for r in stream
                        if r["kind"] == "protocol.message"
                    ],
                    expected,
                )
                (issue,) = [r for r in stream if "error" in r["data"]]
                self.assertEqual(
                    issue["evidence"]["reconstructed_sha256"], hashlib.sha256(bad).hexdigest()
                )

    def test_pdv_transfer_syntax_and_single_value_requirements(self):
        req = confirmed_mms()[0][1]

        def pdv(syntax):
            return ber(0x30, ber(6, syntax) + ber(2, b"\x03") + ber(0xA0, req))

        valid = pdv(b"\x51\x01")

        def tpdu(values):
            return tpkt(bytes.fromhex("02f08001000100") + ber(0x61, values))

        frames = conversation_packets(
            [(True, tpdu(x)) for x in [pdv(b"\x51\x02"), valid + valid, valid]], 102, False
        )
        rows = self.depth(frames)
        self.assertEqual([r["protocol"] for r in rows], ["s7", "s7", "mms"])
        self.assertEqual(
            [list(mms_invokes(r["data"]["depth_observation"])) for r in rows], [[], [], [17]]
        )
        (invoke,) = [v for v in rows[2]["data"]["field_ranges"] if v["name"] == "invoke_id"]
        self.assertEqual(tpdu(valid)[int(invoke["start"]) : int(invoke["end"])], b"\x11")

    def test_mms_presentation_fields_bind_the_exact_tpdu_and_split_result(self):
        exchanges = confirmed_mms()
        framed = session_mms(exchanges[1][1])
        split = framed.index(b"\xff\x7f") + 1
        pieces = [(False, framed[:split]), (False, framed[split:])]
        packets = conversation_packets(
            cotp_handshake() + [(True, presentation_connection())] + pieces, 102, False
        )
        rows = [event for event in self.synthetic(packets) if event["kind"] == "protocol.message"]
        self.assertEqual([row["protocol"] for row in rows], ["s7", "s7", "s7", "mms"])
        self.assertEqual(rows[2]["data"]["fields"]["proposed_mms_context_id"], "3")
        first = rows[0]["data"]["fields"]
        params = first["cotp_parameters"]
        self.assertEqual([r["code"] for r in params], [193, 194, 192])
        self.assertEqual(params[0]["value_sha256"], hashlib.sha256(bytes([1, 0])).hexdigest())
        self.assertNotIn("value_hex", params[0])
        mms = rows[-1]
        data = mms["data"]
        self.assertIn("presentation_context_unverified", data["issues"])
        self.assertEqual([int(s["frame"]) for s in mms["evidence"]["spans"]], [7, 8])
        value, error = data["fields"]["mms_results"]
        self.assertEqual(error["data_access_error"], 3)
        (witness,) = [r for r in value["field_ranges"] if r["name"] == "value"]
        self.assertEqual((int(witness["start"]), int(witness["end"])), (split - 1, split + 1))
        self.assertEqual(value["value"], "-129")
        self.assertEqual(packets[6][-1:] + packets[7][-len(framed[split:]) :][:1], b"\xff\x7f")

    def test_mms_unsupported_and_malformed_neighbors(self):
        opaque = bytes.fromhex("a0 15 0201 01 a4 10 a1 0e a0 0c 30 0a a1 03 8001 05 a5 03 8101 02")
        good = session_mms(confirmed_mms()[0][1])
        invalid = bytes.fromhex("a1 08 02 01 01 a4 03 a1 01 85")
        context = good.replace(bytes.fromhex("020103a0"), bytes.fromhex("020100a0"), 1)
        self.assertNotEqual(context, good)
        no_pdv = tpkt(bytes.fromhex("02f080 01000100") + ber(0xA0, confirmed_mms()[1][1]))
        too_many = bytes.fromhex("0d ff 0102") + bytes.fromhex("4200") * 129
        rejected = tpkt(bytes.fromhex("02f080") + too_many)
        batch = session_mms(opaque) + session_mms(invalid) + context + no_pdv + rejected + good
        packets = conversation_packets([(True, batch)], 102, False)
        rows = [r for r in self.synthetic(packets) if r["kind"] == "protocol.message"]
        self.assertEqual([r["protocol"] for r in rows], ["mms", "s7", "s7", "s7", "s7", "mms"])
        self.assertIn("mms_alternate_access_opaque", rows[0]["data"]["issues"])
        self.assertIn("presentation_session_parameter_limit", rows[4]["data"]["issues"])
        for row in rows[1:-1]:
            self.assertNotIn("mms_service", row["data"]["fields"])
        self.assertEqual(rows[-1]["data"]["fields"]["mms_variable_count"], "2")
        self.assertNotIn("Station", json.dumps(rows[-1]["data"]))
        for key, v in [
            ("name_sha256", "abc"),
            ("scope", "host"),
            ("field_ranges", 3),
            ("device_effect_established", True),
        ]:
            changed = json.loads(json.dumps(rows[-1]["data"]))
            changed["fields"]["mms_variables"][0][key] = v
            self.assertTrue(self.validators[changed["decoder_version"]].errors(changed))

    def test_segmented_cotp_tail_is_never_a_standalone_mms_service(self):
        first = tpkt(bytes.fromhex("02f000 01000100"))
        looks_complete = session_mms(confirmed_mms()[1][1])
        actual = session_mms(confirmed_mms()[3][1])
        rows = self.synthetic(
            conversation_packets([(False, first + looks_complete + actual)], 102, False)
        )
        values = [
            e["data"]["fields"]["invoke_id"]
            for e in rows
            if e["kind"] == "protocol.message" and e["protocol"] == "mms"
        ]
        self.assertEqual(values, ["18"])
        self.assertIn("cotp_segmented_tsdu_end_opaque", json.dumps(rows))

    def test_standalone_matrix_rows_bind_exact_input_fields(self):
        binary = require_binary(self, "pcap-depth")
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "unit"
            for name, (wire, flags, key, value, start, end) in STANDALONE.items():
                with self.subTest(protocol=name):
                    raw = bytes.fromhex(wire)
                    source.write_bytes(raw)
                    row = json.loads(run(binary, "decode", name, source, *flags).stdout)
                    self.assertEqual(row["source_sha256"], hashlib.sha256(raw).hexdigest())
                    self.assertEqual(row["input_domain"], "standalone_protocol_unit_not_pcap")
                    report = row["report"]
                    self.assertEqual(report["protocol"], name)
                    (f,) = [f for f in report["fields"] if f["name"] == key]
                    self.assertEqual(
                        (f["value"], int(f["start"]), int(f["end"])), (value, start, end)
                    )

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
                    kind = (
                        "protocol.message"
                        if case["layer"] == "protocol_message"
                        else "network.observed"
                    )
                    self.assertIn(name, {e["protocol"] for e in result if e["kind"] == kind})

    def synthetic(self, frames, link=1):
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "frames.pcap"
        path.write_bytes(pcap(frames, link))
        return self.analyze(path)

    def test_reference_capture_projections(self):
        expected = {
            "socketcan": (1, "can.id", 0x123),
            "smtp": (5, "smtp.req.command", "EHLO"),
            "ptp": (1, "ptp.v2.sdr.origintimestamp.seconds", 4294967298),
            "ftp": (4, "ftp.request.command", "SYST"),
            "pop3": (5, "pop.response.indicator", "+OK"),
            "imap": (4, "imap.request.command", "NOOP"),
            "telnet": (7, "telnet.naws_subopt.width", 255),
            "pptp": (5, "pptp.identifier", 0x1234ABCD),
            "hart_ip": (7, "hart_ip.pt.rsp.pv", [-12.75]),
            "fins_udp": (1, "omron.memory.address", 0x1234),
            "fins_tcp": (6, "omron.memory.address.bits", 7),
            "ads": (7, "ams.ads_devicestate", 0x3456),
            "netflow9": (1, "cflow.octets", [2048, 251]),
            "ipfix": (1, "cflow.packets", [4294967313, 3]),
            "snmp": (4, "snmp.error_index", 2),
            "bgp": (9, "bgp.route_refresh.afi", 2),
            "ieee802154": (1, "wpan.dst16", 0xABCD),
            "bacnet_mstp": (2, "bacapp.property_identifier", [85]),
            "s7": (7, "s7comm.param.pdu_length", 240),
            "mms": (8, "mms.integer", -129),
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
                rows = case.project_events(self.synthetic(case.packets(), case.link), name)
                frame, key, value = expected[name]
                self.assertEqual(rows[frame][key], value)

    def test_icmpv6_discovery_observations_reach_both_encodings(self):
        from scripts.compare_neighbor import DISCOVERY

        frames = DISCOVERY.packets()
        events = self.synthetic(frames)
        rows = DISCOVERY.project_events(events, "icmpv6")
        self.assertEqual(rows[2]["icmpv6.opt.mtu"], 1500)
        self.assertEqual(rows[4]["icmpv6.nd.na.target_address"], "fe80::1")
        self.assertEqual(rows[5]["icmpv6.rd.na.destination_address"], "2001:db8::42")
        for event in events:
            if event["kind"] != "network.observed" or event["protocol"] != "icmpv6":
                continue
            meta = event["data"]["metadata"]
            self.assertTrue(meta["checksum_valid"])
            nd = meta["neighbor_discovery"]
            self.assertEqual(nd["status"], "framed")
            (span,) = event["evidence"]["spans"]
            source = frames[int(span["frame"]) - 1]
            self.assertEqual(int(span["packet_start"]), 54)
            self.assertEqual(int(span["end"]), len(source) - 54)
            if nd["kind"] == "router_advertisement":
                lifetime = next(
                    item for item in nd["field_ranges"] if item["name"] == "router_lifetime_seconds"
                )
                self.assertEqual(
                    source[54 + int(lifetime["start"]) : 54 + int(lifetime["end"])],
                    bytes.fromhex("0708"),
                )

    def test_advertised_clock_peers_and_radio_trailers(self):
        from scripts.compare_serial import MAC_NO_FCS

        profile = CASES["ptp"]
        timing = profile.project_events(self.synthetic(profile.packets()), "ptp")
        self.assertEqual(timing[8]["ptp.v2.dr.requestingsourceportidentity"], 0x020000FFFE000002)
        self.assertEqual(timing[8]["ptp.v2.clockidentity"], 0x020000FFFE000001)
        self.assertEqual(timing[8]["ptp.v2.correction.ns"], -2)
        mac = MAC_NO_FCS.project_events(
            self.synthetic(MAC_NO_FCS.packets(), MAC_NO_FCS.link), "ieee802154"
        )
        self.assertEqual(mac[1]["wpan.dst16"], 0xABCD)
        self.assertTrue(all("wpan.fcs" not in row for row in mac.values()))

    def test_ptp_tlv_hash_and_nested_schema(self):
        packet = bytearray(CASES["ptp"].packets()[1][:-2])
        packet[16:18] = (52).to_bytes(2, "big")
        packet += bytes.fromhex("4001 0004 61626364 0000")
        (event,) = [
            row
            for row in self.synthetic([packet])
            if row["kind"] == "network.observed" and row["protocol"] == "ptp"
        ]
        data = event["data"]
        self.assertEqual(data["consumed"], "52")
        (item,) = data["fields"]["ptp_tlvs"]
        self.assertEqual(
            item,
            {
                "type": 0x4001,
                "length": 4,
                "start": "44",
                "value_start": "48",
                "end": "52",
                "value_sha256": hashlib.sha256(b"abcd").hexdigest(),
            },
        )
        item.pop("value_sha256")
        self.assertTrue(self.validators["product-framing/3"].errors(data))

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
