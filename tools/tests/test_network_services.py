"""Exercise service records on the real product path, separately from external oracles."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from scripts.compare_services import ANSWER, REQUEST, analyze, fields, fixtures, ipv6_udp
from scripts.product_fixtures import packet
from tools.tests.native import require_binary


class NetworkServices(unittest.TestCase):
    def setUp(self):
        self.binary = require_binary(self, "pcap-product")
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_exact_fields_and_wire_witnesses(self):
        frames = fixtures()
        events = analyze(self.binary, self.root, frames)
        request, answer, dhcp, dhcp6, quic = fields(events)
        self.assertEqual(request["ntp.flags.mode"], 3)
        self.assertEqual(answer["ntp.precision"], -22)
        self.assertEqual(dhcp["dhcp.ip.your"], "192.0.2.80")
        self.assertEqual(dhcp["dhcp.option.ip_address_lease_time"], 3600)
        self.assertEqual(dhcp6["dhcpv6.iaaddr.ip"], "2001:db8::77")
        self.assertEqual(quic["quic.supported_version"], [1, 0x6B3343CF])
        messages = [ev for ev in events if ev["kind"] == "protocol.message"]
        self.assertEqual(
            [ev["protocol"] for ev in messages], ["ntp", "ntp", "dhcp", "dhcpv6", "quic"]
        )
        for frame, (message, packet_data) in enumerate(zip(messages, frames, strict=True), 1):
            evidence = message["evidence"]
            (span,) = evidence["spans"]
            self.assertEqual(int(span["frame"]), frame)
            start = 62 if frame == 4 else 42
            self.assertEqual(int(span["packet_start"]), start)
            payload = packet_data[start:]
            self.assertEqual((span["start"], span["end"]), ("0", str(len(payload))))
            self.assertEqual(evidence["reconstructed_sha256"], hashlib.sha256(payload).hexdigest())

    def test_ntp_pairing_needs_unique_opposite_roles_and_nonzero_echo(self):
        def candidates(*frames):
            return [
                r
                for r in analyze(self.binary, self.root, frames)
                if r["kind"] == "transaction.candidate" and r["protocol"] == "ntp"
            ]

        request = packet(REQUEST, "udp", dst_port=123)
        response = packet(ANSWER, "udp", dst_port=123, reverse=True)
        (pair,) = candidates(request, response)
        self.assertEqual(pair["status"], "candidate")
        self.assertEqual(pair["data"]["correlation_key"], REQUEST[-8:].hex())
        self.assertEqual(
            pair["related_events"], pair["data"]["requests"] + pair["data"]["responses"]
        )
        missing = packet(REQUEST[:-8] + bytes(8), "udp", dst_port=123)
        self.assertEqual(candidates(missing), [])
        for frames in (
            (request, request, response),
            (request, packet(ANSWER, "udp", dst_port=123)),
            (request, packet(ANSWER, "udp", dst_port=124, reverse=True)),
        ):
            self.assertNotIn("candidate", [r["status"] for r in candidates(*frames)])

    def test_ntp_port_and_framing_are_both_required(self):
        for frame in (
            packet(REQUEST, "udp"),
            packet(bytes(48), "udp", dst_port=123),
            packet(REQUEST[:47], "udp", dst_port=123),
        ):
            events = analyze(self.binary, self.root, [frame])
            self.assertFalse(
                any(e["protocol"] == "ntp" and e["kind"] == "protocol.message" for e in events)
            )

    def test_unsynchronized_ntp_client_does_not_trigger_quic_negotiation(self):
        request = bytes.fromhex("e3 00 00 00") + REQUEST[4:]
        frames = [
            packet(request, "udp", dst_port=123),
            packet(ANSWER, "udp", dst_port=123, reverse=True),
        ]
        events = analyze(self.binary, self.root, frames)
        self.assertFalse(any(e["protocol"] == "quic" for e in events))
        (pair,) = [e for e in events if e["kind"] == "transaction.candidate"]
        self.assertEqual((pair["protocol"], pair["status"]), ("ntp", "candidate"))

    def test_dhcpv6_option_crosses_default_probe_limit(self):
        reply = bytes.fromhex("07 010203 0008 0002 0000 fefe 1000") + bytes(4096)
        events = analyze(self.binary, self.root, [ipv6_udp(reply)])
        (message,) = [e for e in events if e["kind"] == "protocol.message"]
        self.assertEqual(message["protocol"], "dhcpv6")
        option = message["data"]["options"][1]
        self.assertEqual(option["value_range"]["end"], str(len(reply)))
        self.assertEqual(option["opaque_sha256"], hashlib.sha256(bytes(4096)).hexdigest())
