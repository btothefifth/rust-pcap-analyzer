"""Read back every answer from the synthetic search capture without the native decoders."""

import hashlib
import io
import json
import struct
import unittest
from ipaddress import IPv4Address
from pathlib import Path

from scripts import fixture_builder as build
from scripts import make_semantic_fixtures as maker
from tools.evidence.containers import Reader

DIRECTORY = Path(__file__).resolve().parents[2] / "fixtures/semantics"
CAPTURE = "modbus_transaction_search.pcap"
ANSWERS = "modbus_transaction_search.expected.json"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def word(packet, offset):
    return struct.unpack_from("!H", packet, offset)[0]


class TransactionSearchFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (DIRECTORY / CAPTURE).read_bytes()
        cls.oracle = json.loads((DIRECTORY / ANSWERS).read_bytes())
        cls.packets = {str(p.frame): p.data for p in Reader(io.BytesIO(cls.raw)).packets()}

    def test_generator_matches_pinned_capture_and_answers(self):
        generated, manifest = maker.generated()
        for name, expected in (
            (CAPTURE, "39815378c32d4a84760fb3a2f10c2069d9e4bf9ff4088ef4e786e92a3380235e"),
            (ANSWERS, "54e98fd5c3e4dbbecc000a4d483fa1b30b6e0b5d42d21e36635616d79fe1a733"),
        ):
            self.assertEqual(sha(generated[name]), expected)
            self.assertEqual(generated[name], (DIRECTORY / name).read_bytes())
        self.assertIn(
            dict(path=CAPTURE, bytes=len(self.raw), sha256=sha(self.raw)), manifest["captures"]
        )
        self.assertEqual(self.oracle["sha256"], sha(self.raw))

    def test_record_extents_clocks_payloads_and_scopes(self):
        records = Reader(io.BytesIO(self.raw)).records()
        self.assertEqual(next(records).kind, "pcap_header")
        for record, want in zip(records, self.oracle["packets"], strict=True):
            p = record.packet
            self.assertEqual(str(p.frame), want["frame"])
            self.assertEqual(str(record.offset), want["record_offset"])
            self.assertEqual(len(record.raw), want["record_length"])
            self.assertEqual(sha(record.raw), want["record_sha256"])
            self.assertEqual(sha(p.data), want["packet_sha256"])
            self.assertEqual(p.row()["timestamp_ns"], want["unix_ns"])
            session = self.oracle["sessions"][want["session"]]
            self.assertIn(want["frame"], session["frames"])
            self.assertEqual(
                struct.unpack_from("!HHH", p.data, 12), (0x8100, session["vlan"], 0x800)
            )
            ip, tcp = p.data[18:38], p.data[38:]
            self.assertEqual(build.internet_checksum(ip), 0)
            self.assertEqual(
                build.internet_checksum(build.pseudo_header(ip[12:16], ip[16:], 6, len(tcp)) + tcp),
                0,
            )
            self.assertEqual(
                {
                    (str(IPv4Address(ip[12:16])), word(tcp, 0)),
                    (str(IPv4Address(ip[16:])), word(tcp, 2)),
                },
                {
                    (self.oracle["client"], session["client_port"]),
                    (session["server"], session["server_port"]),
                },
            )

    def test_observed_words_and_address_bases_match_three_search_hits(self):
        matches = []
        for name, s in self.oracle["sessions"].items():
            for row in s["rows"]:
                packet = self.packets[row["frame"]]
                self.assertEqual(packet[64:66], bytes([s["unit_id"], s["function"]]))
                self.assertEqual(word(packet, 58), s["transaction_id"])
                value = word(packet, row["value_offset"])
                self.assertEqual(value, row["value"])
                if row["address_frame"] is None:
                    self.assertEqual(name, "unpaired")
                    self.assertIsNone(row["address"])
                    self.assertIsNone(row["address_offset"])
                    continue
                self.assertEqual(row["address_frame"], s["request_frame"])
                request = self.packets[row["address_frame"]]
                start = word(request, row["address_offset"])
                address = start + row["ordinal"]
                self.assertEqual(address, row["address"])
                if (
                    row["operation"] == "write"
                    and address == 100
                    and value > 2500
                    and (s["vlan"], s["server"], s["server_port"], s["unit_id"])
                    == (10, "192.0.2.2", 502, 1)
                ):
                    matches.append(dict(session=name, ordinal=row["ordinal"]))
        self.assertEqual(matches, self.oracle["matches"])
        self.assertEqual([m["session"] for m in matches], ["fc6", "fc16", "fc23_write"])

    def test_loss_and_disagreement_are_inside_the_write_value(self):
        for name in ("gap", "conflict"):
            session = self.oracle["sessions"][name]
            self.assertEqual(session["rows"], [])
            a, b = (self.packets[i] for i in session["frames"][3:5])
            seq_a, seq_b = (struct.unpack_from("!I", packet, 42)[0] for packet in (a, b))
            self.assertEqual(a[65:68], b"\x06\x00\x64")
            if name == "gap":
                self.assertEqual(len(a), 68)
                self.assertEqual(seq_b - (seq_a + len(a) - 58), 2)
            else:
                self.assertEqual(seq_a, seq_b)
                self.assertEqual(a[58:68], b[58:68])
                self.assertEqual((a[68:], b[68:]), (b"\x0a\x28", b"\x12\x34"))
