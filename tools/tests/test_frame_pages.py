"""Packet inspector pages over the same indexes used by the local worker."""

import json
import tempfile
import unittest
from pathlib import Path

from tools.desktop import frames, store
from tools.evidence.common import time_key


class PacketPages(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "events.sqlite"
        self.db = store.initialize(self.path)
        self.addCleanup(self.db.close)
        with self.db:
            self.db.executemany(
                "INSERT INTO packets VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    (
                        str(n),
                        str(n).zfill(20),
                        "0",
                        "0",
                        60,
                        64,
                        1,
                        0,
                        0,
                        "",
                        str(n - 2),
                        time_key(str(n - 2)),
                        "",
                    )
                    for n in range(1, 1027)
                ),
            )

    def link(self, seq, session, protocol=None, *, network=False, **data):
        kind = "network.observed" if network or not protocol else "protocol.message"
        with self.db:
            self.db.execute(
                "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    str(seq),
                    str(seq).zfill(20),
                    kind,
                    "observed",
                    session,
                    0,
                    protocol,
                    "",
                    "",
                    json.dumps({"data": data}),
                ),
            )
            self.db.execute("INSERT INTO event_packets VALUES (?, '1025')", (str(seq),))

    def test_bounded_keyset_progress_and_time(self):
        first = frames.page(self.path, {})
        self.assertEqual(first["first_ns"], "-1")
        self.assertEqual(len(first["rows"]), 150)
        self.assertEqual(first["next"], "150")
        second = frames.page(self.path, {"after": first["next"]})
        self.assertEqual(second["rows"][0]["frame"], "151")
        page = frames.page(self.path, {"start_ns": "-1", "end_ns": "0"})
        self.assertEqual([r["frame"] for r in page["rows"]], ["1", "2"])
        self.assertEqual(page["next"], "1024")
        self.assertTrue(page["has_more"])
        page = frames.page(self.path, {"after": "1024", "filter": "port:502"})
        self.assertEqual(page["rows"], [])
        self.assertFalse(page["has_more"])
        self.assertEqual(page["scanned"], 2)

    def test_endpoint_pair_and_message_must_belong_to_the_same_observation(self):
        self.link(
            1,
            "7",
            transport="tcp",
            source_ip="2001:db8::1",
            source_port=1234,
            destination_ip="2001:db8::2",
            destination_port=502,
        )
        self.link(
            2,
            "8",
            transport="udp",
            source_ip="192.0.2.1",
            source_port=502,
            destination_ip="192.0.2.2",
            destination_port=53,
        )
        self.link(3, "7", "modbus", function=23, transaction_id=19)
        self.link(4, "8", "dns")
        params = {"filter": "Modbus port:502 dst:2001:db8:0:0::2"}
        empty = frames.page(self.path, params)
        self.assertEqual(empty["rows"], [])
        self.assertTrue(empty["has_more"])
        page = frames.page(self.path, dict(params, after=empty["next"]))
        (row,) = page["rows"]
        self.assertEqual((row["frame"], row["network"]["session"]), ("1025", "7"))
        self.assertEqual(row["messages"][0]["transaction"], 19)
        self.assertEqual((row["network_count"], row["message_count"]), (2, 1))
        for term in ("modbus ip:2001:db8::1 port:502", "session:8 modbus", "udp dst:2001:db8::2"):
            self.assertEqual(frames.page(self.path, {"filter": term + " frame:1025"})["rows"], [])
        self.assertEqual(
            frames.page(self.path, {"filter": "frame:1025 udp"})["rows"][0]["messages"][0][
                "protocol"
            ],
            "dns",
        )

    def test_link_protocol_and_sctp_metadata_are_filterable(self):
        self.link(3, None, "arp", network=True)
        self.link(
            4,
            None,
            "sctp",
            network=True,
            source_ip="192.0.2.1",
            destination_ip="192.0.2.2",
            metadata={"source_port": 999, "destination_port": 444},
        )
        for term in ("arp", "sctp ip:192.0.2.1 port:999"):
            result = frames.page(self.path, {"filter": "frame:1025 " + term})
            (row,) = result["rows"]
            self.assertEqual(row["network"]["protocol"], term.split()[0])
        self.assertFalse(frames.page(self.path, {"filter": "frame:1025 arp port:444"})["rows"])

    def test_shared_observations_preserve_numeric_order_and_cursor(self):
        self.link(12, "7", "modbus")
        self.link(4, "7", "modbus")
        with self.db:
            self.db.executemany(
                "INSERT INTO event_packets VALUES (?,?)",
                [(seq, str(n)) for seq in ("12", "4") for n in range(1, 321, 2)],
            )
        first = frames.page(self.path, {"filter": "modbus"})
        self.assertEqual((first["next"], first["scanned"]), ("299", 299))
        self.assertTrue(
            all([m["seq"] for m in r["messages"]] == ["4", "12"] for r in first["rows"])
        )
        second = frames.page(self.path, {"filter": "modbus", "after": first["next"]})
        self.assertEqual(
            [r["frame"] for r in second["rows"]], [str(n) for n in range(301, 321, 2)] + ["1025"]
        )

    def test_observation_limit_is_per_frame(self):
        for seq in range(1, 257):
            self.link(seq, "1", "modbus")
        (row,) = frames.page(self.path, {"filter": "frame:1025"})["rows"]
        self.assertEqual((row["message_count"], len(row["messages"])), (256, 8))
        self.link(257, "1", "modbus")
        with self.assertRaisesRegex(ValueError, "256 observation"):
            frames.page(self.path, {"filter": "frame:1025"})

    def test_rejects_bad_bounds_and_filter_terms(self):
        for term in (
            "tcp udp",
            "port:65536",
            "ip:999.0.0.0",
            "session:-1",
            "frame:3 frame:4",
            "bad:key",
            "a" * 257,
        ):
            with self.subTest(term=term), self.assertRaises(ValueError):
                frames.page(self.path, {"filter": term})
        for params in (
            {"extra": "x"},
            {"start_ns": "3", "end_ns": "2"},
            {"after": str(1 << 64)},
            {"end_ns": "abc"},
        ):
            with self.subTest(params=params), self.assertRaises(ValueError):
                frames.page(self.path, params)
