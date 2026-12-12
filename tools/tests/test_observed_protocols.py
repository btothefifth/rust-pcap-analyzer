"""Desktop overview counts across overlapping event and packet evidence."""

import json
import sqlite3
import unittest
from unittest.mock import patch

from tools.desktop import observed_protocols
from tools.evidence.index import SCHEMA


class ObservedProtocols(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(SCHEMA)
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executemany(
            "INSERT INTO packets VALUES (?,?, '0','0',?,200,1,0,0,'',NULL,NULL,'')",
            [(str(n), str(n).zfill(20), size) for n, size in [(2, 70), (10, 41), (2**60, 85)]],
        )

    def event(self, seq, kind, protocol, frames, **data):
        self.db.execute(
            "INSERT INTO events VALUES (?,?,?,'candidate',NULL,NULL,?,'','',?)",
            (str(seq), str(seq).zfill(20), kind, protocol, json.dumps({"data": data})),
        )
        self.db.executemany(
            "INSERT INTO event_packets VALUES (?,?)", [(str(seq), str(f)) for f in frames]
        )

    def test_frames_are_distinct_within_each_protocol(self):
        self.event(1, "protocol.detection", None, [2], selected=["dns", "tftp", "dns"])
        self.event(2, "protocol.message", "dns", [10, 2])
        self.event(3, "protocol.message", "dns", [10])
        self.event(4, "protocol.message", "tftp", [2])
        self.event(5, "network.observed", "arp", [2**60])
        self.event(6, "transaction.candidate", "dns", [2**60])
        self.event(7, "network.observed", None, [10], encapsulation="gre")
        self.event(8, "protocol.detection", None, [10], selected=[], results=[{"detector": "tls"}])
        stats = observed_protocols.protocol_statistics(self.db)
        self.assertFalse(stats["partial"])
        self.assertEqual(stats["scanned"], 8)
        dns, arp, tftp = stats["rows"]
        self.assertEqual(
            dns,
            {
                "protocol": "dns",
                "messages": 2,
                "detections": 1,
                "network": 0,
                "frames": 2,
                "captured_bytes": 111,
                "first_frame": "2",
                "last_frame": "10",
            },
        )
        self.assertEqual(
            (arp["protocol"], arp["network"], arp["last_frame"]), ("arp", 1, str(2**60))
        )
        self.assertEqual(
            (tftp["protocol"], tftp["detections"], tftp["frames"], tftp["captured_bytes"]),
            ("tftp", 1, 1, 70),
        )

    def test_native_network_transports_without_protocol_tags(self):
        endpoints = dict(
            source_ip="192.0.2.1",
            source_port=2424,
            destination_ip="192.0.2.2",
            destination_port=53,
            window_id="1",
        )
        self.event(
            1,
            "network.observed",
            None,
            [2],
            transport="tcp",
            disposition="assigned",
            candidate_sessions=[],
            **endpoints,
        )
        self.event(
            2, "network.observed", None, [10], transport="udp", datagram_local=True, **endpoints
        )
        self.event(3, "protocol.message", "dns", [10])
        self.event(4, "network.observed", "arp", [10], transport="udp")
        rows = observed_protocols.protocol_statistics(self.db)["rows"]
        self.assertEqual(
            [(r["protocol"], r["network"], r["captured_bytes"]) for r in rows],
            [("arp", 1, 41), ("dns", 0, 41), ("tcp", 1, 70), ("udp", 1, 41)],
        )

    def test_unlinked_selection_has_no_frame_range(self):
        self.event(1, "protocol.detection", None, [], selected=["mqtt"])
        (row,) = observed_protocols.protocol_statistics(self.db)["rows"]
        self.assertEqual((row["detections"], row["frames"], row["captured_bytes"]), (1, 0, 0))
        self.assertIsNone(row["first_frame"])
        self.assertIsNone(row["last_frame"])

    def test_limits_cut_before_a_whole_event_and_only_when_exceeded(self):
        self.event(2, "protocol.message", "dns", [2])
        with patch.multiple(observed_protocols, MAX_EVENTS=1, MAX_LINKS=1, MAX_PROTOCOLS=1):
            first = observed_protocols.protocol_statistics(self.db)
            self.assertFalse(first["partial"])
        self.event(10, "protocol.detection", None, [2, 10], selected=["dns", "tftp"])
        for key, limit in [("MAX_EVENTS", 1), ("MAX_LINKS", 4), ("MAX_PROTOCOLS", 1)]:
            with self.subTest(key=key), patch.object(observed_protocols, key, limit):
                self.assertEqual(
                    observed_protocols.protocol_statistics(self.db), dict(first, partial=True)
                )

    def test_shared_sqlite_work_limit_preserves_overview(self):
        self.event(1, "protocol.message", "dns", [2])
        self.db.set_progress_handler(lambda: 1, 1)
        self.assertEqual(
            observed_protocols.protocol_statistics(self.db),
            {"rows": [], "scanned": 0, "partial": True},
        )
