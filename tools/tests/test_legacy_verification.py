"""Completed desktop jobs with the original SQLite projection and no file digest."""

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from tools.desktop import archive_pin, event_archive, store, worker
from tools.evidence import common, index
from tools.evidence.common import InvalidEvidence, canonical
from tools.tests import ROOT


class LegacyVerification(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.root / "original"
        self.folder.mkdir()
        self.source = ROOT / "fixtures/semantics/modbus_fc23_split.pcap"
        self.assertEqual(
            worker.run(
                self.folder, self.source, "container", disk_budget=8 << 20, timeout_seconds=10
            ),
            0,
        )
        self.status = self.folder / "state.json"
        self.job = json.loads(self.status.read_bytes())
        self.old = {
            k: v
            for k, v in self.job.items()
            if k not in ("database_sha256", "layout", "committed_log_bytes")
        }
        self.status.write_bytes(canonical(self.old))
        self.log = self.folder / "events.ndjson"
        self.path = self.folder / archive_pin.OLD
        reader = self.enterContext(closing(store.ArchiveReader()))
        self.target = store.ArchiveTarget(self.path, reader)

    def verify(self):
        return event_archive.export(self.folder, self.source, max_bytes=4 << 20)

    def test_schema_checked_before_detail_or_export(self):
        self.assertEqual(store.detail(self.target, "1")["children"], [])
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TABLE relations")
            db.execute("CREATE TABLE relations(seq TEXT, target TEXT)")
            db.execute("INSERT INTO relations VALUES ('999999', '1')")
        with self.assertRaisesRegex(InvalidEvidence, "schema"):
            store.detail(self.target, "1")
        with self.assertRaisesRegex(InvalidEvidence, "schema"):
            self.verify()

    def test_missing_or_indirect_log_refused_without_path(self):
        self.assertEqual(store.overview(self.target)["kinds"]["packet.observed"], 7)
        other = self.root / "elsewhere"
        self.log.rename(other)
        for case in ("missing", "directory", "symlink"):
            if case == "directory":
                self.log.mkdir()
            elif case == "symlink":
                self.log.rmdir()
                try:
                    self.log.symlink_to(other)
                except OSError:
                    continue
            for action in (
                lambda: store.overview(self.target),
                self.verify,
                lambda: event_archive.backfill(self.folder, self.source, 8 << 20),
            ):
                with self.subTest(case=case, action=action):
                    with self.assertRaisesRegex(InvalidEvidence, "events.ndjson") as error:
                        action()
                    self.assertNotIn(str(self.root), str(error.exception))
        self.assertFalse((self.folder / archive_pin.NEW).exists())

    def test_version_one_requires_reanalysis(self):
        self.log.write_bytes(
            self.log.read_bytes().replace(
                index.INSPECTION_SCHEMA.encode(), b"pcap-evidence.event.v1"
            )
        )
        for action in (
            lambda: store.query(self.target),
            self.verify,
            lambda: event_archive.backfill(self.folder, self.source, 8 << 20),
        ):
            with self.assertRaisesRegex(InvalidEvidence, "event.v1.*[Rr]erun"):
                action()

    def test_malformed_relationships_report_invalid_evidence(self):
        wrapper = json.loads(self.log.read_bytes().splitlines()[0])
        event = wrapper["event"]
        for invalid in (None, {}):
            with self.subTest(invalid=invalid):
                event["related_events"] = invalid
                body = canonical(event)
                digest = hashlib.sha256(index.INSPECTION_DOMAIN + bytes(32) + body).hexdigest()
                wrapper["event_sha256"] = digest
                self.log.write_bytes(canonical(wrapper) + b"\n")
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute(
                        "UPDATE events SET body=?,event_sha256=? WHERE seq='1'",
                        (body.decode(), digest),
                    )
                with self.assertRaisesRegex(InvalidEvidence, "invalid relationship list"):
                    store.query(self.target)

    def test_mismatched_status_counts_on_warm_reads(self):
        for status in (self.old, self.job):
            for field in ("packets", "source_bytes"):
                with self.subTest(field=field, digest="database_sha256" in status):
                    self.status.write_bytes(canonical(status))
                    self.assertTrue(store.query(self.target)["rows"])
                    self.status.write_bytes(canonical(dict(status, **{field: "999"})))
                    with self.assertRaisesRegex(InvalidEvidence, "mismatch"):
                        store.query(self.target)
                    with self.assertRaisesRegex(InvalidEvidence, "mismatch"):
                        self.verify()

    @unittest.skipUnless(sys.platform == "linux", "Linux file identity")
    def test_concurrent_reads_share_audit_until_log_or_database_changes(self):
        with patch.object(archive_pin, "verify_legacy", wraps=archive_pin.verify_legacy) as audit:
            with ThreadPoolExecutor(4) as pool:
                pages = list(pool.map(store.overview, [self.target] * 8))
            self.assertTrue(all(page == pages[0] for page in pages))
            self.assertEqual(audit.call_count, 1)
            original = self.log.read_bytes()
            stamp = self.log.stat()
            self.log.write_bytes(original.replace(b"packet.observed", b"packet.modified"))
            os.utime(self.log, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            with self.assertRaises(InvalidEvidence):
                store.query(self.target)
            self.log.write_bytes(original)
            self.assertEqual(store.overview(self.target), pages[0])
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute("UPDATE events SET kind='changed' WHERE seq='3'")
            with self.assertRaisesRegex(InvalidEvidence, "mismatch"):
                store.query(self.target)

    def test_chain_reader_encodes_each_event_once(self):
        encoder = common._CANONICAL
        with patch.object(encoder, "encode", wraps=encoder.encode) as encode:
            store.overview(self.path)
        bodies = [call.args[0] for call in encode.call_args_list if "schema" in call.args[0]]
        self.assertEqual(len(bodies), int(self.job["events"]))
