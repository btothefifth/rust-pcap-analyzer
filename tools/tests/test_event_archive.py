"""Verify actual native and reference captures across layout and publication boundaries."""

import io
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from scripts.history_fixtures import capture, frame
from tools.desktop import (
    compact,
    event_archive,
    event_build,
    frames,
    providers,
    quick,
    store,
    worker,
)
from tools.desktop.resources import WorkerStopped
from tools.desktop.server import Manager
from tools.evidence.common import InvalidEvidence
from tools.tests import ROOT
from tools.tests.native import require_binary


class Archive(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bin = require_binary(self, "pcap-product.exe" if os.name == "nt" else "pcap-product")
        self.source = ROOT / "fixtures/semantics/modbus_fc23_split.pcap"

    def generate(self, name, layout="legacy", mode="rust", source=None):
        path = self.root / name
        path.mkdir()
        code = worker.run(
            path,
            source or self.source,
            mode,
            self.bin,
            layout=layout,
            disk_budget=256 << 20,
            timeout_seconds=25,
        )
        self.assertEqual(code, 0, (path / "state.json").read_text())
        return path

    def test_standalone_canonical_input_and_publication(self):
        folder = self.generate("reference")
        log = folder / "events.ndjson"
        output = self.root / "standalone.sqlite"
        original = log.read_bytes()
        for bad in (b'"d\\u0061ta":null,"data":', b'"x":0.5,"data":'):
            altered = original.replace(b'"data":', bad, 1)
            self.assertNotEqual(altered, original)
            with self.assertRaises(InvalidEvidence):
                list(worker.ChainReader(io.BytesIO(altered)))
        log.write_bytes(original[:-1])
        with self.assertRaises(InvalidEvidence):
            event_build.build(log, output, self.source, disk_bytes=8 << 20)
        self.assertFalse(output.exists())
        log.write_bytes(original)
        result = event_build.build(log, output, self.source, disk_bytes=8 << 20)
        with self.assertRaises(FileExistsError):
            event_build.build(log, output, self.source, disk_bytes=8 << 20)
        with store.read_db(output) as db:
            exported = io.BytesIO()
            self.assertEqual(compact.verify(db, output=exported), result["seal"])
            self.assertEqual(exported.getvalue(), original)

    def test_spool_short_write_and_corrupt_write_never_seal(self):
        original = Path.open
        for short in (False, True):
            folder = self.root / str(short)
            folder.mkdir()

            def interrupted(path, *args, short=short, **kwargs):
                stream = original(path, *args, **kwargs)
                if path.name == "events.ndjson" and args == ("xb",):
                    write = stream.write
                    stream.write = lambda line: write(line[:-1] if short else line[:-1] + b"!")
                return stream

            with patch.object(Path, "open", interrupted):
                self.assertEqual(
                    worker.run(
                        folder, self.source, "container", layout="compact", disk_budget=2 << 20
                    ),
                    1,
                )
            status = json.loads((folder / "state.json").read_bytes())
            self.assertEqual(status["stage"], "append" if short else "seal")
            self.assertNotIn("archive", status)
            self.assertTrue((folder / "events.ndjson").exists())

    def test_layout_shadow_and_exact_export(self):
        with patch.object(worker, "BATCH_EVENTS", 3):
            run = self.generate("legacy")
        original = run / "events.ndjson"
        self.assertEqual(event_archive.selection(run)["revision"], 0)
        with patch.object(event_archive, "BATCH_EVENTS", 3):
            for _ in range(2):
                self.assertEqual(
                    event_archive.backfill(run, self.source, 16 << 20, batches=1)["state"], "paused"
                )
                self.assertEqual(event_archive.current(run), run / "events.sqlite")
                with self.assertRaisesRegex(InvalidEvidence, "unsealed"):
                    event_archive.shadow(run, self.source)
            proof = event_archive.backfill(run, self.source, 16 << 20)
        self.assertEqual(proof, event_archive.backfill(run, self.source, 16 << 20))
        output = self.root / "again"
        event_archive.export(run, self.source, output, max_bytes=original.stat().st_size)
        self.assertEqual(original.read_bytes(), output.read_bytes())
        with self.assertRaisesRegex(InvalidEvidence, "budget"):
            event_archive.export(run, self.source, max_bytes=original.stat().st_size - 1)
        old = event_archive.current(run)
        with store.read_db(old) as pinned:
            event_archive.switch(run, self.source, 0)
            new = event_archive.current(run)
            self.assertFalse(compact.enabled(pinned))
            self.assertNotEqual(old, new)
            self.assertEqual(store.overview(old), store.overview(new))
            events = [json.loads(line)["event"] for line in output.read_bytes().splitlines()]
            for item in events:
                for source in old, new:
                    self.assertEqual(item, store.detail(source, item["sequence"])["event"])
            for key in (
                "function",
                "transport",
                "role",
                "transaction_id",
                "timestamp.raw",
                "missing",
            ):
                for op in (dict(op="exists"), dict(op="ne", value="bad")):
                    after = "0"
                    while True:
                        args = dict(field=key, after=after, limit=2, **op)
                        page = store.query(old, args)
                        self.assertEqual(page, store.query(new, args))
                        if not page["has_more"]:
                            break
                        after = page["next"]
            for f in ("", "modbus", "port:502", "frame:4"):
                self.assertEqual(frames.page(old, {"filter": f}), frames.page(new, {"filter": f}))
            for n in range(1, 8):
                self.assertEqual(
                    store.reverse(old, str(n), 0, 512), store.reverse(new, str(n), 0, 512)
                )
            with patch.object(compact.Reader, "event", side_effect=AssertionError):
                frames.page(new, {})
                store.overview(new)
                self.assertFalse(
                    store.query(new, dict(field="role", op="eq", value="missing"))["rows"]
                )
            with self.assertRaisesRegex(InvalidEvidence, "stale"):
                event_archive.switch(run, self.source, 0, rollback=True)
            event_archive.switch(run, self.source, 1, rollback=True)
            self.assertEqual(old, event_archive.current(run))
        self.assertEqual(proof, event_archive.shadow(run, self.source))

    def test_reopen_checks_skipped_rows_and_summary_before_serving(self):
        for name, change in (
            ("selector", "UPDATE events SET kind='changed' WHERE seq='3'"),
            ("hot", "UPDATE events SET role=NULL WHERE role IS NOT NULL"),
            ("summary", "UPDATE counts SET total=total+1"),
        ):
            with self.subTest(name=name):
                folder = self.generate(name, "compact")
                path = event_archive.current(folder)
                before = {p.name: p.read_bytes() for p in folder.iterdir()}
                event_archive.export(folder, self.source, max_bytes=1 << 20)
                self.assertTrue(store.query(path, {"field": "role"})["rows"])
                self.assertTrue(store.overview(path)["kinds"])
                self.assertEqual(before, {p.name: p.read_bytes() for p in folder.iterdir()})
                with closing(sqlite3.connect(path)) as db, db:
                    self.assertGreater(db.execute(change).rowcount, 0)
                with self.assertRaisesRegex(InvalidEvidence, "mismatch"):
                    store.query(path, {"field": "role"})
                with self.assertRaisesRegex(InvalidEvidence, "mismatch"):
                    store.overview(path)

    @unittest.skipUnless(sys.platform == "linux", "Linux file identity")
    def test_private_image_reuses_one_audit_and_rejects_changed_generation(self):
        folder = self.generate("pinned", "compact")
        path = event_archive.current(folder)
        reader = store.ArchiveReader()
        self.addCleanup(reader.close)
        target = store.ArchiveTarget(path, reader)
        expected = store.overview(path)
        before = {p.name for p in folder.iterdir()}
        with patch.object(
            store.archive_pin, "verify_read", wraps=store.archive_pin.verify_read
        ) as audit:
            with ThreadPoolExecutor(4) as pool:
                self.assertEqual(list(pool.map(store.overview, [target] * 8)), [expected] * 8)
            self.assertTrue(store.query(target, {"field": "role"})["rows"])
            self.assertEqual(store.overview(target), expected)
            self.assertEqual(audit.call_count, 1)
            self.assertEqual(before, {p.name for p in folder.iterdir()})
            wal = path.with_name(path.name + "-wal")
            wal.write_bytes(b"pending")
            with self.assertRaisesRegex(InvalidEvidence, "checkpointed"):
                store.overview(target)
            wal.unlink()
            replacement = folder / "replacement"
            replacement.write_bytes(path.read_bytes())
            replacement.replace(path)
            self.assertEqual(store.overview(target), expected)
            self.assertEqual(audit.call_count, 2)
            old = path.stat()
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE counts SET total=total+1")
            os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))
            with self.assertRaisesRegex(InvalidEvidence, "mismatch"):
                store.overview(target)

    def test_warm_reader_rechecks_job_and_never_caches_oversized_files(self):
        folder = self.generate("limits", "compact")
        reader = store.ArchiveReader()
        self.addCleanup(reader.close)
        target = store.ArchiveTarget(event_archive.current(folder), reader)
        with patch.object(reader, "MAX_BYTES", 1):
            store.overview(target)
            self.assertIsNone(reader.db)
        store.overview(target)
        marker = folder / "state.json"
        job = json.loads(marker.read_bytes())
        marker.write_text(json.dumps(dict(job, events="99999")))
        with self.assertRaisesRegex(InvalidEvidence, "mismatch"):
            store.overview(target)

    def test_original_legacy_job_checks_skipped_rows_and_links_before_answering(self):
        for name, change in (
            ("kind", "UPDATE events SET kind='other' WHERE seq='3'"),
            ("time", "UPDATE packets SET ts_sort=NULL WHERE frame='1'"),
            (
                "endpoint",
                "UPDATE sessions SET source_ip='203.0.113.9' WHERE source_ip!='203.0.113.9'",
            ),
            ("relation", "DELETE FROM relations"),
            ("span", "UPDATE spans SET packet_start=packet_start+1"),
            ("link", "DELETE FROM event_packets WHERE frame='4'"),
        ):
            with self.subTest(name=name):
                folder = self.generate(name)
                status = folder / "state.json"
                old = json.loads(status.read_bytes())
                for key in ("layout", "database_sha256", "committed_log_bytes"):
                    old.pop(key)
                status.write_text(json.dumps(old))
                path = event_archive.current(folder)
                before = {p.name: p.read_bytes() for p in folder.iterdir()}
                self.assertEqual(len(store.query(path, {"kind": "packet.observed"})["rows"]), 7)
                self.assertEqual(store.overview(path)["kinds"]["packet.observed"], 7)
                self.assertEqual(before, {p.name: p.read_bytes() for p in folder.iterdir()})
                with closing(sqlite3.connect(path)) as db, db:
                    self.assertGreater(db.execute(change).rowcount, 0)
                with self.assertRaisesRegex(InvalidEvidence, "mismatch"):
                    store.query(path, {"kind": "packet.observed"})
                with self.assertRaisesRegex(InvalidEvidence, "mismatch"):
                    store.overview(path)

    def test_pre_digest_job_requires_full_verification_against_external_seal(self):
        folder = self.generate("before", "compact")
        state = folder / "state.json"
        job = json.loads(state.read_bytes())
        del job["database_sha256"]
        state.write_text(json.dumps(job))
        path = event_archive.current(folder)
        self.assertTrue(store.query(path)["rows"])
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE events SET kind='hidden' WHERE seq='3'")
            seal = compact.read_seal(db)
            seal["projection_sha256"] = compact.inventory(db)
            db.execute("UPDATE meta SET value=? WHERE key='seal'", (json.dumps(seal),))
        with self.assertRaisesRegex(InvalidEvidence, "pin mismatch"):
            store.overview(path)

    def test_compact_is_self_contained_and_detects_damage(self):
        with patch.object(worker, "BATCH_EVENTS", 2):
            folder = self.generate("v2", "compact")
        self.assertFalse((folder / "events.ndjson").exists())
        path = event_archive.current(folder)
        proof = json.loads((folder / "state.json").read_bytes())["archive"]
        self.assertEqual(proof, event_archive.export(folder, self.source, max_bytes=1 << 20))
        with sqlite3.connect(path) as db:
            self.addCleanup(db.close)
            self.assertFalse(
                db.execute("select 1 from sqlite_master where name='facts'").fetchone()
            )
            for change in (
                "update events set pos=5 where seq='1'",
                "update blocks set first_seq=2 where id=1",
                "update blocks set payload=substr(payload,1,length(payload)-1) where id=2",
                "delete from events where seq='2'",
                "update events set role=NULL where role is not null",
                "update totals set frames=frames+1",
                "delete from seen",
                "update packets set caplen=0",
                "delete from blocks where id=1",
            ):
                db.execute(change)
                with self.assertRaises(InvalidEvidence):
                    compact.verify(db)
                db.rollback()
            self.assertEqual(proof, compact.verify(db))

    def test_checkpoint_busy_leaves_readable_committed_prefix(self):
        target = self.root / "busy"
        target.mkdir()
        calls = 0

        def stop(db):
            nonlocal calls
            calls += 1
            if calls == 3:
                raise WorkerStopped("wal_checkpoint_busy")

        with patch.object(worker, "_checkpoint", stop), patch.object(worker, "BATCH_EVENTS", 3):
            self.assertEqual(
                worker.run(target, self.source, "container", layout="compact", disk_budget=2 << 20),
                1,
            )
        status = json.loads((target / "state.json").read_bytes())
        self.assertEqual(status["stage"], "checkpoint")
        self.assertEqual(status["state"], "failed")
        page = store.query(event_archive.current(target))
        self.assertEqual(str(len(page["rows"])), status["events"])
        self.assertEqual(len(page["rows"]), 4)

    def test_reject_change_after_partial_backfill(self):
        source = self.root / "original.pcap"
        source.write_bytes(capture([frame(100, 2)] * 90))
        run = self.generate("old", mode="container", source=source)
        self.assertEqual(event_archive.backfill(run, source, 4 << 20, batches=1)["state"], "paused")
        source.write_bytes(source.read_bytes()[:-1] + b"X")
        with self.assertRaisesRegex(InvalidEvidence, "dependency"):
            event_archive.backfill(run, source, 4 << 20)
        self.assertEqual(event_archive.current(run), run / "events.sqlite")

    def test_profiles(self):
        profile = self.root / "settings.toml"
        profile.write_text('[providers]\nsessions="sqlite-file"\nevents="compact"')
        self.assertEqual(
            providers.load(profile),
            dict(session_provider="sqlite-file", shared=None, event_layout="compact"),
        )
        for text in ('events="unknown"', 'sessions="unavailable"', 'credentials="no"'):
            profile.write_text("[providers]\n" + text)
            with self.assertRaises(ValueError):
                providers.load(profile)

    def test_replacing_paused_source_does_not_publish_a_second_generation(self):
        path = self.root / "original.pcap"
        path.write_bytes(self.source.read_bytes())
        manager = Manager(self.root, self.root / "workspace", self.bin, disk_budget=384 << 20)
        self.addCleanup(manager.close)
        job = manager.start(path.name, "rust", "ics-full", "progressive", paused=True)["id"]
        for _ in range(300):
            status = manager.status(job)
            if status.get("paused") or status["state"] == "failed":
                break
            time.sleep(0.02)
        self.assertTrue(status.get("paused"), status)
        raw = bytearray(path.read_bytes())
        raw[-1] ^= 1
        path.write_bytes(raw)
        (manager.path(job) / "pause.request").unlink()
        self.assertEqual(manager.children[job].wait(timeout=10), 1)
        status = manager.status(job)
        self.assertEqual(status["state"], "failed")
        self.assertIn("preview_source_changed", status["error"])
        self.assertNotIn("archive", status)
        self.assertEqual(status["events"], "0")

    def test_replay_during_pause_and_after_cancellation(self):
        path = self.root / "single.pcap"
        path.write_bytes(self.source.read_bytes())
        manager = Manager(self.root, self.root / "workspace", self.bin, disk_budget=384 << 20)
        self.addCleanup(manager.close)
        job = manager.start(path.name, "rust", "ics-full", "progressive", paused=True)["id"]
        for _ in range(300):
            status = manager.status(job)
            if status.get("paused") or status["state"] == "failed":
                break
            time.sleep(0.02)
        self.assertTrue(status.get("paused"), status)
        pin = status["preview"]["snapshot"]
        packet = quick.page(manager.path(job), path, pin, frame="1")["rows"][0]
        self.assertEqual(
            bytes.fromhex(packet["hex"]),
            path.read_bytes()[int(packet["source_start"]) :][: packet["bytes"]],
        )
        sessions = quick.page(manager.path(job), path, pin, view="sessions")
        self.assertEqual([r["identity"] for r in sessions["rows"]], [packet["session"]])
        followed = quick.page(manager.path(job), path, pin, session_id=packet["session"])
        self.assertEqual([int(r["frame"]) for r in followed["rows"]], list(range(1, 8)))
        self.assertEqual(quick.page(manager.path(job), path, pin, unassigned=True)["rows"], [])
        for hit in False, True:
            result = quick.decode(manager, job, pin, packet["session"])
            self.assertEqual(result["packets"], 7)
            self.assertEqual(len(result["applications"]), 2)
            self.assertEqual({a["protocol"] for a in result["applications"]}, {"modbus"})
            self.assertEqual(len(result["transactions"]), 1)
            self.assertFalse(result["truncated"])
            self.assertIs(result["cache_hit"], hit)
        manager.cancel(job)
        self.assertEqual(manager.status(job)["state"], "cancelled")
        self.assertEqual(packet, quick.page(manager.path(job), path, pin, frame="1")["rows"][0])
        path.write_bytes(bytes(len(path.read_bytes())))
        with self.assertRaisesRegex(ValueError, "record changed"):
            quick.page(manager.path(job), path, pin, frame="1")
        with self.assertRaisesRegex(ValueError, "capture changed"):
            quick.decode(manager, job, pin, packet["session"])
