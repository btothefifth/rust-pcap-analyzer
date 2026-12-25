"""An explicit publication is the only way to create a persistent session view."""

import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import session_reference
from tools.desktop import providers
from tools.desktop.investigation import session_index, session_services
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.desktop.investigation.session_query import Plan
from tools.desktop.workspace import Workspace
from tools.tests import ROOT
from tools.tests.native import binary


class Publication(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.src = self.base / "source"
        shutil.copytree(ROOT / "fixtures/rotated/modbus", self.src)
        self.ws = self.workspace("sqlite")
        self.ws.call("init", {})
        self.ws.call("import", dict(path="chain.json"))
        self.pin = self.ws.call("refresh", {})["snapshot"]
        self.request = {"snapshot": self.pin}
        self.reader = self.workspace("sqlite-file")
        self.path = session_index.directory(self.reader, self.pin)

    def workspace(self, provider):
        ws = Workspace(
            self.base / "ws",
            self.src,
            binary().parent,
            session_provider=provider,
            max_bytes=512 << 20,
        )

        def close():
            if ws.session_index:
                ws.session_index.close()

        self.addCleanup(close)
        return ws

    def publish(self):
        return self.reader.call("publish-sessions", self.request)

    def test_publish_read_reopen_and_decline_changed_seal(self):
        with self.assertRaisesRegex(Problem, "projection_unavailable"):
            self.reader.call("search-sessions", self.request)
        self.assertFalse(self.path.parent.exists())
        stored = self.publish()
        self.assertEqual(stored, self.publish())
        self.assertEqual(stored["identity"]["coverage"]["sessions"], 5)
        _, inputs = self.ws.repo.open_snapshot(self.ws.repo.load(), self.pin)
        reference = *session_reference.native_rows(inputs), session_reference.records(inputs)
        for options in (
            dict(group_by="tcp_closed"),
            dict(sort=dict(field="tcp_closed", direction="desc")),
            dict(where={"not": {"tcp_closed": False}}),
            dict(where={"or": [{}, {"transport": "udp"}]}),
        ):
            spec = dict(self.request, limit=1, **options)
            cursor = None
            for expected in session_reference.pages(spec, *reference):
                req = dict(spec, cursor=cursor) if cursor else spec
                self.assertEqual(expected, self.ws.call("search-sessions", req))
                self.assertEqual(expected, self.reader.call("search-sessions", req))
                cursor = expected["next_cursor"]
        self.assertEqual(
            {p.name for p in self.path.iterdir()}, {"manifest.json", "sessions.sqlite"}
        )
        marker = self.path / "manifest.json"
        marker.write_bytes(canonical(dict(stored, generation="f" * 64)))
        for ws in (self.reader, self.workspace("sqlite-file")):
            with self.assertRaisesRegex(Problem, "projection_mismatch"):
                ws.call("search-sessions", self.request)

    @unittest.skipUnless(sys.platform == "linux", "Linux file identity")
    def test_warm_reader_checks_marker_and_file_before_reusing_private_image(self):
        self.publish()
        db = self.path / "sessions.sqlite"
        with patch.object(session_index, "file_hash", wraps=session_index.file_hash) as audit:
            expected = self.reader.call("search-sessions", self.request)
            self.assertEqual(expected, self.reader.call("search-sessions", self.request))
            self.assertEqual(audit.call_count, 1)
            old = db.stat()
            with closing(sqlite3.connect(db)) as view, view:
                view.execute("DELETE FROM sessions WHERE transport='udp'")
            os.utime(db, ns=(old.st_atime_ns, old.st_mtime_ns))
            with self.assertRaisesRegex(Problem, "projection_mismatch"):
                self.reader.call("search-sessions", dict(self.request, where=dict(transport="tcp")))
            self.assertEqual(audit.call_count, 2)

    def test_a_missing_unrequested_row_is_detected_even_if_file_digest_matches(self):
        stored = self.publish()
        db = self.path / "sessions.sqlite"
        with closing(sqlite3.connect(db)) as view:
            view.execute("DELETE FROM sessions WHERE transport='udp'")
            view.commit()
        stored["file"]["sha256"] = hashlib.sha256(db.read_bytes()).hexdigest()
        stored["file"]["size"] = db.stat().st_size
        (self.path / "manifest.json").write_bytes(canonical(stored))
        with self.assertRaisesRegex(Problem, "projection_mismatch"):
            self.reader.call("search-sessions", dict(self.request, where=dict(transport="tcp")))
        with self.assertRaisesRegex(Problem, "projection_mismatch"):
            self.publish()
        self.assertEqual(len(self.ws.call("search-sessions", self.request)["rows"]), 5)

    def test_failure_before_and_after_publication(self):
        with (
            patch.object(session_index, "_validate", side_effect=OSError),
            self.assertRaisesRegex(Problem, "workspace_io"),
        ):
            self.publish()
        self.assertFalse(self.path.exists())
        self.assertFalse(list(self.path.parent.iterdir()))
        with (
            patch.object(session_index, "sync", side_effect=OSError),
            self.assertRaisesRegex(Problem, "workspace_io"),
        ):
            self.publish()
        first = json.loads((self.path / "manifest.json").read_bytes())
        self.assertEqual(self.publish(), first)
        self.assertEqual(
            self.reader.call("search-sessions", self.request),
            self.ws.call("search-sessions", self.request),
        )

    def test_cancellation_and_space_refusal_have_no_publication(self):
        with patch.object(
            session_index, "seal", side_effect=lambda *_: self.reader.native.flag.set()
        ):
            with self.assertRaisesRegex(Problem, "import_cancelled"):
                self.publish()
        self.reader.limit = 8 << 20
        with self.assertRaisesRegex(Problem, "workspace_disk_budget"):
            self.publish()
        self.assertFalse(self.path.exists())


class Contracts(unittest.TestCase):
    def test_profiles_are_explicit_and_missing_capability_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "profile.toml"
            p.write_text('[providers]\nsessions = "sqlite-file"\n')
            self.assertEqual(providers.load(p)["session_provider"], "sqlite-file")
            for raw in (
                'sessions = "automatic"',
                'sessions = ["sqlite"]',
                'endpoint = "http://localhost"',
            ):
                p.write_text("[providers]\n" + raw)
                with self.assertRaises(Problem):
                    providers.load(p)
            p.write_text('[providers]\nsessions = "duckdb"')
            with (
                patch.dict("sys.modules", duckdb=None),
                self.assertRaisesRegex(Problem, "provider_unavailable"),
            ):
                providers.load(p)
        with self.assertRaisesRegex(Problem, "provider_capability"):
            session_index.verify(Mock(spec=["run"]), [])

    def test_pinned_search_renews_and_discards_failed_audits(self):
        client = Mock()
        point = session_services.PointInTime(12345)
        shards = dict(total=1, successful=1, failed=0)
        client.json.side_effect = [
            (200, dict(_shards=shards, pit_id="first")),
            (200, dict(_shards=shards, timed_out=False, pit_id="first")),
            (200, dict(_shards=shards, pit_id="second")),
            (200, dict(_shards=shards, pit_id="third")),
            (200, dict(_shards=shards, timed_out=False, pit_id="different")),
        ]
        reader = session_services.OpenSearch(client)
        with patch.object(session_services, "Loopback") as cleanup:
            with point.bind(reader) as fresh:
                self.assertTrue(fresh)
                reader.search({})
            method, path, body = client.json.call_args.args
            self.assertEqual(method, "POST")
            self.assertTrue(path.startswith("/_search?"))
            self.assertEqual(body["pit"]["id"], "first")
            with point.bind(reader) as fresh:
                self.assertFalse(fresh)
            point.renew_at = 0
            with (
                self.assertRaisesRegex(Problem, "projection_mismatch"),
                point.bind(reader) as fresh,
            ):
                self.assertTrue(fresh)
                raise Problem("projection_mismatch", "sessions", "rebuild")
            with self.assertRaisesRegex(Problem, "incomplete_search"), point.bind(reader) as fresh:
                self.assertTrue(fresh)
                reader.search({})
            self.assertIsNone(point.token)
            self.assertEqual(cleanup.return_value.json.call_count, 3)

    def test_bulk_failures_and_partial_results_fail_closed(self):
        row = tuple(
            [
                "a" * 64,
                "b" * 64,
                "c" * 64,
                "udp",
                "192.0.2.1",
                "00001",
                "192.0.2.1",
                "00002",
                "0",
                "0",
                None,
                None,
                None,
            ]
        )
        client = Mock()
        adapter = session_services.OpenSearch(client)
        client.json.side_effect = [
            (200, dict(acknowledged=True)),
            (200, dict(errors=False, items=[dict(create=dict(status=409, _id=digest(row[:2])))])),
        ]
        with self.assertRaisesRegex(Problem, "bulk_failure"):
            adapter.load([row])
        self.assertEqual(client.json.call_count, 2)
        client.json.side_effect = None
        client.json.return_value = (
            200,
            dict(timed_out=False, _shards=dict(total=1, successful=0, failed=1)),
        )
        with self.assertRaisesRegex(Problem, "incomplete_search"):
            adapter.run(Plan.parse(dict(snapshot="d" * 64)))

    def test_null_bucket_crosses_internal_composite_page(self):
        client = Mock()

        def answer(*args):
            groups = args[2]["aggs"]["counts"]["composite"]
            start = groups.get("after", {"value": -1})["value"] + 1
            selected = list(range(start, min(start + groups["size"], 1060)))
            buckets = [dict(key=dict(value=str(i).zfill(5)), doc_count=1) for i in selected]
            if selected[-1] == 1059:
                buckets.append(dict(key=dict(value=None), doc_count=2))
            return 200, dict(
                timed_out=False,
                _shards=dict(total=1, successful=1, failed=0),
                aggregations=dict(counts=dict(buckets=buckets, after_key=dict(value=selected[-1]))),
            )

        client.json.side_effect = answer
        adapter = session_services.OpenSearch(client)
        from dataclasses import replace

        plan = Plan.parse(dict(snapshot="c" * 64, group_by="first_ns"))
        for offset in (1000, 1024, 1030):
            data = adapter.run(replace(plan, offset=offset))
            self.assertEqual(len(data), 1061 - offset)
            self.assertEqual(data[-1], (None, 2))
