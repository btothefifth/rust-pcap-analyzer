"""Check that session receipts describe the statements and reads actually timed."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import bench_session_http, query_backends
from tools.desktop.investigation import session_index, session_services
from tools.desktop.investigation.common import Problem
from tools.desktop.investigation.session_query import Plan


class SessionBenchmarks(unittest.TestCase):
    def test_exact_explain_uses_same_bindings_and_ordinal_filter_as_query(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        session = "a" * 64
        key = bytes.fromhex(session)
        db = Mock()
        db.execute.return_value.fetchall.return_value = [(key, 1), (bytes(32), 2), (key, 3)]
        lookup = query_backends.Lookup(db, root / "sessions.parquet", True)
        cursor = db.cursor.return_value
        cursor.execute.return_value.fetchall.return_value = [("plan",)]
        plan = Plan.parse(dict(snapshot="b" * 64, where=dict(session=session)))
        lookup.run(plan)
        sql, params = cursor.execute.call_args.args
        self.assertIn("file_row_number IN", sql)
        self.assertEqual(params, [[1, 3], session])
        explained = lookup.explain(plan)
        self.assertIn("positions", str(explained["sqlite"]))
        self.assertEqual(explained["duckdb"], [("plan",)])
        self.assertEqual(cursor.execute.call_args.args, ("EXPLAIN ANALYZE " + sql, params))
        broad = Plan.parse(dict(snapshot="b" * 64))
        db.execute.return_value.fetchall.return_value = [("scan",)]
        self.assertEqual(lookup.explain(broad), [("scan",)])
        self.assertNotIn("file_row_number", db.execute.call_args.args[0])

    def test_ordered_bytes_and_requests_exclude_version_and_query(self):
        client = session_services.Loopback(1234)
        reader = session_services.ClickHouse(client)
        row = ("1", "2")
        body = json.dumps(row).encode()
        with (
            patch.object(session_services.Loopback, "send", return_value=(200, {}, body)),
            bench_session_http.measure("clickhouse") as receipt,
        ):
            client.send("GET", "/")
            session_index.verify(reader, [row])
            reader.run(Plan.parse(dict(snapshot="b" * 64)))
            self.assertEqual(receipt["sample"]["ordered_rows"], 1)
            self.assertEqual(receipt["ordered"]["http_requests"], 1)
            self.assertEqual(receipt["ordered"]["received_bytes"], len(body))
            self.assertEqual(receipt["other"]["http_requests"], 2)
            self.assertEqual(receipt["other"]["received_bytes"], 2 * len(body))
            with self.assertRaisesRegex(Problem, "projection_mismatch"):
                session_index.verify(reader, [])
