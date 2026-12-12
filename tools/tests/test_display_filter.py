"""Event field comparisons over a small, local desktop index."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.desktop import store
from tools.evidence.common import canonical


class DisplayFilter(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(root) / "events.sqlite"
        self.db = store.initialize(self.path)
        self.addCleanup(self.db.close)
        self.count = 0

    def add(self, data, protocol="dns"):
        self.count += 1
        seq = str(self.count)
        event = {
            "sequence": seq,
            "kind": "protocol.message",
            "status": "observed",
            "protocol": protocol,
            "data": data,
        }
        self.db.execute(
            "INSERT INTO events VALUES (?,?,?,?,NULL,NULL,?,'','',?)",
            (
                seq,
                seq.zfill(20),
                event["kind"],
                event["status"],
                protocol,
                canonical(event).decode(),
            ),
        )
        return event

    def page(self, **filters):
        self.db.commit()
        return store.query(self.path, filters)

    def test_indexed_predicates_and_case_sensitive_array_path(self):
        first = self.add({"questions": [{"name": "Mail.example"}, {"name": "test"}]})
        self.add(first["data"], protocol="other")
        self.add({"questions": [{"name": "mail.example"}]})
        self.add({"questions": []})
        filters = dict(field="questions.0.name", op="contains", value="Mail.", protocol="dns")
        page = self.page(**filters)
        self.assertEqual(page["rows"], [first])
        self.assertEqual(page["scanned"], 3)
        self.assertEqual(page["next"], "4")
        self.assertFalse(page["has_more"])
        self.assertEqual(self.page(**filters, status="candidate")["scanned"], 0)
        for field in ("questions.-1.name", "questions.name", "questions.0.name.0", "sequence"):
            self.assertEqual(self.page(field=field)["rows"], [])

    def test_presence_includes_null_and_containers_but_comparison_does_not(self):
        present = [self.add({"x": value}) for value in (None, [], {}, False)]
        self.add({})
        self.assertEqual(self.page(field="x")["rows"], present)
        self.assertEqual(self.page(field="x", op="exists")["rows"], present)
        self.assertEqual(self.page(field="x", op="ne", value="true")["rows"], present[-1:])
        self.assertEqual(self.page(field="x", op="eq", value="false")["rows"], present[-1:])
        self.assertEqual(self.page(field="x", op="contains", value="null")["rows"], [])

    def test_scalar_text_is_literal(self):
        rows = [self.add({"fields": {"command": v}}) for v in (10, "10", "010", "%_'")]
        field = "fields.command"
        self.assertEqual(self.page(field=field, op="eq", value="10")["rows"], rows[:2])
        self.assertEqual(self.page(field=field, op="ne", value="10")["rows"], rows[2:])
        self.assertEqual(self.page(field=field, op="contains", value="%_'")["rows"], rows[3:])

    def test_signed_integer_order_is_exact(self):
        lo, hi = -(1 << 127), (1 << 127) - 1
        rows = [self.add({"x": n}) for n in (str(lo), -1, str(hi - 1), str(hi))]
        for other in (str(lo - 1), str(hi + 1), "1.5", "bad", True, None, [], {}):
            self.add({"x": other})
        for op, value, expected in (
            ("lt", hi, rows[:-1]),
            ("le", lo, rows[:1]),
            ("gt", hi - 1, rows[-1:]),
            ("ge", -1, rows[1:]),
        ):
            with self.subTest(op=op):
                self.assertEqual(self.page(field="x", op=op, value=str(value))["rows"], expected)

    def test_path_and_value_limits(self):
        field = "a-b.a_b.2.3.4.5.6.".ljust(128, "x")
        data = "é" * 128
        for key in reversed(field.split(".")):
            data = {key: data}
        event = self.add(data)
        self.assertEqual(self.page(field=field, op="eq", value="é" * 128)["rows"], [event])
        for bad in (
            "",
            "x.",
            ".x",
            "x..y",
            "x[0]",
            "*",
            "á",
            "a.b.c.d.e.f.g.h.i",
            field + "a",
            "x' OR 1=1 --",
            None,
            1,
        ):
            with self.subTest(field=bad), self.assertRaises(ValueError):
                self.page(field=bad)

    def test_invalid_comparisons_fail_even_on_empty_index(self):
        for bad in (
            {"op": "exists"},
            {"value": "x"},
            {"field": "x", "value": "extra"},
            {"field": "x", "op": "eq"},
            {"field": "x", "op": "eq", "value": 1},
            {"field": "x", "op": "eq", "value": "x" * 129},
            {"field": "x", "op": "regex", "value": ".*"},
            {"field": "x", "op": [], "value": "x"},
        ):
            with self.subTest(filters=bad), self.assertRaises(ValueError):
                self.page(**bad)
        for bad in ("", "1.0", "1e2", "12x", str(1 << 127), str(-(1 << 127) - 1)):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                self.page(field="x", op="gt", value=bad)

    def test_empty_page_can_advance_to_a_match(self):
        for _ in range(store.MAX_FIELD_SCAN):
            self.add({})
        last = self.add({"x": 1})
        first = self.page(field="x")
        self.assertEqual(first["rows"], [])
        self.assertEqual(first["scanned"], store.MAX_FIELD_SCAN)
        self.assertEqual(first["next"], str(store.MAX_FIELD_SCAN))
        self.assertTrue(first["has_more"])
        second = self.page(field="x", after=first["next"])
        self.assertEqual(second["rows"], [last])
        self.assertEqual(second["scanned"], 1)
        self.assertFalse(second["has_more"])

    def test_page_limit_keeps_lookahead_and_legacy_response(self):
        miss = self.add({})
        first = self.add({"x": 0})
        last = self.add({"x": 1})
        self.assertEqual(
            self.page(limit=1), {"rows": [miss], "next": "1", "limit": 1, "has_more": True}
        )
        page = self.page(field="x", limit="1")
        self.assertEqual(page["rows"], [first])
        self.assertTrue(page["has_more"])
        self.assertEqual(page["scanned"], 2)
        second = self.page(field="x", limit="1", after=page["next"])
        self.assertEqual(second["rows"], [last])
        self.assertFalse(second["has_more"])
        end = self.page(field="x", after=second["next"])
        self.assertEqual(end["next"], "3")
        self.assertEqual(end["scanned"], 0)

    def test_byte_budget_resumes_or_fails_if_no_candidate_can_fit(self):
        first = self.add({"x": "é"})
        last = self.add({"x": "é"})
        size = len(canonical(first))
        with patch.object(store, "MAX_FIELD_BYTES", size):
            page = self.page(field="x")
            self.assertEqual(page["rows"], [first])
            self.assertTrue(page["has_more"])
            self.assertEqual(self.page(field="x", after=page["next"])["rows"], [last])
        with patch.object(store, "MAX_FIELD_BYTES", size - 1), self.assertRaises(ValueError):
            self.page(field="x")

    def test_overview_uses_one_snapshot_even_when_worker_appends(self):
        self.add({"id": "7"})
        self.db.commit()
        connect = store.connect
        fired = False

        def reader(path):
            db = connect(path)

            def writing(sql):
                nonlocal fired
                if not fired and "GROUP BY status" in sql:
                    fired = True
                    self.add({"id": "9"})
                    self.db.commit()

            db.set_trace_callback(writing)
            return db

        with patch.object(store, "connect", side_effect=reader):
            result = store.overview(self.path)
        self.assertTrue(fired)
        self.assertEqual(result["protocols"]["dns"], 1)
        self.assertEqual(result["protocol_statistics"]["rows"][0]["messages"], 1)
        self.assertEqual(store.overview(self.path)["protocols"]["dns"], 2)

    def test_overview_retains_statistics_if_full_totals_hit_the_vm_cap(self):
        self.add({"id": "7"})
        self.db.commit()
        connect = store.connect

        def reader(path):
            db = connect(path)

            def budget(sql):
                if "GROUP BY kind" in sql:
                    db.set_progress_handler(lambda: 1, 1)

            db.set_trace_callback(budget)
            return db

        with patch.object(store, "connect", side_effect=reader):
            result = store.overview(self.path)
        self.assertFalse(result["totals_available"])
        self.assertEqual(result["states"], {})
        self.assertEqual(result["protocol_statistics"]["rows"][0]["messages"], 1)
