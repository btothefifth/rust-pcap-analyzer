"""The profile A search index is disposable, snapshot-bound and all-or-nothing."""

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import (
    job_key,
    predicate,
    snapshots,
    transaction_rows,
    transaction_store,
)
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.desktop.investigation.transaction_store import Store
from tools.schemas import validate

HERE = Path(__file__).resolve()
SCHEMA = HERE.parents[2] / "docs/schemas/transaction-projection-manifest.v1.schema.json"
GOLDEN = HERE.parent / "fixtures/schema_samples/transaction-projection-manifest.v1.json"
OPTIONS = dict.fromkeys(job_key.FLAGS, False)


def dataset(epoch="one", revision="1"):
    point = dict(capture_point="local", epoch=digest(epoch))
    receipt = digest([epoch, revision])
    projection = dict(
        schema="pcap-evidence.projection-manifest.v1",
        **point,
        revision=revision,
        cursor_sequence="1",
        members=[dict(member=1, status="committed", receipt_sha256=receipt)],
    )
    header = dict(**point, sha256=digest(point))
    return dict(
        entry=snapshots.chain_entry(header, projection),
        projection=projection,
        runs={"1": "run"},
        dependencies={"run/member.json": receipt},
    )


def snapshot(*datasets, profile="base", version="1", engine="first", builder="v1"):
    analysis = snapshots.analysis(
        {name: digest([name, engine]) for name in job_key.ROLES},
        digest(profile),
        [dict(id="example", version=version, sha256=digest(version))],
    )
    spec = dict(schema_version=1, builder_sha256=digest(builder))
    return snapshots.build([d["entry"] for d in datasets], analysis, derived=dict(transaction=spec))


def items(view, data, session="first", *, empty=False, options=OPTIONS):
    job = job_key.envelope(view, data, digest(session), **options)
    entry = data["entry"]
    rows = []
    maps = []
    exchanges = []
    if not empty:
        exchanges.append(
            dict(
                schema=transaction_rows.EXCHANGE,
                id=digest([job["key"], "exchange"]),
                session=digest(session),
                analysis_key=job["key"],
                source_function=16,
                outcome="answered",
                epoch=entry["epoch"],
                revision=entry["revision"],
                capture_point=entry["capture_point"],
            )
        )
        for n in range(2):
            row = dict(
                schema=transaction_store.ROW_SCHEMA,
                id=digest([job["key"], n]),
                session=digest(session),
                analysis_key=job["key"],
                operation="write",
                value=2600 + n,
                address=100 + n,
                epoch=entry["epoch"],
                revision=entry["revision"],
                capture_point=entry["capture_point"],
            )
            rows.append(row)
            maps.append(
                dict(
                    row_id=row["id"],
                    version=view["analysis"]["maps"][0]["version"],
                    value=f"{row['value']}/13",
                )
            )
    undecoded = ["missing_capture_bytes"] if empty else []
    coverage = predicate.coverage(job, "projected", epoch=entry["epoch"], undecoded=undecoded)
    return job, data, dict(rows=rows, exchanges=exchanges, maps=maps, undecoded=undecoded), coverage


def example(root, reverse=False):
    one, two = dataset(), dataset("two")
    view = snapshot(one, two)
    store = Store(root, view, OPTIONS)
    sessions = [items(view, one), items(view, one, "other", empty=True), items(view, two)]
    with store.batch() as tx:
        for session in reversed(sessions) if reverse else sessions:
            tx.put(*session)
        return tx.manifest()


def crash(root, stage):
    """Terminate before the next SQLite statement, bypassing context cleanup."""
    data = dataset()
    view = snapshot(data)
    store = Store(root, view, OPTIONS)

    def stop(sql):
        if sql.startswith(stage):
            os._exit(43)

    with store.batch() as tx:
        tx.db.set_trace_callback(stop)
        tx.put(*items(view, data, "second"))
    if stage == "published":
        os._exit(43)


class TransactionStore(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data = dataset()
        self.view = snapshot(self.data)
        self.store = Store(self.root, self.view, OPTIONS)
        self.first = items(self.view, self.data)
        self.second = items(self.view, self.data, "second")

    def test_schema_and_rebuild_ignore_publish_order(self):
        manifest = example(self.root)
        validate(manifest, json.loads(SCHEMA.read_bytes()))
        self.assertEqual(canonical(manifest) + b"\n", GOLDEN.read_bytes())
        self.store.path.unlink()
        self.assertEqual(digest(example(self.root, reverse=True)), digest(manifest))
        self.assertEqual(len(manifest["inputs"]), 2)
        self.assertEqual(sum(len(i["results"]) for i in manifest["inputs"]), 3)

    def test_rows_maps_and_coverage_commit_together_and_are_query_neutral(self):
        with self.store.batch() as tx:
            empty = tx.manifest()
            self.assertIsNone(tx.get(self.first[0]["key"]))
            self.first[3].update(matched=1, unknown_predicate=1, time_unknown=True)
            tx.put(*self.first)
            staged = tx.manifest()
            self.assertNotEqual(digest(empty), digest(staged))
        with self.store.batch() as tx:
            self.assertEqual(tx.get(self.first[0]["key"]), self.first[2])
            tx.put(*items(self.view, self.data))
            self.assertEqual(tx.manifest(), staged)
            self.assertEqual(
                tx.db.execute("SELECT value FROM wire ORDER BY position").fetchall(),
                [(2600,), (2601,)],
            )
            self.assertEqual(tx.db.execute("SELECT count(*) FROM interpretations").fetchone(), (2,))
            raw = tx.db.execute("SELECT document FROM coverage").fetchone()[0]
            self.assertEqual(json.loads(raw), items(self.view, self.data)[3])
            missing = items(self.view, self.data, "gap", empty=True)
            tx.put(*missing)
            self.assertEqual(tx.get(missing[0]["key"]), missing[2])
            self.assertNotEqual(tx.manifest(), staged)

    def test_cancellation_rolls_back_every_staged_session(self):
        with self.assertRaisesRegex(Problem, "cancelled"), self.store.batch() as tx:
            tx.put(*self.first)
            tx.put(*self.second)
            raise Problem("cancelled", "query", "retry")
        with self.store.batch() as tx:
            self.assertIsNone(tx.get(self.first[0]["key"]))
            self.assertIsNone(tx.get(self.second[0]["key"]))
            self.assertEqual(tx.manifest()["inputs"][0]["results"], [])

    def test_caught_bad_session_cannot_leave_partial_rows(self):
        with self.store.batch() as tx:
            tx.put(*self.first)
            self.second[2]["rows"][1]["value"] = 65536
            with self.assertRaisesRegex(Problem, "invalid_projection"):
                tx.put(*self.second)
        with self.store.batch() as tx:
            self.assertEqual(tx.get(self.first[0]["key"]), self.first[2])
            self.assertIsNone(tx.get(self.second[0]["key"]))

    def test_incompatible_snapshots_are_stale_without_overwriting_history(self):
        with self.store.batch() as tx:
            tx.put(*self.first)
            old = tx.manifest()
        cases = [
            (self.data, dict(profile="next")),
            (self.data, dict(version="2")),
            (self.data, dict(engine="new")),
            (self.data, dict(builder="v2")),
            (dataset(revision="2"), {}),
        ]
        for data, changes in cases:
            with self.subTest(changes=changes):
                view = snapshot(data, **changes)
                new = items(view, data)
                with Store(self.root, view, OPTIONS).batch() as tx:
                    self.assertIsNone(tx.get(self.first[0]["key"]))
                    self.assertTrue(tx.stale(data, digest("first"), new[0]["key"]))
                    tx.put(*new)
                    self.assertFalse(tx.stale(data, digest("first"), new[0]["key"]))
        with self.store.batch() as tx:
            self.assertEqual(tx.manifest(), old)
            self.assertEqual(tx.get(self.first[0]["key"]), self.first[2])
        other = dataset("different epoch")
        view = snapshot(other)
        with Store(self.root, view, OPTIONS).batch() as tx:
            self.assertFalse(tx.stale(other, digest("first"), items(view, other)[0]["key"]))

    def test_superseded_views_are_reclaimed_and_can_be_rebuilt(self):
        with patch.object(transaction_store, "MAX_VIEWS", 2):
            for i in range(4):
                view = snapshot(self.data, profile=str(i))
                store = Store(self.root, view, OPTIONS)
                with store.batch() as tx:
                    tx.put(*items(view, self.data))
            with closing(sqlite3.connect(store.path)) as db:
                for table in ("manifests", "coverage", "wire", "exchanges", "interpretations"):
                    self.assertEqual(
                        db.execute(f"SELECT count(DISTINCT view_id) FROM {table}").fetchone()[0], 2
                    )
                self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            view = snapshot(self.data, profile="0")
            original = items(view, self.data)
            with Store(self.root, view, OPTIONS).batch() as tx:
                self.assertIsNone(tx.get(original[0]["key"]))
                tx.put(*original)
                self.assertEqual(tx.get(original[0]["key"]), original[2])

    def test_reading_an_empty_view_does_not_evict_an_index_at_capacity(self):
        with patch.object(transaction_store, "MAX_VIEWS", 1):
            with self.store.batch() as tx:
                tx.put(*self.first)
            view = snapshot(self.data, profile="other")
            with Store(self.root, view, OPTIONS).batch() as tx:
                self.assertIsNone(tx.get(items(view, self.data)[0]["key"]))
            with self.store.batch() as tx:
                self.assertEqual(tx.get(self.first[0]["key"]), self.first[2])

    def test_full_index_reclaims_superseded_views_and_preserves_the_current_one(self):
        with self.store.batch() as tx:
            tx.put(*self.first)
        other = snapshot(self.data, profile="other")
        with Store(self.root, other, OPTIONS).batch() as tx:
            tx.put(*items(other, self.data))
        self.second[2]["rows"][0]["extra"] = "x" * (256 << 10)
        with patch.object(transaction_store, "MAX_BYTES", 192 << 10):
            for action in ("retry", "reduce_input"):
                with self.assertRaises(Problem) as failure, self.store.batch() as tx:
                    tx.put(*self.second)
                self.assertEqual(failure.exception.code, "view_limit")
                self.assertEqual(failure.exception.action, action)
                with self.store.batch() as tx:
                    self.assertEqual(tx.get(self.first[0]["key"]), self.first[2])
                    self.assertIsNone(tx.get(self.second[0]["key"]))

    def test_wrong_job_or_coverage_does_not_bind_to_the_view(self):
        options = dict(OPTIONS, include_ambiguous=True)
        with Store(self.root, self.view, options).batch() as tx:
            with self.assertRaisesRegex(Problem, "invalid_projection"):
                tx.put(*self.first)
            other = items(self.view, self.data, options=options)
            other[3]["receipts"] = []
            with self.assertRaisesRegex(Problem, "invalid_projection"):
                tx.put(*other)
            self.assertEqual(tx.manifest()["inputs"][0]["results"], [])

    def test_tampering_is_not_a_cache_miss(self):
        for mutation in (
            "UPDATE wire SET value=value+1",
            "UPDATE wire SET document=x'7b7d'",
            "DELETE FROM wire WHERE position=1",
            "DELETE FROM interpretations",
            "DELETE FROM exchanges",
            "UPDATE exchanges SET outcome='rejected'",
            "UPDATE coverage SET document=x'7b7d'",
            "DELETE FROM coverage",
            "DELETE FROM manifests",
        ):
            with self.subTest(mutation=mutation):
                with self.store.batch() as tx:
                    tx.put(*self.first)
                with closing(sqlite3.connect(self.store.path)) as db, db:
                    db.execute(mutation)
                with (
                    self.assertRaisesRegex(Problem, "invalid_projection"),
                    self.store.batch() as tx,
                ):
                    tx.get(self.first[0]["key"])
                self.store.path.unlink()

    def test_content_digest_refuses_coherently_edited_wire_and_document(self):
        with self.store.batch() as tx:
            tx.put(*self.first)
        altered = dict(self.first[2]["rows"][0], value=11)
        with closing(sqlite3.connect(self.store.path)) as db, db:
            db.execute(
                "UPDATE wire SET document=?,value=11 WHERE position=0", (canonical(altered),)
            )
        with self.assertRaisesRegex(Problem, "invalid_projection"), self.store.batch() as tx:
            tx.get(self.first[0]["key"])

    def test_session_budget_no_partial_manifest(self):
        with patch.object(transaction_store, "MAX_SESSIONS", 1):
            with self.assertRaisesRegex(Problem, "view_limit"), self.store.batch() as tx:
                tx.put(*self.first)
                self.assertEqual(len(tx.manifest()["inputs"][0]["results"]), 1)
                tx.put(*self.second)
        with self.store.batch() as tx:
            self.assertEqual(tx.manifest()["inputs"][0]["results"], [])

    def test_abrupt_exit_at_each_publication_step(self):
        with self.store.batch() as tx:
            tx.put(*self.first)
        for stage in (
            "INSERT INTO wire",
            "INSERT INTO interpretations",
            "INSERT OR REPLACE INTO manifests",
            "COMMIT",
            "published",
        ):
            with self.subTest(stage=stage):
                done = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-m",
                        "tools.tests.test_transaction_store",
                        str(self.root),
                        stage,
                    ],
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(done.returncode, 43, done.stderr)
                with self.store.batch() as tx:
                    self.assertEqual(tx.get(self.first[0]["key"]), self.first[2])
                    result = tx.get(self.second[0]["key"])
                    self.assertEqual(result, self.second[2] if stage == "published" else None)


if __name__ == "__main__":
    crash(Path(sys.argv[1]), sys.argv[2])
