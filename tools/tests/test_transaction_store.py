"""The profile A search index is disposable, snapshot-bound and all-or-nothing."""

import hashlib
import json
import os
import random
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zlib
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


def dataset(epoch="one", revision="1", file=None):
    point = dict(capture_point="local", epoch=digest(epoch))
    receipt = digest([epoch, file or revision])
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
    spec = dict(schema_version=2, builder_sha256=digest(builder))
    return snapshots.build([d["entry"] for d in datasets], analysis, derived=dict(transaction=spec))


def items(view, data, session="first", *, empty=False, part=None, options=OPTIONS):
    job = job_key.envelope(view, data, digest(session), part=part, members=(1, 1), **options)
    entry = data["entry"]
    rows = []
    maps = []
    exchanges = []
    points = []
    if not empty:
        points.append(
            dict(
                schema=transaction_store.POINT,
                id=digest([job["key"], "point"]),
                session=digest(session),
                analysis_key=job["key"],
                value="1.5",
                epoch=entry["epoch"],
                revision=entry["revision"],
                capture_point=entry["capture_point"],
            )
        )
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
    coverage = predicate.coverage(job, "projected", entry=entry, undecoded=undecoded)
    gaps = [dict(reason=reason, start_ns=None, end_ns=None) for reason in undecoded]
    unread = [*undecoded, "asdu_type_not_implemented"]
    projection = dict(rows=rows, exchanges=exchanges, replied=[], maps=maps, gaps=gaps)
    projection |= dict(undecoded=undecoded, points=points, unread=unread)
    return job, data, projection, coverage, digest([job["key"], "result"])


def held(tx, session):
    """The projection a batch has for the job of `items`, checked against its result."""
    found = tx.get(session[0], session[1])
    if found is None:
        return None
    projection, result = found
    assert result == session[4]
    return projection


def example(root, reverse=False):
    one, two = dataset(), dataset("two")
    view = snapshot(one, two)
    store = Store(root, view, OPTIONS)
    part = dict(first="1", last="4096")
    sessions = [
        items(view, one),
        items(view, one, "other", empty=True),
        items(view, one, "long", part=part),
        items(view, two),
    ]
    with store.batch() as tx:
        for session in reversed(sessions) if reverse else sessions:
            tx.put(*session)
        return tx.manifest()


def large(session):
    """More than SQLite keeps in memory, so it writes to the file before the commit."""
    session[2]["rows"][0]["extra"] = random.Random(1).randbytes(4 << 20).hex()
    return session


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
        tx.put(*large(items(view, data, "second")))
    if stage == "published":
        os._exit(43)


def killed(root, stage):
    command = [sys.executable, "-B", "-m", "tools.tests.test_transaction_store", str(root), stage]
    return subprocess.run(command, capture_output=True, timeout=10, check=False)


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
        self.assertEqual(sum(len(i["results"]) for i in manifest["inputs"]), 4)

    def test_rows_maps_and_coverage_commit_together_and_are_query_neutral(self):
        with self.store.batch() as tx:
            empty = tx.manifest()
            self.assertIsNone(held(tx, self.first))
            self.first[3].update(matched=1, unknown_predicate=1, time_unknown=True)
            tx.put(*self.first)
            staged = tx.manifest()
            self.assertNotEqual(digest(empty), digest(staged))
        with self.store.batch() as tx:
            self.assertEqual(held(tx, self.first), self.first[2])
            tx.put(*items(self.view, self.data))
            self.assertEqual(tx.manifest(), staged)
            # What one query counted is not part of the stored projection.
            document = json.loads(
                zlib.decompress(tx.db.execute("SELECT document FROM projections").fetchone()[0])
            )
            coverage = items(self.view, self.data)[3]
            self.assertEqual(coverage.pop("revision"), "1")
            self.assertEqual(document["coverage"], coverage)
            missing = items(self.view, self.data, "gap", empty=True)
            tx.put(*missing)
            self.assertEqual(held(tx, missing), missing[2])
            self.assertNotEqual(tx.manifest(), staged)

    def test_cancellation_rolls_back_every_staged_session(self):
        with self.assertRaisesRegex(Problem, "cancelled"), self.store.batch() as tx:
            tx.put(*self.first)
            tx.put(*self.second)
            raise Problem("cancelled", "query", "retry")
        with self.store.batch() as tx:
            self.assertIsNone(held(tx, self.first))
            self.assertIsNone(held(tx, self.second))
            self.assertEqual(tx.manifest()["inputs"][0]["results"], [])

    def test_caught_bad_session_cannot_leave_partial_rows(self):
        with self.store.batch() as tx:
            tx.put(*self.first)
            self.second[2]["rows"][1]["value"] = 65536
            with self.assertRaisesRegex(Problem, "invalid_projection"):
                tx.put(*self.second)
        with self.store.batch() as tx:
            self.assertEqual(held(tx, self.first), self.first[2])
            self.assertIsNone(held(tx, self.second))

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
                    self.assertIsNone(held(tx, new))
                    self.assertTrue(tx.stale(data, new[0]))
                    tx.put(*new)
                    self.assertFalse(tx.stale(data, new[0]))
        with self.store.batch() as tx:
            self.assertEqual(tx.manifest(), old)
            self.assertEqual(held(tx, self.first), self.first[2])
        other = dataset("different epoch")
        view = snapshot(other)
        with Store(self.root, view, OPTIONS).batch() as tx:
            self.assertFalse(tx.stale(other, items(view, other)[0]))

    def test_superseded_views_are_reclaimed_and_can_be_rebuilt(self):
        with patch.object(transaction_store, "MAX_VIEWS", 2):
            for i in range(4):
                view = snapshot(self.data, profile=str(i))
                store = Store(self.root, view, OPTIONS)
                with store.batch() as tx:
                    tx.put(*items(view, self.data))
            with closing(sqlite3.connect(store.path)) as db:
                for table in ("manifests", "coverage", "projections"):
                    self.assertEqual(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 2)
                self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            view = snapshot(self.data, profile="0")
            original = items(view, self.data)
            with Store(self.root, view, OPTIONS).batch() as tx:
                self.assertIsNone(held(tx, original))
                tx.put(*original)
                self.assertEqual(held(tx, original), original[2])

    def test_views_that_only_reuse_projections_are_superseded_too(self):
        with self.store.batch() as tx:
            tx.put(*self.first)
        with patch.object(transaction_store, "MAX_VIEWS", 2):
            for n in range(4):
                with Store(self.root, snapshot(self.data, dataset(str(n))), OPTIONS).batch() as tx:
                    self.assertEqual(held(tx, self.first), self.first[2])
        with closing(sqlite3.connect(self.store.path)) as db:
            for table, count in (("manifests", 2), ("coverage", 2), ("projections", 1)):
                self.assertEqual(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0], count)

    def test_a_new_view_takes_over_what_a_half_full_index_holds(self):
        noise = random.Random(1)
        for session in (self.first, self.second):
            session[2]["rows"][0]["extra"] = noise.randbytes(60 << 10).hex()
        with patch.object(transaction_store, "MAX_BYTES", 256 << 10):
            with self.store.batch() as tx:
                tx.put(*self.first)
                tx.put(*self.second)
            view = snapshot(self.data, dataset("two"))
            with Store(self.root, view, OPTIONS).batch() as tx:
                tx.put(*items(view, self.data, "third"))
                self.assertEqual(held(tx, self.first), self.first[2])
                self.assertEqual(held(tx, self.second), self.second[2])

    def test_views_over_the_same_captures_share_a_projection(self):
        """Another input or register map leaves the replay key of a session as it was."""
        with self.store.batch() as tx:
            tx.put(*self.first)
        view = snapshot(self.data, dataset("two"))
        store = Store(self.root, view, OPTIONS)
        self.assertEqual(items(view, self.data)[0]["key"], self.first[0]["key"])
        with store.reader() as tx:
            self.assertEqual(held(tx, self.first), self.first[2])
        with store.batch() as tx:
            self.assertEqual(tx.manifest()["inputs"][0]["results"], [])
            self.assertEqual(held(tx, self.first), self.first[2])
        with store.batch() as tx:
            self.assertEqual(
                [r["key"] for i in tx.manifest()["inputs"] for r in i["results"]],
                [self.first[0]["key"]],
            )
        with closing(sqlite3.connect(store.path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM projections").fetchone(), (1,))
            self.assertEqual(db.execute("SELECT count(*) FROM coverage").fetchone(), (2,))

    def test_a_later_version_of_the_rotation_shares_a_projection(self):
        """A repair changes the version, not the files that a finished session needs."""
        with self.store.batch() as tx:
            tx.put(*self.first)
        later = dataset(revision="2", file="1")
        view = snapshot(later)
        new = items(view, later)
        self.assertEqual(new[0]["key"], self.first[0]["key"])
        with Store(self.root, view, OPTIONS).batch() as tx:
            self.assertFalse(tx.stale(later, new[0]))
            found = held(tx, new)
            self.assertEqual(found, new[2])
            self.assertEqual({row["revision"] for row in found["rows"]}, {"2"})
            tx.put(*new)
        with self.store.batch() as tx:
            self.assertEqual(held(tx, self.first), self.first[2])

    def test_a_reader_writes_nothing(self):
        with self.store.reader() as tx:
            self.assertIsNone(tx)
        self.assertFalse(self.store.path.exists())
        with self.store.batch() as tx:
            tx.put(*self.first)
        before = self.store.path.read_bytes()
        with self.store.reader() as tx:
            self.assertEqual(held(tx, self.first), self.first[2])
            self.assertIsNone(held(tx, self.second))
        self.assertEqual(self.store.path.read_bytes(), before)

    def test_a_stopped_first_search_leaves_no_projections(self):
        with self.assertRaisesRegex(Problem, "cancelled"), self.store.batch() as tx:
            tx.put(*self.first)
            raise Problem("cancelled", "query", "retry")
        self.assertTrue(self.store.path.exists())
        with self.store.reader() as tx:
            self.assertIsNone(tx)
        self.store.path.unlink()
        self.assertEqual(killed(self.root, "COMMIT").returncode, 43)
        self.assertTrue(self.store.path.stat().st_size)
        with self.store.reader() as tx:
            self.assertIsNone(tx)

    def test_a_result_with_other_bytes_does_not_replace_a_projection(self):
        with self.store.batch() as tx:
            tx.put(*self.first)
            with self.assertRaisesRegex(Problem, "invalid_projection"):
                tx.put(*self.first[:4], digest("another result"))
            self.assertEqual(held(tx, self.first), self.first[2])

    def test_the_parts_of_a_session_are_separate(self):
        parts = [dict(first="1", last="9"), dict(first="10", last="18")]
        one, two = (items(self.view, self.data, part=part) for part in parts)
        with self.store.batch() as tx:
            tx.put(*one)
            self.assertIsNone(held(tx, two))
            self.assertFalse(tx.stale(self.data, two[0]))
            tx.put(*two)
            self.assertEqual(held(tx, one), one[2])
            results = tx.manifest()["inputs"][0]["results"]
            self.assertEqual(sorted((r["part"] for r in results), key=str), sorted(parts, key=str))

    def test_only_the_difference_between_neighbors_is_stored(self):
        rows = [
            dict(a=1, b=[1], c=None),
            dict(a=1, b=[1], c=None),
            dict(a=True, b=[1, 2]),
            dict(b=[1, 2], c=False),
            {},
            dict(c=0),
        ]
        packed = json.loads(canonical(list(transaction_store._shorten(rows))))
        self.assertEqual(packed[1], [{}])
        self.assertEqual(canonical(list(transaction_store._restore(packed))), canonical(rows))

    def test_reading_an_empty_view_does_not_evict_an_index_at_capacity(self):
        with patch.object(transaction_store, "MAX_VIEWS", 1):
            with self.store.batch() as tx:
                tx.put(*self.first)
            view = snapshot(self.data, profile="other")
            with Store(self.root, view, OPTIONS).batch() as tx:
                self.assertIsNone(held(tx, items(view, self.data)))
            with self.store.batch() as tx:
                self.assertEqual(held(tx, self.first), self.first[2])

    def test_full_index_reclaims_superseded_views_and_preserves_the_current_one(self):
        with self.store.batch() as tx:
            tx.put(*self.first)
        other = snapshot(self.data, profile="other")
        with Store(self.root, other, OPTIONS).batch() as tx:
            tx.put(*items(other, self.data))
        self.second[2]["rows"][0]["extra"] = random.Random(1).randbytes(170 << 10).hex()
        with patch.object(transaction_store, "MAX_BYTES", 192 << 10):
            for action in ("retry", "reduce_input"):
                with self.assertRaises(Problem) as failure, self.store.batch() as tx:
                    tx.put(*self.second)
                self.assertEqual(failure.exception.code, "view_limit")
                self.assertEqual(failure.exception.action, action)
                with self.store.batch() as tx:
                    self.assertEqual(held(tx, self.first), self.first[2])
                    self.assertIsNone(held(tx, self.second))

    def test_a_full_index_gives_up_its_oldest_entries_but_never_those_in_use(self):
        noise = random.Random(1)
        sessions = [items(self.view, self.data, str(n)) for n in range(5)]
        for session in sessions:
            session[2]["rows"][0]["extra"] = noise.randbytes(40 << 10).hex()
        with (
            patch.object(transaction_store, "MAX_BYTES", 328 << 10),
            patch.object(transaction_store, "ROOM", 64 << 10),
        ):
            for session in sessions:
                with self.store.batch() as tx:
                    self.assertFalse(tx.full())
                    tx.put(*session)
            with self.store.batch() as tx:
                self.assertEqual(held(tx, sessions[0]), sessions[0][2])
                with patch.object(transaction_store, "ROOM", 130 << 10):
                    self.assertFalse(tx.full())
                gone = [n for n, session in enumerate(sessions) if held(tx, session) is None]
                self.assertIn(gone, ([1], [1, 2]))
                self.assertEqual(len(tx.manifest()["inputs"][0]["results"]), 5 - len(gone))
                # This search uses every entry that is left, so it has to stop here.
                with patch.object(transaction_store, "ROOM", 327 << 10):
                    self.assertTrue(tx.full())
                self.assertEqual(sum(held(tx, s) is None for s in sessions), len(gone))

    def test_a_view_with_the_most_entries_gives_up_its_oldest(self):
        sessions = [items(self.view, self.data, str(n)) for n in range(5)]
        with patch.object(transaction_store, "MAX_RESULTS", 3):
            for session in sessions:
                with self.store.batch() as tx:
                    self.assertFalse(tx.full())
                    tx.put(*session)
            with self.store.batch() as tx:
                keys = [row["key"] for row in tx.manifest()["inputs"][0]["results"]]
                self.assertEqual(set(keys), {session[0]["key"] for session in sessions[2:]})
                # The others are still there for a view that can take them.
                self.assertTrue(all(held(tx, session) for session in sessions[:3]))
                self.assertTrue(tx.full())

    def test_results_of_other_views_do_not_overfill_a_view(self):
        sessions = [items(self.view, self.data, str(n)) for n in range(3)]
        for session in sessions:
            with self.store.batch() as tx:
                tx.put(*session)
        other = Store(self.root, dict(self.view, note="other"), OPTIONS)
        with patch.object(transaction_store, "MAX_RESULTS", 2):
            for expected in ([0], [0, 1], [1, 2]):
                with other.batch() as tx:
                    self.assertIsNotNone(held(tx, sessions[expected[-1]]))
                    (entry,) = tx.manifest()["inputs"]
                    keys = {result["key"] for result in entry["results"]}
                    self.assertEqual(keys, {sessions[n][0]["key"] for n in expected})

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
        """Who only reads is refused. A search makes the rows of one connection again, if the
        manifest still says which ones were there."""
        for alone, mutation in (
            (True, "UPDATE projections SET document=x'7b7d'"),
            (True, "UPDATE projections SET document=substr(document,1,length(document)-1)"),
            (False, "UPDATE projections SET projection_sha256=analysis_key"),
            (False, "UPDATE projections SET session=analysis_key"),
            (False, "UPDATE projections SET chain_id=analysis_key"),
            (False, "UPDATE projections SET part='{}'"),
            (True, "UPDATE projections SET result_sha256='x'"),
            (False, "UPDATE coverage SET entry='x'"),
            (False, "DELETE FROM projections"),
            (False, "DELETE FROM coverage"),
            (False, "DELETE FROM manifests"),
        ):
            with self.subTest(mutation=mutation):
                with self.store.batch() as tx:
                    tx.put(*self.first)
                with closing(sqlite3.connect(self.store.path)) as db, db:
                    db.execute(mutation)
                for opened in (self.store.reader, self.store.batch)[: 1 if alone else 2]:
                    with (
                        self.assertRaisesRegex(Problem, "invalid_projection"),
                        opened() as tx,
                    ):
                        held(tx, self.first)
                if alone:
                    self.renews()
                self.store.path.unlink()

    def renews(self):
        """The damaged rows go, nothing else does, and they can be kept again."""
        with self.store.batch() as tx:
            self.assertIsNone(held(tx, self.first))
            tx.put(*self.first)
        self.assertEqual(self.store.renewed, 1)
        with self.store.batch() as tx:
            self.assertIsNotNone(held(tx, self.first))
        self.assertEqual(self.store.renewed, 0)

    def test_content_digest_refuses_an_edited_document_and_a_changed_digest(self):
        with self.store.batch() as tx:
            tx.put(*self.first)
        empty = dict.fromkeys((*transaction_store._LISTS, "unread"), [])
        raw = canonical(dict(empty, coverage=self.first[3]))
        with closing(sqlite3.connect(self.store.path)) as db, db:
            db.execute("UPDATE projections SET document=?", (zlib.compress(raw),))
        with self.assertRaisesRegex(Problem, "invalid_projection"), self.store.reader() as tx:
            held(tx, self.first)
        # The manifest of the view names the digest, so it can't be changed with the document.
        with closing(sqlite3.connect(self.store.path)) as db, db:
            db.execute(
                "UPDATE projections SET projection_sha256=?", (hashlib.sha256(raw).hexdigest(),)
            )
        with self.assertRaisesRegex(Problem, "invalid_projection"), self.store.batch():
            self.fail("opened a view whose projection changed")

    def test_session_budget_no_partial_manifest(self):
        with patch.object(transaction_store, "MAX_RESULTS", 1):
            with self.assertRaisesRegex(Problem, "view_limit"), self.store.batch() as tx:
                tx.put(*self.first)
                self.assertEqual(len(tx.manifest()["inputs"][0]["results"]), 1)
                tx.put(*self.second)
        with self.store.batch() as tx:
            self.assertEqual(tx.manifest()["inputs"][0]["results"], [])

    def test_abrupt_exit_at_each_publication_step(self):
        large(self.second)
        with self.store.batch() as tx:
            tx.put(*self.first)
        for stage in (
            "INSERT INTO projections",
            "INSERT INTO coverage",
            "INSERT OR REPLACE INTO manifests",
            "COMMIT",
            "published",
        ):
            with self.subTest(stage=stage):
                done = killed(self.root, stage)
                self.assertEqual(done.returncode, 43, done.stderr)
                journal = self.store.path.with_name("search.v1-journal")
                self.assertEqual(
                    journal.exists(), stage not in ("INSERT INTO projections", "published")
                )
                for opened in (self.store.reader, self.store.batch):
                    with opened() as tx:
                        self.assertEqual(held(tx, self.first), self.first[2])
                        result = held(tx, self.second)
                    self.assertEqual(result, self.second[2] if stage == "published" else None)


if __name__ == "__main__":
    crash(Path(sys.argv[1]), sys.argv[2])
