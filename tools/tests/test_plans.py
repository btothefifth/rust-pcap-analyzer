"""A connection that goes on in a new file is divided by reading that file alone. The parts are
those of a run that reads all its packets, whatever the files hold and whatever became of the
store."""

import random
import sqlite3
import zlib
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tools.desktop import backup
from tools.desktop.investigation import (
    basis,
    drilldown,
    job_key,
    parts,
    plan_store,
    semantic_search,
)
from tools.desktop.investigation.common import Problem
from tools.tests.captures import Plant
from tools.tests.test_parts import small
from tools.tests.test_rotation_store import Rotation


def recorded(seed, count=6):
    """Three connections in files of random lengths. Some replies are lost, come much later or
    twice, and some identifiers are used again soon."""
    rng = random.Random(seed)
    plant = Plant()
    for n, name in enumerate("abc"):
        plant.connect(name, client=f"192.0.2.{10 + n}")
    trouble = {name: rng.choice((0, 0.01, 0.1)) for name in "abc"}
    owed, files, n = [], [], 0
    for _ in range(count):
        busy = [name for name in "abc" if rng.random() < 0.7]
        for _ in range(rng.randrange(20, 150) if busy else 0):
            n += 1
            name = rng.choice(busy)
            odd = rng.random() < trouble[name]
            tid = n % 7 if odd else n
            plant.read(name, 100, n, tid=tid, lost=(rng.randrange(2),) if odd else ())
            if odd and rng.random() < 0.5:
                plant.exchange(name, f"0300{n % 256:02x}0001", None, tid=tid + 1000)
                owed.append((n + rng.randrange(100), name, tid + 1000))
            for due in [item for item in owed if item[0] <= n]:
                plant.exchange(due[1], None, "03020007", tid=due[2])
                owed.remove(due)
        files.append(plant.pcap())
        plant.records = []
    return files


@contextmanager
def read():
    """Which files each run of the planner looks at."""
    calls, divide = [], drilldown.parts

    def spy(call, data, sessions, *options, members=None):
        calls.append(members)
        return divide(call, data, sessions, *options, members=members)

    with patch.object(drilldown, "parts", spy):
        yield calls


class Plans(Rotation):
    def setUp(self):
        super().setUp()
        self.enterContext(small())
        self.planner = self.site.workspace.parts

    def growing(self, seed):
        """Add one file after the other. Yield the investigation and its long connections."""
        self.raw = recorded(seed)
        for n in range(1, len(self.raw) + 1):
            self.supply(n)
            self.add(n)
            data = self.newest()
            rows = semantic_search.sessions(data)
            yield data, [name for name, row in rows.items() if not parts.fits(row)]

    def fresh(self, data, sessions):
        return parts.Plans(self.planner.native).plan(data, sessions)

    def restarted(self, **options):
        return parts.Plans(self.planner.native, self.repo.path, **options)

    def stored(self):
        with closing(sqlite3.connect(self.repo.path / plan_store.NAME)) as db:
            return dict(db.execute("SELECT session, through FROM plans"))


class Growing(Plans):
    def test_only_the_new_file_is_read_and_the_parts_are_those_of_all_files(self):
        seen = set()
        for seed in range(1, 7):
            super().setUp()
            before = {}
            for data, sessions in self.growing(seed):
                with read() as calls:
                    found = self.planner.plan(data, sessions)
                self.assertEqual(found, self.fresh(data, sessions))
                count = len(data["projection"]["members"])
                # At most one run for those that go on, and one for those that became long.
                self.assertLessEqual(max((last for _, last in calls), default=0), count)
                known = [name for name in sessions if name in before]
                if known and len(known) == len(sessions):
                    last = max(basis.members(data, name)[1] for name in sessions)
                    changed = [n for n in sessions if basis.packets(data, n) != before[n][0]]
                    if changed:
                        since = min(before[name][1] for name in changed)
                        self.assertEqual(calls, [(since + 1, last)])
                    else:
                        self.assertEqual(calls, [])
                    seen.add((len(changed), len(sessions)))
                for name in sessions:
                    packets = basis.packets(data, name)
                    if name not in before or before[name][0] != packets:
                        before[name] = packets, calls[-1][1]
                # After a restart nothing is read.
                with read() as calls:
                    self.assertEqual(self.restarted().plan(data, sessions), found)
                    known = self.restarted().known_of(data, sessions)
                self.assertEqual((calls, list(known.values())), ([], found))
        # Some files had packets of every connection, some of one and some of none.
        self.assertGreater(len(seen), 3, seen)

    def test_an_older_snapshot_does_not_take_the_place_of_a_newer_one(self):
        versions = [item for item in self.growing(3) if item[1]]
        (old, some), (new, sessions) = versions[0], versions[-1]
        self.restarted().plan(new, sessions)
        before = self.stored()
        self.assertEqual(self.restarted().plan(old, some), self.fresh(old, some))
        self.assertEqual(self.stored(), before)
        with read() as calls:
            self.restarted().plan(new, sessions)
        self.assertEqual(calls, [])

    def test_a_late_file_divides_what_follows_from_it_again(self):
        self.raw = recorded(2)
        self.supply(1, 3, 4, 5)
        self.add(5, gaps=[2])
        data = self.newest()
        sessions = [n for n, row in semantic_search.sessions(data).items() if not parts.fits(row)]
        self.assertTrue(sessions)
        self.planner.plan(data, sessions)
        self.supply(2, 6)
        self.add(6)
        data = self.newest()
        rows = semantic_search.sessions(data)
        old, sessions = sessions, [n for n, row in rows.items() if not parts.fits(row)]
        expected = self.fresh(data, sessions)
        self.assertEqual(self.restarted().plan(data, sessions), expected)
        # The plans of before stand in the way of nothing.
        with read() as calls:
            self.assertEqual(self.restarted().plan(data, sessions), expected)
        self.assertEqual(calls, [])
        self.assertTrue(set(old) - set(sessions))
        for _ in range(5):
            found = self.site.call("verify-workspace", {})
            self.assertEqual(found["plans_compared"], min(len(sessions), 4))

    def test_what_this_process_read_itself_goes_on(self):
        """The first time all files are read, and then only the new ones."""
        *_, (old, some), (data, sessions) = [item for item in self.growing(4) if item[1]]
        self.planner.store.drop()
        self.restarted().plan(old, some)
        planner = self.restarted()
        for sure, firsts in ((False, set()), (True, {1}), (True, set())):
            with read() as calls:
                planner.plan(old, some, sure=sure)
            self.assertEqual({first for first, _ in calls}, firsts)
        with read() as calls:
            found = planner.plan(data, some, sure=True)
        self.assertEqual(found, self.fresh(data, some))
        self.assertNotIn(1, [first for first, _ in calls])

    def test_a_search_decodes_the_same_with_and_without_a_store(self):
        self.raw = recorded(2)
        rows = []
        for keep in (True, False):
            super().setUp()
            self.raw = recorded(2)
            for n in range(1, len(self.raw) + 1):
                self.supply(n)
                pin = self.add(n)
                rows.append(self.answers(pin)[1])
                if not keep:
                    self.site.workspace.parts.store.drop()
                    self.site.workspace.parts.known.clear()
        self.assertTrue(rows[-1])
        self.assertEqual(rows[: len(rows) // 2], rows[len(rows) // 2 :])


class Damaged(Plans):
    def setUp(self):
        super().setUp()
        *_, self.before, (self.data, self.sessions) = [i for i in self.growing(2) if i[1]]
        self.path = self.repo.path / plan_store.NAME
        self.expected = self.fresh(self.data, self.sessions)

    def prepare(self):
        """The store as it was one file ago."""
        self.planner.store.drop()
        self.restarted().plan(*self.before)
        self.assertTrue(self.stored())

    def check(self):
        with read() as calls:
            self.assertEqual(self.restarted().plan(self.data, self.sessions), self.expected)
            # Whatever was wrong, the store is right again.
            count = len(calls)
            self.assertEqual(self.restarted().plan(self.data, self.sessions), self.expected)
        self.assertEqual(len(calls), count)
        return calls

    def test_a_damaged_store_costs_only_time(self):
        self.prepare()
        whole = self.path.read_bytes()
        (since, last), *_ = self.check()
        self.assertGreater(since, 1)
        damaged = [b"", b"no database" * 100, whole[: len(whole) // 2], bytes(len(whole))]
        rng = random.Random(1)
        for _ in range(12):
            raw = bytearray(whole)
            at = rng.randrange(100, len(raw))
            raw[at : at + 50] = rng.randbytes(50)
            damaged.append(bytes(raw))
        for raw in damaged:
            self.prepare()
            self.path.write_bytes(raw)
            self.check()

    def test_a_row_that_says_something_else_is_not_used(self):
        for change in (
            "program='00'",
            "basis='00'",
            "through=through-1",
            "packets=packets+1",
            "parts=x'00'",
            "state_sha256=NULL",
            "state_bytes=1",
            "state=NULL",
            "state=x'789c030000000001'",
            # Other types than this module writes, and a text that nobody can read.
            "program=x'00ff'",
            "basis=1.5",
            "through=1e999",
            "sha256=x'00'",
            "program=CAST(x'c3' AS TEXT)",
        ):
            with self.subTest(change):
                self.prepare()
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute(f"UPDATE plans SET {change}")
                self.assertEqual(self.check()[0][0], 1)

    def test_parts_that_would_exhaust_the_reader_are_not_read(self):
        self.prepare()
        deep = zlib.compress(b"[" * 200_000)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE plans SET parts=?", (deep,))
        self.assertEqual(self.check()[0][0], 1)

    def test_only_who_may_write_removes_a_damaged_store(self):
        self.prepare()
        self.path.write_bytes(b"no database" * 100)
        reader = self.restarted().reader()
        self.assertEqual(reader.plan(self.data, self.sessions), self.expected)
        self.assertEqual(self.path.read_bytes(), b"no database" * 100)
        self.check()

    def test_a_state_that_the_planner_refuses_is_not_the_end(self):
        """It has the digest that it should have. That can be the state of a faulty program."""
        chain = self.data["entry"]["header_sha256"]
        for state in (b"", b"x", None):
            with self.subTest(state):
                self.prepare()
                store = self.planner.store
                plans = store.get(chain, self.sessions)
                changed = {
                    name: (plan_store.plan(*plan[:4], plan.parts, state), state)
                    for name, plan in plans.items()
                }
                store.put(chain, changed, 99)
                self.assertIn(1, [first for first, _ in self.check()])

    def test_a_file_that_cannot_be_read_is_reported_and_not_divided_again(self):
        self.prepare()
        old, new = self.before[0], self.data
        some = [n for n in self.stored() if basis.packets(old, n) != basis.packets(new, n)]
        for code, runs in (("import_cancelled", 1), ("source_quarantined", 2)):
            with self.subTest(code):
                failed = Problem(code, "pcap-session", "retry")
                with patch.object(drilldown, "parts", side_effect=failed) as divide:
                    with self.assertRaises(Problem) as caught:
                        self.restarted().plan(new, some[:1])
                self.assertEqual((caught.exception.code, divide.call_count), (code, runs))

    def test_verify_workspace_compares_some_plans(self):
        self.assertEqual(self.site.call("verify-workspace", {})["plans_compared"], 0)
        self.prepare()
        found = self.site.call("verify-workspace", {})
        self.assertEqual((found["intact"], found["plans_compared"]), (True, len(self.stored())))
        # A plan that is wrong although nothing damaged it.
        chain = self.data["entry"]["header_sha256"]
        store = self.planner.store
        ((name, plan), *_) = store.get(chain, self.sessions).items()
        wrong = [dict(plan.parts[0], start="1,2"), *plan.parts[1:]]
        state = store.state(chain, name, plan)
        store.put(chain, {name: (plan._replace(parts=wrong), state)}, 99)
        found = self.site.call("verify-workspace", {})
        self.assertEqual(
            found["items"], [dict(item=f"plans.v1/{name}", error="reproduction_mismatch")]
        )

    def test_a_plan_without_a_state_is_not_a_wrong_one(self):
        """A run writes a limited amount of states, so it depends on the others who has one."""
        self.prepare()
        chain = self.data["entry"]["header_sha256"]
        store = self.planner.store
        plans = {
            name: (plan_store.plan(*plan[:4], plan.parts, None), None)
            for name, plan in store.get(chain, self.sessions).items()
        }
        store.put(chain, plans, 99)
        # The others go on in the last file, which needs a state.
        ended = list(self.planner.stored(self.data))
        self.assertTrue(ended)
        found = self.site.call("verify-workspace", {})
        self.assertEqual((found["intact"], found["plans_compared"]), (True, len(ended)))

    def test_a_check_without_the_time_for_it_says_so(self):
        self.prepare()
        for code, intact in (("native_timeout", True), ("source_quarantined", False)):
            failed = Problem(code, "pcap-session", "retry")
            with self.subTest(code), patch.object(drilldown, "parts", side_effect=failed):
                found = self.site.call("verify-workspace", {})
                count = len(self.stored())
                self.assertEqual(found["intact"], intact)
                self.assertEqual(
                    (found["plans_compared"], found["plans_skipped"]),
                    (0, count) if intact else (count, 0),
                )

    def test_evidence_does_not_rest_on_the_store(self):
        """Anybody who can write the file can give a wrong plan the right digest."""
        self.prepare()
        chain = self.data["entry"]["header_sha256"]
        count = len(self.data["projection"]["members"])
        store = self.planner.store
        self.planner.plan(self.data, self.sessions)
        ((name, plan), *_) = store.get(chain, self.sessions).items()
        at = next(n for n, row in enumerate(plan.parts) if n and row["start"])
        wrong = [*plan.parts]
        wrong[at] = dict(wrong[at], start="1,2")
        state = store.state(chain, name, plan)
        store.put(chain, {name: (plan._replace(parts=wrong), state)}, count)
        workspace = self.site.workspace
        workspace.parts = self.restarted()
        ((forged,),) = [workspace.parts.plan(self.data, [name])]
        self.assertEqual(forged[at].start, "1,2")
        snapshot, inputs = self.repo.open_snapshot(self.repo.load(), self.site.pin)
        (data,) = inputs.values()
        job = job_key.envelope(snapshot, data, name, part=forged[at].inputs())
        with self.assertRaisesRegex(Problem, "snapshot_mismatch"):
            parts.vouch(workspace, data, job)
        right = self.fresh(data, [name])[0][at]
        job = job_key.envelope(snapshot, data, name, part=right.inputs())
        with read() as calls:
            parts.vouch(workspace, data, job)
        # It has read them once. What it wrote then is as good as what it knows.
        self.assertEqual(calls, [])
        self.assertEqual(workspace.parts.plan(self.data, [name], sure=True)[0][at], right)


class Space(Plans):
    def test_who_may_not_write_leaves_the_store_alone(self):
        *_, (data, sessions) = self.growing(2)
        reader = self.restarted().reader()
        self.assertEqual(reader.plan(data, sessions), self.fresh(data, sessions))
        self.assertFalse((self.repo.path / plan_store.NAME).exists())
        self.restarted().plan(data, sessions)
        raw = (self.repo.path / plan_store.NAME).read_bytes()
        with read() as calls:
            self.restarted().reader().plan(data, sessions)
        self.assertEqual((calls, (self.repo.path / plan_store.NAME).read_bytes()), ([], raw))

    def test_the_store_stays_within_its_limit(self):
        rng = random.Random(4)
        with TemporaryDirectory() as folder:
            store = plan_store.Store(Path(folder), limit=1 << 20)
            for n in range(60):
                state = rng.randbytes(rng.randrange(60_000))
                plan = plan_store.plan("p", "b", n, n, [n], state)
                store.put("chain", {f"s{n}": (plan, state)}, n)
                self.assertEqual(store.get("chain", [f"s{n}"]), {f"s{n}": plan})
                self.assertEqual(store.state("chain", f"s{n}", plan), state)
                self.assertLessEqual(store.path.stat().st_size, 1 << 20)
            found = store.get("chain", [f"s{n}" for n in range(60)])
            # The oldest ones had to go.
            first = 60 - len(found)
            self.assertGreater(len(found), 10)
            self.assertEqual(list(found), [f"s{n}" for n in range(first, 60)])
            # One that is too large for the whole store is not kept, and is no failure.
            store.put("chain", {"large": (plan, rng.randbytes(2 << 20))}, 60)
            self.assertEqual(store.get("chain", ["large"]), {})

    def test_a_store_in_use_is_left_out(self):
        *_, (data, sessions) = self.growing(2)
        expected = self.restarted().plan(data, sessions)
        with closing(sqlite3.connect(self.repo.path / plan_store.NAME)) as db:
            db.execute("BEGIN EXCLUSIVE")
            self.assertEqual(self.restarted().plan(data, sessions), expected)
        self.assertEqual(len(self.stored()), len(sessions))

    def test_a_backup_has_no_plans_and_a_full_workspace_drops_them_first(self):
        *_, (data, sessions) = self.growing(2)
        self.answers(self.site.pin)
        plans, rows = (self.repo.path / name for name in (plan_store.NAME, "search.v1"))
        self.assertTrue(plans.exists() and rows.exists())
        names = {row["path"] for row in backup.inventory(self.repo)}
        self.assertFalse(names & {plan_store.NAME, "search.v1"})
        workspace = self.site.workspace
        size, _ = workspace.short(0, 0)
        workspace._make_room(1 - size, 0, rows=False)
        self.assertEqual((plans.exists(), rows.exists()), (False, True))

    def test_a_run_that_goes_on_counts_what_it_has_to_read(self):
        *_, (old, some), (data, _) = self.growing(3)
        self.planner.store.drop()
        self.restarted().plan(old, some)
        changed = [n for n in some if basis.packets(old, n) != basis.packets(data, n)]
        self.assertGreater(len(changed), 1)
        with patch.object(parts, "_READ", 1), read() as calls:
            self.restarted().plan(data, some)
        self.assertEqual(len(calls), len(changed))

    def test_runs_are_small_enough(self):
        batches = parts._batches
        self.assertEqual(list(batches([], len)), [])
        self.assertEqual(list(batches(range(3), lambda _: 0.4)), [[0, 1], [2]])
        self.assertEqual(list(batches(range(3), lambda _: 5)), [[0], [1], [2]])
        sizes = [len(batch) for batch in batches(range(300), lambda _: 0)]
        self.assertEqual(sizes, [128, 128, 44])
