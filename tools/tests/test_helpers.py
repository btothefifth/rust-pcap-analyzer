"""Several replays of a search at the same time give the same answers and leave nothing behind."""

import json
import os
import signal
import subprocess
import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tools.desktop.investigation import drilldown, helpers, job_key, replay, semantic_search
from tools.desktop.investigation.common import RESULT_PEAK, Problem, canonical
from tools.desktop.storage import WorkspaceBusy, census, ownership
from tools.tests import ROOT
from tools.tests.captures import Plant, Site
from tools.tests.test_parts import mixed, small

GIB = 1 << 30
# A helper that starts another program and never answers.
STUCK = """
import json, subprocess, sys
from pathlib import Path
job, stage, whole = json.loads(sys.stdin.readline())
Path(stage).mkdir()
child = subprocess.Popen(["sleep", "60"], stdout=subprocess.DEVNULL)
(Path(stage) / "child").write_text(str(child.pid))
sys.stdin.read()
"""
# A helper that answers what it was told to.
NONSENSE = """
import json, sys
from pathlib import Path
Path(json.loads(sys.stdin.readline())[1]).mkdir()
print(sys.argv[1], flush=True)
"""
# An owner of a workspace that starts a helper, and says which.
OWNER = """
import sys, time
from tools.desktop.investigation.helpers import Helpers
from tools.desktop.storage import ownership
with ownership(sys.argv[1]):
    print(Helpers(sys.argv[1], sys.argv[1], 2).start().pid, flush=True)
    time.sleep(60)
"""
# A helper on a computer that takes for ever to load the program.
SLOW = """
import runpy, sys, time
class Slow:
    def find_spec(self, name, path, target=None):
        if name.endswith("investigation.helpers"):
            print("loads", flush=True)
            time.sleep(60)
sys.meta_path.insert(0, Slow())
runpy.run_module("tools.desktop.investigation.helper", run_name="__main__")
"""


def plant(connections=6, polls=12):
    built = Plant()
    for name in range(connections):
        built.connect(name, client=f"192.0.2.{10 + name}")
    for n in range(polls):
        for name in range(connections):
            built.at(1 + n).read(name, n, name, n)
    for name in range(connections):
        built.close(name)
    return built


def alive(pid):
    """Whether a process still runs. One that only waits to be collected does not."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as file:
            return file.read().rpartition(")")[2].split()[0] != "Z"
    except (FileNotFoundError, ProcessLookupError):
        return False


def soon(condition, seconds=10):
    end = time.monotonic() + seconds
    while not condition() and time.monotonic() < end:
        time.sleep(0.02)
    return condition()


def left(site, *folders):
    return {
        str(path.relative_to(site.workspace.repo.path))
        for name in folders
        for path in (site.workspace.repo.path / name).rglob("*")
    }


class Answers(unittest.TestCase):
    def sites(self, captures):
        return [Site(self, captures, max_bytes=4 * GIB, decoders=n) for n in (1, 3)]

    def same(self, sites, **request):
        one, more = (site.search(**request) for site in sites)
        self.assertEqual(canonical(more), canonical(one))
        return one

    def test_an_answer_is_the_same_with_helpers(self):
        sites = self.sites({("x.pcap", "local"): mixed(1), ("y.pcap", "roof"): plant()})
        # Stop in the middle, first by one limit and then by another, and go on.
        self.assertEqual(self.same(sites, limits=dict(candidates=3))["exhausted"], ["candidates"])
        self.assertEqual(self.same(sites, limits=dict(replay_jobs=2))["exhausted"], ["replay_jobs"])
        found = self.same(sites, page_size=7, order="latest")
        self.assertEqual(found["exhausted"], [])
        self.assertTrue(sites[1].workspace.helpers.running())
        self.same(sites, page_size=7, order="latest", cursor=found["next_cursor"])
        self.same(sites, mode="available", where=dict(value=3), relation="items")
        one, more = (left(site, "results", "replay-work") for site in sites)
        self.assertEqual(more, one)
        row = found["rows"][0]
        request = dict(snapshot=sites[1].pin, key=row["analysis_key"])
        self.assertEqual(*(site.call("open-job", request)["bundles"] for site in sites))

    def test_the_parts_of_long_connections_come_in_their_order(self):
        check, taken = helpers._checked, []

        def checked(answer, whole):
            taken.append(check(answer, whole) is not None)
            return check(answer, whole)

        with small(20), patch.object(helpers, "_checked", checked):
            sites = self.sites({("x.pcap", "local"): plant(3, 60)})
            found = self.same(sites, page_size=200)
        self.assertGreater(found["counts"]["parts"], 6)
        self.assertTrue(sites[1].workspace.helpers.running())
        # The search repeats what it does not take, and nobody would see that.
        self.assertGreater(len(taken), 3)
        self.assertEqual(set(taken), {True})


@unittest.skipUnless(sys.platform == "linux", "looks at processes in /proc")
class Failures(unittest.TestCase):
    def test_a_helper_that_still_loads_ends_with_its_owner(self):
        """Until it ends it keeps the workspace, and nobody can take that over."""
        slow = subprocess.Popen(
            [sys.executable, "-B", "-c", SLOW],
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            start_new_session=True,
        )
        self.addCleanup(slow.stdout.close)
        self.addCleanup(slow.kill)
        self.assertEqual(slow.stdout.readline(), b"loads\n")
        slow.stdin.close()
        self.assertEqual(slow.wait(10), -signal.SIGKILL)

    def setUp(self):
        self.site = Site(self, {("x.pcap", "local"): plant()}, max_bytes=4 * GIB, decoders=2)
        self.helpers = self.site.workspace.helpers
        self.expected = Site(self, {("x.pcap", "local"): plant()}).search()

    def works(self):
        self.assertEqual(canonical(self.site.search()), canonical(self.expected))
        self.assertEqual(left(self.site, "replay-work"), set())

    def test_a_search_does_what_a_dead_helper_did_not(self):
        ask = helpers._Helper._ask
        asked = []

        def kill(helper, work):
            asked.append(work)
            if len(asked) % 2:
                os.kill(helper.process.pid, signal.SIGKILL)
            return ask(helper, work)

        with patch.object(helpers._Helper, "_ask", kill):
            self.works()
        self.assertGreater(len(asked), 2)

    def test_a_search_goes_on_if_no_helper_starts(self):
        with patch.object(self.helpers, "command", ["/nonexistent"]):
            self.works()

    def test_a_search_goes_on_if_helpers_answer_nonsense(self):
        wrong = dict(manifest="x", rows=None, details={})
        for text in ("null", "nonsense", "", "0", "{}", "[1]", json.dumps(wrong)):
            command = [sys.executable, "-c", NONSENSE, text]
            # Another workspace, because this one has the rows now.
            self.setUp()
            with self.subTest(text), patch.object(self.helpers, "command", command):
                self.works()
                self.assertTrue(self.helpers.threads)

    def test_a_search_uses_nothing_from_a_helper_with_other_code(self):
        """The files of the program can change while it runs."""
        with (
            patch.object(helpers, "_CODE", "0" * 64),
            patch.object(drilldown, "export", wraps=drilldown.export) as export,
        ):
            self.works()
        self.assertEqual(export.call_count, 6)

    def test_a_replay_that_a_helper_never_finished_has_all_its_time(self):
        envelope = job_key.envelope

        def hurried(*args, **options):
            job = envelope(*args, **options)
            return dict(job, limits=dict(job["limits"], timeout_ms=1500))

        with patch.object(job_key, "envelope", hurried), self.stuck():
            found = self.site.search()
        self.assertEqual((found["counts"]["evaluated"], found["counts"]["unavailable"]), (6, 0))

    def test_what_a_dead_helper_ran_ends_too(self):
        """The system can stop a helper alone when the memory is short."""
        found = []
        stuck = self.stuck()
        stuck.start()
        try:
            thread = threading.Thread(target=lambda: found.append(self.site.search()))
            thread.start()
            self.assertTrue(soon(lambda: len(self.children()) == 2))
            children = self.children()
        finally:
            stuck.stop()
        for helper in self.helpers.threads:
            os.kill(helper.process.pid, signal.SIGKILL)
        thread.join(30)
        self.assertEqual(canonical(found[0]), canonical(self.expected))
        self.assertTrue(soon(lambda: not any(map(alive, children))))

    def stuck(self):
        return patch.object(self.helpers, "command", [sys.executable, "-c", STUCK])

    def children(self):
        work = self.site.workspace.repo.path / "replay-work"
        return [int(text) for path in work.glob("*/child") if (text := path.read_text())]

    def test_a_cancelled_search_stops_its_helpers_and_their_programs(self):
        problems = []

        def search():
            try:
                self.site.search()
            except Problem as problem:
                problems.append(problem.code)

        with self.stuck():
            thread = threading.Thread(target=search)
            thread.start()
            self.assertTrue(soon(lambda: len(self.children()) == 2))
            children = self.children()
            self.assertTrue(all(map(alive, children)))
            self.site.call("cancel", {})
            thread.join(10)
        self.assertEqual(problems, ["import_cancelled"])
        self.assertTrue(soon(lambda: not any(map(alive, children))))
        self.assertEqual(left(self.site, "replay-work"), set())
        self.works()

    def test_a_search_out_of_time_does_not_wait_for_its_helpers(self):
        with self.stuck():
            started = time.monotonic()
            found = self.site.search(limits=dict(time_ms=2000))
            self.assertLess(time.monotonic() - started, 8)
        self.assertEqual(found["exhausted"], ["time_ms"])
        self.assertEqual(found["counts"]["evaluated"], 1)
        self.assertEqual(found["counts"]["unavailable"], 0)
        self.assertEqual(left(self.site, "replay-work"), set())
        self.works()

    def test_helpers_that_nobody_needs_end(self):
        with patch.object(helpers, "IDLE", 0.2):
            self.works()
            self.assertTrue(soon(lambda: not self.helpers.running()))
            self.assertTrue(all(thread.is_alive() for thread in self.helpers.threads))
        threads = self.helpers.threads
        self.site.workspace.close()
        self.assertFalse(any(thread.is_alive() for thread in threads))

    def test_a_helper_ends_with_its_owner_and_lets_go_of_the_workspace(self):
        root = self.site.root / "other"
        root.mkdir()
        command = [sys.executable, "-c", OWNER, str(root)]
        with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, text=True) as owner:
            pid = int(owner.stdout.readline())
            self.assertTrue(alive(pid))
            with self.assertRaises(WorkspaceBusy), ownership(root):
                pass
            owner.kill()
        self.assertTrue(soon(lambda: not alive(pid)))
        with ownership(root):
            pass


class Kept(unittest.TestCase):
    """What helpers make for a recorder while its decoding has to wait."""

    def setUp(self):
        captures = {("x.pcap", "local"): plant(2, 2)}
        self.site = Site(self, captures, max_bytes=4 * GIB, decoders=2)
        self.pool = self.site.workspace.helpers
        self.killed = []

    def work(self, key, *, owner="one", began=0.0, done=False):
        """One that began so many seconds ago, or has not begun."""
        work = helpers.Work(dict(key=key), self.site.root / "none", False, owner)
        if began is not None:
            work.began = time.monotonic() - began
        if done:
            work.done.set()
        elif began is not None:
            work.helper = self
            self.going = work
        self.pool.keep({key: work})
        return work

    def kill(self):
        for work in [self.going]:
            self.killed.append(work.job["key"])
            work.done.set()

    def test_only_exactly_the_same_is_taken_over(self):
        work = self.work("a")
        self.assertIsNone(self.pool.resume(dict(key="a", snapshot="other"), False))
        self.assertIsNone(self.pool.resume(work.job, True))
        self.assertIs(self.pool.resume(dict(work.job), False), work)
        self.assertEqual((self.pool.kept, self.killed), ({}, []))

    def test_a_person_waits_for_none_that_takes_long(self):
        self.work("late", began=helpers._LENIENT + 1)
        self.work("done", began=100, done=True)
        self.work("next", began=None)
        self.pool.make_way()
        self.assertEqual((list(self.pool.kept), self.killed), (["done"], ["late"]))

    def test_a_recorder_forgets_only_its_own(self):
        self.work("a")
        self.work("b", owner="two", done=True)
        self.pool.forget("one")
        self.assertEqual((list(self.pool.kept), self.killed), (["b"], ["a"]))
        self.pool.forget()
        self.assertEqual(self.pool.kept, {})

    def test_what_nobody_asks_for_does_not_stay(self):
        # The helper of this one died and left its folder.
        self.work("a", done=True).stage.mkdir()
        self.work("b").stage = self.site.root / "other"
        with patch.object(helpers, "IDLE", 0.1):
            helper = helpers._Helper(self.pool)
            self.pool.threads.append(helper)
            helper.start()
            self.assertTrue(soon(lambda: not (self.site.root / "none").exists()))
        self.assertEqual((list(self.pool.kept), self.killed), (["b"], []))

    def test_a_person_gets_as_much_space_as_without_them(self):
        workspace = self.site.workspace
        size = census(workspace.repo.path).bytes
        for room, stays in ((4, False), (5, True)):
            with self.subTest(room=room):
                self.work("a")
                # Four results in advance, the one of the search and a little.
                limit = size + (1 + room) * RESULT_PEAK + (1 << 20)
                with (
                    patch.object(workspace, "limit", limit),
                    workspace.searching(RESULT_PEAK, 2048),
                ):
                    self.assertEqual(workspace.ahead, 4)
                self.assertEqual("a" in self.pool.kept, stays)

    def test_nothing_of_a_snapshot_is_read_while_it_goes(self):
        self.work("a")
        with self.site.workspace.removing():
            self.assertEqual((self.pool.kept, self.killed), ({}, ["a"]))

    def test_an_import_goes_before_them(self):
        workspace = self.site.workspace
        size = census(workspace.repo.path).bytes
        for spare, stays in ((RESULT_PEAK, False), (0, True)):
            with self.subTest(spare=spare):
                self.work("a")
                limit = size + 2 * RESULT_PEAK + (1 << 20)
                with (
                    patch.object(workspace, "limit", limit),
                    workspace.reserve(RESULT_PEAK, spare=(spare, 0)),
                ):
                    self.assertEqual("a" in self.pool.kept, stays)

    def test_decoding_keeps_them_if_there_is_space_for_as_many(self):
        workspace = self.site.workspace
        size = census(workspace.repo.path).bytes
        for room, stays in ((2, True), (1, False)):
            with self.subTest(room=room):
                self.work("a")
                self.work("b")
                # Their own space is all that there is.
                limit = size + (1 + room) * RESULT_PEAK + (1 << 20)
                with (
                    patch.object(workspace, "limit", limit),
                    patch.object(self.pool, "drop") as drop,
                    workspace.searching(RESULT_PEAK, 2048, resumes=True),
                ):
                    self.assertEqual(workspace.ahead, room)
                self.assertEqual((drop.called, len(self.pool.kept)), (not stays, 2 * stays))
                self.pool.kept = {}

    def test_a_new_work_of_a_recorder_replaces_what_it_no_longer_asks_for(self):
        self.work("a", done=True)
        self.work("b", owner="two", done=True)
        self.begin(lambda: True, "one")
        self.assertEqual(list(self.pool.kept), ["b"])

    def begin(self, goes_on, owner=None):
        """Read one unit ahead that nobody has made. Return whether a helper gets it."""
        workspace = self.site.workspace
        workspace.replays = replay.Replay(workspace)
        budget = semantic_search.Budget({})
        unit = SimpleNamespace(job=dict(key="a" * 64))
        options = dict(allowed=True, goes_on=goes_on, owner=owner)
        with (
            patch.object(self.pool, "submit") as submit,
            patch.object(self.pool, "running", return_value=True),
            workspace.searching(RESULT_PEAK, 2048, resumes=bool(goes_on)),
            helpers.ahead(workspace, lambda unit: True, budget, **options) as ahead,
        ):
            list(ahead.over(iter([unit])))
            ahead.works.clear()
        return submit.called

    def test_decoding_begins_no_more_than_there_is_space_for(self):
        for n in range(4):
            self.work(n, owner="two")
        self.assertFalse(self.begin(lambda: True, "one"))
        # A person's search has its own space.
        self.assertTrue(self.begin(None))


class Space(unittest.TestCase):
    def ahead(self, max_bytes, decoders=2):
        site = Site(
            self, {("x.pcap", "local"): plant(2, 2)}, max_bytes=max_bytes, decoders=decoders
        )
        with site.workspace.searching(RESULT_PEAK, 2048):
            return site.workspace.ahead

    def test_the_free_space_decides_how_far_helpers_work_ahead(self):
        self.assertEqual(self.ahead(4 * GIB), 4)
        self.assertEqual(self.ahead(4 * GIB, decoders=1), 0)
        self.assertEqual(self.ahead(3 * RESULT_PEAK), 1)
        self.assertEqual(self.ahead(RESULT_PEAK + (1 << 24)), 0)

    def test_a_search_with_little_space_still_answers(self):
        captures = {("x.pcap", "local"): plant()}
        site = Site(self, captures, max_bytes=2 * RESULT_PEAK, decoders=2)
        self.assertEqual(canonical(site.search()), canonical(Site(self, captures).search()))
        self.assertFalse(site.workspace.helpers.running())


if __name__ == "__main__":
    unittest.main()
