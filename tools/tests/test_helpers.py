"""Several replays of a search at the same time give the same answers and leave nothing behind."""

import json
import os
import signal
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import patch

from tools.desktop.investigation import drilldown, helpers, job_key
from tools.desktop.investigation.common import RESULT_PEAK, Problem, canonical
from tools.desktop.storage import WorkspaceBusy, ownership
from tools.tests import ROOT
from tools.tests.captures import Plant, Site
from tools.tests.test_parts import mixed, small

GIB = 1 << 30
# A helper that starts another program and never answers.
STUCK = """
import json, subprocess, sys
from pathlib import Path
job, stage = json.loads(sys.stdin.readline())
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
    except FileNotFoundError:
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

        def checked(answer):
            taken.append(check(answer) is not None)
            return check(answer)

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
            patch.object(drilldown, "replay", wraps=drilldown.replay) as replay,
        ):
            self.works()
        self.assertEqual(replay.call_count, 6)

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
        self.assertFalse(any(map(alive, children)))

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
        self.assertFalse(any(map(alive, children)))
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
        limits = dict(replay_bytes=1 << 24)
        self.assertEqual(
            canonical(site.search(limits=limits)),
            canonical(Site(self, captures).search(limits=limits)),
        )
        self.assertFalse(site.workspace.helpers.running())


if __name__ == "__main__":
    unittest.main()
