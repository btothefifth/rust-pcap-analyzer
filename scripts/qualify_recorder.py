#!/usr/bin/env python3
"""Follow a recorder with the desktop server while people use it, and compare what was measured
with the targets in docs/product/qualification.json. See docs/product/READINESS.md.

    python3 -B -m scripts.qualify_recorder --bin target/release --scratch DIR --profile mixed
    python3 -B -m scripts.qualify_recorder --bin target/release --scratch DIR \\
        --capture-root ROOT --recorder line4/recorder.json --seconds 86400

The first form makes its own traffic. The second one follows a real recorder. The receipt has
counts, times and reasons, and no address, file name or content. The exit status is 0 only if
its outcome is `passed`."""

import argparse
import collections
import contextlib
import functools
import hashlib
import http.client
import json
import math
import multiprocessing
import os
import platform
import re
import resource
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from itertools import pairwise
from pathlib import Path
from typing import NamedTuple

from scripts import (
    recorder_book,
    recorder_claims,
    recorder_contract,
    recorder_ledger,
    recorder_messages,
    recorder_reader,
    recorder_sessions,
    recorder_stations,
    recorder_traffic,
    tshark_points,
)
from tools.desktop.investigation import helpers
from tools.desktop.investigation import recorder as recorders
from tools.desktop.investigation.common import BINARIES, digest
from tools.desktop.storage import census, ownership
from tools.desktop.workspace import Workspace

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ROOT / "docs/product/qualification.json"
SCHEMA = "pcap-evidence.qualification-receipt.v3"
NOT_APPLICABLE = recorder_contract.NOT_APPLICABLE
BUDGET = "budget_exhausted"
# What a search says of files that the recorder lost. More work would not find more.
LOST = ("chain_member_missing", "missing_capture_bytes")
MINUTE = 60 * 10**9
# The desktop searches with these.
LIMITS = dict(candidates=4096, rows=16384)
# How long the follower may take to finish after the last file, and one request.
DRAIN, PATIENCE = 900, 180
# A report older than this says nothing about now. While a step imports a file that lasts longer
# there is no new one, and nobody waits for that longer than a minute.
STALE, LONGEST = 10, 60
# How long one look at the status counts, and how much of a quarter needs one. The last number is
# for the quarters in which the program starts or is killed on purpose.
HOLDS, ENOUGH, SOME = 2, 0.9, 0.5
# A request that failed because this check killed the server.
ON_PURPOSE = "server_killed_on_purpose"
# What a server says that may not have the workspace yet.
BUSY = "WorkspaceBusy"
PAGE = os.sysconf("SC_PAGE_SIZE")
ASKED = ("session_page", "open", "search", "repeated_search")


@functools.cache
def _words():
    """Every fixed word in the programs of this checkout. All their reasons are among them."""
    files = [*(ROOT / "tools/desktop").rglob("*.py"), *ROOT.glob("crates/*/src/**/*.rs")]
    return {w for f in files for w in re.findall(r'"([a-z][a-z0-9_]+)"', f.read_text())}


def reason(text):
    """Receipts leave the site. So a reason is a word that everybody can read in these programs.
    Anything else could have an address, a path, a name or a token in it."""
    return text if isinstance(text, str) and text in _words() else "other"


def percentiles(values, never=0, name="refused"):
    """What never came counts as slower than all others, so a percentile that falls on it is
    None. `name` says what that was."""
    values = [round(value, 3) for value in sorted(values)]
    total = len(values) + never
    if not total:
        return dict(count=0)
    places = {f"p{p}": max(0, math.ceil(p * total / 100) - 1) for p in (50, 95, 99)}
    found = {name: values[at] if at < len(values) else None for name, at in places.items()}
    longest = values[-1] if values else None
    return dict(count=total, **found, longest=longest) | ({name: never} if never else {})


def _end_all(process):
    """End a program and whatever it has started. It is the first one of its session."""
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)
    return process.wait()


class Refused(Exception):
    """The server answered with a reason."""


class Server:
    """The desktop server as a person starts it."""

    def __init__(self, binaries, root, captures, description, budget, decoders):
        self.command = [
            *(sys.executable, "-B", "-m", "tools.desktop.server", "--port", "0"),
            *("--capture-root", str(captures), "--workspace", str(root / "workspace")),
            *("--engine", str(binaries / "pcap-product"), "--follow", description),
            *("--disk-budget", str(budget), "--decoders", str(decoders)),
        ]
        self.log = root / "server.txt"
        self.memory = self.together = 0
        # Goes up when this check kills the server, and again when it is back.
        self.kills = 0
        # How long it took until it was back.
        self.away = None
        self.start()

    def start(self):
        with self.log.open("ab") as log:
            self.process = subprocess.Popen(
                self.command,
                **dict(cwd=ROOT, stdout=subprocess.PIPE, stderr=log, text=True),
                start_new_session=True,
            )
        try:
            line = self.process.stdout.readline()
        except BaseException:
            _end_all(self.process)
            raise
        address, _, self.token = line.strip().partition("/#token=")
        if not self.token:
            self.process.wait()
            self.process.stdout.close()
            raise RuntimeError("the server did not start: " + self.log.read_text()[-2000:])
        self.port = int(address.rpartition(":")[2])

    def ask(self, operation, **request):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=PATIENCE)
        try:
            headers = {
                "Authorization": "Bearer " + self.token,
                "Content-Type": "application/json",
            }
            connection.request("POST", "/api/workspace/" + operation, json.dumps(request), headers)
            response = connection.getresponse()
            answer = json.loads(response.read())
        finally:
            connection.close()
        if response.status != 200:
            raise Refused(reason(answer.get("error")))
        return answer

    def look(self):
        """Remember the most memory that the server used, alone and with what it started."""
        now, pending = 0, [self.process.pid]
        while pending:
            folder = Path(f"/proc/{pending.pop()}")
            try:
                now += int((folder / "statm").read_text().split()[1]) * PAGE
                for thread in (folder / "task").iterdir():
                    pending += (thread / "children").read_text().split()
            except OSError:
                continue  # It ended, or another system.
            if folder.name == str(self.process.pid):
                self.memory = max(self.memory, now)
        self.together = max(self.together, now)

    def kill(self):
        self.kills += 1
        self.process.kill()
        self.process.wait()
        self.process.stdout.close()
        begin = time.monotonic()
        while True:
            try:
                self.start()
                break
            except RuntimeError as refused:
                # A program that it had started can still run, and keeps the workspace so long.
                if BUSY not in str(refused) or time.monotonic() - begin > PATIENCE:
                    raise
                time.sleep(0.2)
        self.away = time.monotonic() - begin
        self.kills += 1

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        try:
            return self.process.wait(60)
        except subprocess.TimeoutExpired:
            return _end_all(self.process)
        finally:
            _end_all(self.process)
            self.process.stdout.close()


def unfinished(report):
    """What nobody will do any more although it is not done."""

    def count(name):
        return (report.get(name) or {}).get("count", 0)

    left = dict(
        files_waiting=report["pending"]["files"],
        files_refused=count("refused"),
        files_not_decoded=report["decode_pending"] or 0,
        connections_not_decoded=count("not_decoded"),
        decode_storage_full=bool(report["decode_storage_full"]),
        decoded_results_dropped=bool(report.get("decoded_dropped")),
    )
    return {name: value for name, value in left.items() if value}


def state(report):
    """`complete`, or `partial` if something will stay undone, or None while work goes on."""
    if report["error"] or report["more"] or report["condition"] not in ("current", "waiting"):
        return None
    if report["decode_pending"] and not report["decode_storage_full"]:
        return None
    return "partial" if unfinished(report) else "complete"


class Watch:
    """Ask for the status all the time, and note when a report first named each snapshot."""

    def __init__(self, server, file_seconds=None, inventory=None):
        self.server, self.inventory = server, inventory
        self.stale = min(max(STALE, file_seconds or 0), LONGEST)
        self.report = self.told = None
        # Which files a snapshot has is looked up afterwards.
        self.searchable, self.decoded = {}, {}
        self.behind = []
        # When reports said that nothing is left to import, or to decode, or to do at all.
        self.imported, self.done, self.idle = [], [], []
        self.errors = collections.Counter()

    def look(self):
        if self.inventory:
            self.inventory.look()
        self.server.look()
        try:
            (row,) = self.server.ask("recorders")["recorders"]
        except (OSError, http.client.HTTPException, ValueError, Refused):
            return
        report = row["report"]
        if not report:
            return
        now, age = time.monotonic(), row["seconds_since_report"]
        told = now - age
        new = self.told is None or told > self.told + 0.5
        if new:
            self.told = told
            if report["error"]:
                self.errors[reason(report["error"]["error"])] += 1
        if report.get("files") is None:
            return
        self.report = report
        for name, seen in (("snapshot", self.searchable), ("decoded_snapshot", self.decoded)):
            if report.get(name):
                seen.setdefault(report[name], now)
        waiting, undecoded = report["pending"]["files"], report["decode_pending"] or 0
        if age <= self.stale:
            self.behind.append((now, waiting, undecoded))
        reached = state(report)
        if not reached:
            self.idle = []
        if new and not report["error"]:
            if report["condition"] != "importing" and not waiting:
                self.imported.append(told)
                if not undecoded:
                    self.done.append(told)
            if reached:
                self.idle.append((reached, told))

    def settled(self, end):
        """How it ended and when. A step can have begun before the end and tell of it
        afterwards, so a second report must say that there is nothing left to do."""
        idle = [row for row in self.idle if row[1] > end]
        return (idle[-1][0], idle[0][1]) if len(idle) > 1 else None


def lacking(answer, lost=False):
    """Why a search did not find everything. `lost` says that the recorder lost packets."""
    found = {reason(why) for why in answer["reasons"] if not (lost and why in LOST)}
    if answer["exhausted"]:
        found.discard(BUDGET)
    return sorted(found | {f"{BUDGET}: {reason(name)}" for name in answer["exhausted"]})


class Person(threading.Thread):
    """Look at the newest sessions, open one, and search the last minute of one device twice.
    Only an answer that has everything counts as one."""

    def __init__(self, watch, ports, ahead, stopped):
        super().__init__(daemon=True)
        self.watch, self.ports, self.stopped = watch, list((ports or {}).items()), stopped
        # Whether the recorder's description asks for decoding in advance.
        self.ahead = ahead
        self.turn = 0
        self.times = collections.defaultdict(list)
        self.refused, self.incomplete = collections.Counter(), collections.Counter()
        # How many answers of each kind lacked something, whatever the number of reasons.
        self.short = collections.Counter()

    def timed(self, name, operation, lacks=lambda answer: (), **request):
        start, kills = time.monotonic(), self.watch.server.kills
        try:
            answer = self.watch.server.ask(operation, **request)
        except Refused as refused:
            self.refused[name, reason(str(refused))] += 1
        except (OSError, http.client.HTTPException, ValueError):
            killed = kills % 2 or kills != self.watch.server.kills
            self.refused[name, ON_PURPOSE if killed else "unreachable"] += 1
        else:
            took = time.monotonic() - start
            if why := lacks(answer):
                self.short[name] += 1
                self.incomplete.update((name, each) for each in why)
            else:
                self.times[name].append(took)
            return answer
        return None

    def run(self):
        while not self.stopped.wait(1):
            report = self.watch.report
            if not report or not report["snapshot"]:
                continue
            try:
                self.look(report)
            except Exception:
                # A thread that ends says nothing, and its few times would look good.
                self.refused["person", "internal_error"] += 1

    def look(self, report):
        self.turn += 1
        newest = dict(limit=50, sort=dict(field="last_ns", direction="desc"))
        page = self.timed("session_page", "search-sessions", snapshot=report["snapshot"], **newest)
        if not page or not page["rows"]:
            return
        decoded = report["decoded_snapshot"] if self.ahead else report["snapshot"]
        if not self.ports or not decoded:
            self.timed("open", "open", snapshot=report["snapshot"], link=page["rows"][0]["link"])
            return
        port, protocol = self.ports[self.turn % len(self.ports)]
        polled = self.timed(
            "session_page",
            "search-sessions",
            snapshot=decoded,
            where=dict(responder_port=port),
            **newest,
        )
        if polled and polled["rows"]:
            row = polled["rows"][self.turn % len(polled["rows"])]
            self.search(report, decoded, port, protocol, row)

    def search(self, report, decoded, port, protocol, row):
        end = int(row["last_ns"]) + 1
        selector, where = period(end - MINUTE, end, protocol)
        request = dict(
            snapshot=decoded,
            relation="items" if protocol == "modbus" else "points",
            mode="complete",
            page_size=50,
            include_quality=False,
            include_sessions=False,
            selector=dict(address=row["responder_ip"], port=port, **selector),
            where=where,
            limits=LIMITS,
        )
        dropped = (report.get("packets_dropped_by_recorder") or {}).get("packets")
        lost = bool(report["missing"]["count"] or dropped)
        first = self.timed("search", "search-transactions", lambda a: lacking(a, lost), **request)
        if not first:
            return

        def again(answer):
            why = lacking(answer, lost)
            same = answer["rows"] == first["rows"] and answer["counts"] == first["counts"]
            return why if why or same or lacking(first, lost) else ["other_rows"]

        self.timed("repeated_search", "search-transactions", again, **request)
        if first["rows"]:
            found = first["rows"][0]
            request = {k: found[k] for k in ("session", "part", "bundle_sha256") if found.get(k)}
            self.timed("open", "open-job", snapshot=decoded, key=found["analysis_key"], **request)


def pages(server, operation, **request):
    """Every page of a list."""
    cursor = {}
    while True:
        page = server.ask(operation, limit=100, **request, **cursor)
        yield page
        if not page["next_cursor"]:
            return
        cursor = dict(cursor=page["next_cursor"])


def counted(server, snapshot):
    """Every packet is in a session or in the list of those that are in none."""
    total = unassigned = 0
    for page in pages(server, "search-sessions", snapshot=snapshot):
        total += sum(int(row["frame_count"]) for row in page["rows"])
        sessions = page["coverage"]["sessions"]
    for page in pages(server, "unassigned", snapshot=snapshot):
        unassigned += len(page["rows"])
    return dict(sessions=sessions, packets_in_sessions=total, packets_in_none=unassigned)


def period(start, end, protocol="modbus"):
    """Choose the connections of a period and, of these, only the rows of that period. Reports
    of DNP3 and IEC 104 have no request with a time."""
    name = "request_time_ns" if protocol == "modbus" else "time_ns"
    start, end = str(start), str(end)
    return dict(time_ns=[start, end]), {name + "_ge": start, name + "_lt": end}


def build(binaries):
    def git(*arguments):
        done = subprocess.run(["git", *arguments], cwd=ROOT, capture_output=True, text=True)
        return done.stdout.strip()

    return dict(
        commit=git("rev-parse", "HEAD"),
        changed=bool(git("status", "--porcelain", "--untracked-files=no")),
        binaries={
            name: hashlib.sha256((binaries / name).read_bytes()).hexdigest()
            for name in sorted(BINARIES)
        },
    )


def host():
    return dict(
        machine=platform.machine(),
        kernel=platform.release(),
        python=platform.python_version(),
        processors=os.cpu_count(),
        memory_bytes=PAGE * os.sysconf("SC_PHYS_PAGES"),
        load=[round(n, 2) for n in os.getloadavg()],
    )


def _covered(rows, first, last):
    """What part of a period has samples."""
    times = [row[0] for row in rows if first - HOLDS < row[0] < last]
    each = (min(b, a + HOLDS, last) - max(a, first) for a, b in pairwise([*times, math.inf]))
    return sum(max(0, n) for n in each) / (last - first)


def keeps_up(rows, begin, seconds, column, left, file_seconds):
    """Whether no more files wait in the last quarter of a run than in the second one, except
    for one that has just come, and what was left at the end was soon done. `left` is how long
    that took, or None if it never was: a program that is too slow by a tenth needs a tenth of
    the run. The answer is None if there are too few samples to say so."""
    # The follower looks for files every two seconds.
    if left is None or left > max(seconds / 20, file_seconds or 0, 5):
        return False
    means = []
    for quarter, needed in enumerate((SOME, ENOUGH, SOME, ENOUGH)):
        first, last = (begin + n * seconds / 4 for n in (quarter, quarter + 1))
        if _covered(rows, first, last) < needed:
            return None
        found = [row[column] for row in rows if first - HOLDS < row[0] < last]
        means.append(sum(found) / len(found))
    later = [row[column] for row in rows if row[0] >= begin + seconds / 4]
    # Files that wait all the time, and never fewer, are not worked on.
    stuck = min(later, default=0) > 0 and not any(b < a for a, b in pairwise(later))
    return means[3] <= means[1] + 1 and not stuck


def went_on(came, seconds, file_seconds):
    """Whether the recorder finished files as fast as its owner says, at least half as many. Old
    files in the folder do not show that a program can follow. With fewer nothing is wrong, but
    the run says nothing about this traffic."""
    if not file_seconds or seconds < 2 * file_seconds:
        return None
    return True if came >= seconds / file_seconds / 2 else None


def judge(targets, measured, refused=(), without=()):
    """A target that was not measured is never met, and one that most requests of its kind did
    not reach is missed. `without` names those that the traffic of a profile cannot have."""
    rows = []
    for name, most in targets.items():
        value = measured.get(name)
        if name in without or most == NOT_APPLICABLE:
            result = NOT_APPLICABLE
        elif value is None:
            result = "missed" if name in refused else "not_measured"
        else:
            result = "met" if value <= most else "missed"
        rows.append(dict(target=name, at_most=most, measured=value, result=result))
    return rows


def told(checks):
    """Each check in one word. None is one that nobody could make."""
    words = {True: "passed", False: "failed", None: "not_measured"}
    return {name: words.get(value, value) for name, value in checks.items()}


def outcome(correct, timely, targets):
    """Whatever is not known keeps a run from passing, but does not make it a failure. The second
    answer names what did."""
    results = correct | timely | {row["target"]: row["result"] for row in targets}
    for name, words in (("failed", ("failed", "missed")), ("not_qualified", ("not_measured",))):
        if because := [check for check, result in results.items() if result in words]:
            return name, because
    return "passed", []


class Site(NamedTuple):
    """What is followed, and what is known about it before."""

    synthetic: bool
    captures: Path
    description: str
    recorder: recorders.Recorder
    readers: int
    file_seconds: float | None
    # The protocol of each port with messages to search for. Empty if there is none, and None if
    # nobody said.
    ports: dict | None
    # A profile of synthetic traffic.
    profile: dict

    @property
    def silent(self):
        """Whether there is nothing to search for."""
        return self.ports == {}


def services(recorder, contract):
    """What the recorder's description says of the ports, and then its owner."""
    said = {
        name: recorder_contract.answer(contract, "traffic", name + "_ports")
        for name in recorder_stations.PORTS
    }
    owner = {
        port: name
        for name, ports in said.items()
        if ports not in (None, NOT_APPLICABLE)
        for port in ports
    }
    if recorder.ports and not recorder.protocols:
        # A list of ports does not say what speaks there. Each protocol has a usual one.
        usual = {port: name for name, port in recorder_stations.PORTS.items()}
        return {port: owner.get(port) or usual.get(port, "modbus") for port in recorder.ports}
    named = {name: recorder.protocols[name] for name in said if name in recorder.protocols}
    found = {port: name for port, name in owner.items() if name not in named}
    found |= {port: name for name, ports in named.items() for port in ports}
    unknown = any(ports is None for name, ports in said.items() if name not in named)
    return found or (None if unknown else {})


def inapplicable(site):
    """Without these protocols there is nothing to search for. A file that comes late on purpose
    is not one that the program was slow with, and this writer drops no packets."""
    names = ["repeated_search_p95_seconds"] if site.silent else []
    if any(site.profile.get(name) for name in recorder_contract.FAULTS):
        names += ["until_searchable_p95_files", "until_searchable_p95_seconds"]
    if site.synthetic:
        names += ["dropped_packets_per_million", "cut_packets_per_million"]
    return names


def prepare(args, contract, root):
    if args.recorder is not None:
        captures = args.capture_root.resolve()
        recorder = recorders.load(captures, args.recorder)
        seconds = recorder_contract.number(contract, "traffic", "file_seconds")
        ports = services(recorder, contract)
        return Site(False, captures, args.recorder, recorder, args.readers, seconds, ports, {})
    profile = contract["profiles"][args.profile]
    captures, description = root.resolve() / "captures", "recorder.json"
    captures.mkdir()
    ports = recorder_traffic.services(profile) if profile["decode"] else {}
    described = dict(
        schema=recorders.SCHEMA,
        capture_point="synthetic",
        recording="run",
        files="{n}.pcap",
        sealed="renamed",
        first=1,
        missing_after=recorder_traffic.GIVE_UP,
        decode=sorted(ports),
    )
    (captures / description).write_text(json.dumps(described))
    recorder = recorders.load(captures, description)
    return Site(
        True,
        captures,
        description,
        recorder,
        profile["readers"],
        profile["file_seconds"],
        ports,
        profile,
    )


class Written(NamedTuple):
    """What the recorder wrote, from its own list or from its folder, by the place of a file."""

    files: dict
    # The files that never came on purpose, and those that came after the end.
    lost: set
    later: set
    # The records of a file by its place, or None for one that nobody could read.
    records: object
    # The connections and messages, or None if nobody has a list of them.
    book: object = None
    # What is missing of them on purpose, and the time of each file.
    gone: recorder_claims.Lost = recorder_claims.Lost()
    times: dict = {}
    # How many messages and points there are.
    rows: int = 0

    @property
    def ends(self):
        """The transport and the two ends of each connection, if they are known."""
        if self.book is None:
            return None
        return {one.number: (one.transport, frozenset(one.ends)) for one in self.book.connections}


def of_writer(receipt, rows):
    files = {
        row["file"]: recorder_ledger.File(
            recorder_ledger.Survey(row["bytes"], row["sha256"], row["packets"], 0, None),
            row["sealed"],
        )
        for row in rows
    }
    lost = {row["file"] for row in rows if row["fault"] == "missing"}
    book = recorder_book.Written(recorder_traffic.book_of(receipt))
    came = {n: file for n, file in files.items() if n not in lost}
    return Written(
        *(came, lost, set(), book.records, book, recorder_claims.lost(rows)),
        *(recorder_messages.periods(rows), sum(row["messages"] + row["points"] for row in rows)),
    )


def every_session(call, snapshot):
    """All pages of the list of sessions."""
    rows, cursor = [], {}
    while cursor is not None:
        page = call("search-sessions", dict(snapshot=snapshot, limit=100, **cursor))
        rows += page["rows"]
        cursor = page["next_cursor"] and dict(cursor=page["next_cursor"])
    return rows


def audit(root, site, binaries, watch, written, *, seed=0, seconds=0):
    """Read the workspace after the server has stopped, and compare. `seconds` is how long the run
    took."""
    begin = time.monotonic()
    pin, decoded = watch.report["snapshot"], watch.report["decoded_snapshot"]
    with (
        contextlib.closing(Workspace(root / "workspace", site.captures, binaries)) as workspace,
        ownership(workspace.budget.root) as owner,
    ):
        repo, recorder, call = workspace.repo, site.recorder, workspace.call
        workspace.recover(owner)
        manifest = repo.load()
        _, inputs = repo.open_snapshot(manifest, pin)
        numbers = recorder_ledger.places(inputs, recorder)
        _, inputs_of_rows = repo.open_snapshot(manifest, decoded or pin)
        scope = recorder_traffic.wire(site.profile).scope if written.book else None
        versions = recorder_sessions.versions(inputs_of_rows)
        place = recorder_sessions.Site(pin, recorder.point, scope, versions)
        stored = dict(files=0, packets=0)
        ends = written.ends
        records = recorder_ledger.Records(written.records, ends)
        with second_reader(site, decoded, written, place) as second:

            def each():
                for one in recorder_ledger.held(repo, inputs, recorder):
                    stored["files"] += 1
                    stored["packets"] += len(one.frames)
                    if one.place not in written.later:
                        records.add(one)
                    if second:
                        search = recorder_messages.Search(call, decoded)
                        second.file(search, one, lambda row: located(numbers, row))
                    yield one

            files, packets = recorder_ledger.compare_files(
                written.files, each(), written.lost, written.later
            )
            told = second and second.told()
        rows = every_session(call, pin)
        asked = time.monotonic()
        compared = dict(
            files=files,
            packets=packets,
            records=records.counts,
            packets_given_back=recorder_ledger.given_back(
                call, pin, rows, numbers, written.records, ends
            ),
        )
        seconds_of = dict(packets_given_back=time.monotonic() - asked, messages=0)
        found = dict(compared=compared, stored=stored, waits={}, tally=None, search=None)
        found["second"] = second and second.verdict()
        found["second_reader"] = told
        for name, seen in (("searchable", watch.searchable), ("decoded", watch.decoded)):
            arrived = recorder_ledger.arrivals(repo, manifest, recorder, seen)
            found["waits"][name] = recorder_ledger.waits(written.files, arrived)
        if written.book:
            compared["sessions"] = recorder_sessions.compare(
                written.book.connections, rows, place, written.lost
            )
        if written.book and site.ports and decoded:
            if decoded != pin:
                rows = every_session(call, decoded)
            asked = time.monotonic()
            search = recorder_messages.Search(call, decoded)
            tally = recorder_messages.compare(
                *(search, rows, place, written.book, written.times, written.gone),
                lambda row: located(numbers, row),
                **dict(seed=seed, seconds=seconds, rows=written.rows),
            )
            seconds_of["messages"] = time.monotonic() - asked
            found |= dict(tally=tally, search=search)
            compared |= tally.told()
            lost = LOST if written.lost else ()
            found["why"] = sorted(reason(why) for why in search.reasons if why not in lost)
    seconds_of["all"] = time.monotonic() - begin
    found["seconds"] = {name: round(took, 1) for name, took in seconds_of.items()}
    return found


def located(numbers, row):
    """The file and the number of the packet of a row, or None if there is no such file."""
    file, frame = numbers.get((row["epoch"], row["member"])), str(row["frame"])
    return (file, int(frame)) if file is not None and frame.isdecimal() else None


@contextlib.contextmanager
def second_reader(site, decoded, written, place):
    """TShark, for the traffic of a real recorder. None if nothing is to be compared with it.
    `place` has what the rows have to say of the recording."""
    if site.synthetic or not site.ports or not decoded or not recorder_reader.installed():
        yield None
        return
    with tshark_points.Reader(recorder_reader.SECONDS) as reader:
        try:
            second = recorder_reader.Second(written.files, site.ports, reader, place)
        except (OSError, subprocess.SubprocessError):
            second = None  # It does not even say its version.
        yield second


def intact(args, root, site):
    process = subprocess.Popen(
        [
            *(sys.executable, "-B", "-m", "tools.desktop.workspace"),
            *("--workspace", str(root / "workspace"), "--capture-root", str(site.captures)),
            *("--bin-dir", str(args.bin.resolve()), "verify-workspace", "{}"),
        ],
        **dict(cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True),
        start_new_session=True,
    )
    try:
        told, _ = process.communicate()
    finally:
        _end_all(process)
    return process.returncode == 0 and json.loads(told)["intact"]


def only(counts, *names):
    """Whether none of these was found."""
    return not any(counts[name] for name in names)


def figures(report, lists):
    """What the follower says about itself."""
    return dict(
        files=report["files"],
        packets=report["packets"],
        files_missing=report["missing"]["count"],
        files_refused=report["refused"]["count"],
        files_changed_later=report["changed_after_import"]["count"],
        files_too_late=report["too_late"]["count"],
        packets_dropped_by_recorder=(report["packets_dropped_by_recorder"] or {}).get("packets"),
        packets_cut_by_snaplen=report["packets_cut_by_snaplen"],
        stopped_by=report["stopped_by"] and reason(report["stopped_by"]["reason"]),
        decode_error=report["decode_error"] and reason(report["decode_error"]["error"]),
        **lists,
    )


def complete(site, written, found, imported):
    """Whether each file, packet, session and message that was written is there once and as it
    was. None where nobody has a list to compare with."""
    checks, compared = {}, (found or {}).get("compared") or {}
    files, packets = (compared.get(name) for name in ("files", "packets"))
    unread = files and files["unread"]
    checks["every_file_is_imported"] = bool(
        files and only(files, "missing", "changed", "duplicated", "unexpected")
    )
    checks["every_packet_is_indexed_once"] = bool(
        packets and only(packets, "missing", "repeated", "unexpected")
    )
    if unread:
        for name, passed in checks.items():
            checks[name] = None if passed else False
    checks["every_packet_in_no_session_has_a_reason"] = bool(
        packets and only(packets, "without_a_reason")
    )
    stored = found and found["stored"]
    checks["the_follower_counts_the_same"] = bool(
        stored and all(imported[name] == stored[name] for name in ("files", "packets"))
    )
    listed = imported.get("packets_in_sessions", 0) + imported.get("packets_in_none", 0)
    checks["every_packet_is_in_a_list"] = bool(stored and listed == stored["packets"])
    waits = [n for each, _ in found["waits"].values() for n in each] if found else []
    checks["no_wait_is_negative"] = min(waits, default=0) >= 0 if found else None
    records, back = (compared.get(name) for name in ("records", "packets_given_back"))
    checks["every_record_is_as_it_was"] = untouched(
        records, "other_place", "other_bytes", "other_time", "other_length"
    )
    checks["packets_are_given_back_as_they_were"] = untouched(
        *(back, "missing", "repeated", "other_time", "other_length", "other_bytes"),
    )
    if written.book is None:
        checks["every_packet_is_in_its_own_session"] = None
        checks["every_session_is_as_it_was_sent"] = None
    else:
        checks["every_packet_is_in_its_own_session"] = untouched(
            records, "other_session"
        ) and untouched(back, "other_session")
        sessions = compared.get("sessions")
        checks["every_session_is_as_it_was_sent"] = bool(
            sessions and only(sessions, *recorder_sessions.FAULTS)
        )
    return checks | understood(site, written, found)


def untouched(counts, *names):
    """Whether everything was compared and none of these was found."""
    if not counts or not only(counts, *names):
        return False
    return None if counts["not_compared"] else True


# What is asked of the messages. If only a sample was compared, nothing is said of the others.
ALL = (
    *("every_message_is_found", "every_message_is_right", "nothing_is_falsely_certain"),
    *("every_doubt_has_a_reason", "the_search_counts_the_same"),
)
# The same of the connections on which nobody sent any, for all of them and for a part.
ELSEWHERE = "no_message_is_on_another_connection"
SOME_ELSEWHERE = "no_message_is_in_the_sample_of_other_connections"
SAMPLE = (
    *("the_sample_of_messages_is_found", "the_sample_of_messages_is_right"),
    *("nothing_in_the_sample_is_falsely_certain", "every_doubt_in_the_sample_has_a_reason"),
    "the_search_counts_the_same",
)


def understood(site, written, found):
    """The same for the messages."""
    names = *ALL, ELSEWHERE
    second = "the_second_reader_agrees"
    if site.silent:
        return dict.fromkeys((*names, second), NOT_APPLICABLE)
    if written.book is None:
        return dict.fromkeys(names) | {second: found and found["second"]}
    # The list of the writer says more than another reader could.
    checks = {second: NOT_APPLICABLE}
    tally, search = ((found or {}).get(name) for name in ("tally", "search"))
    if tally is None:
        return dict.fromkeys(names, False) | checks
    names, other = SAMPLE if tally.compared["sample"] else ALL, tally.compared
    whole = other["other_sessions"] == other["of_other_sessions"]
    checks[ELSEWHERE if whole else SOME_ELSEWHERE] = not tally.elsewhere
    unfound = tally.count("missing", "duplicated", "unexpected") - tally.elsewhere
    each = (
        not unfound and not found["why"],
        not tally.count("wrong_value", "wrong_quality", "wrong_time", "wrong_partner"),
        not tally.count("falsely_certain"),
        not tally.count("uncertain_without_a_reason"),
        search.counted == search.given,
    )
    # Traffic without a message shows nothing.
    known = bool(tally.count(*recorder_claims.VERDICTS)) or None
    return dict(zip(names, (each_one and known for each_one in each), strict=True)) | checks


def unanswered(refused):
    """How many requests of each kind had no answer, whatever the reason. While this check has
    killed the server there is nobody who could answer."""
    found = collections.Counter()
    for (name, why), count in refused.items():
        if why != ON_PURPOSE:
            found[name] += count
    return found


def searches(site, times, incomplete, refused):
    """Whether each search was answered, found everything and gave the same rows again."""
    if site.silent:
        return NOT_APPLICABLE
    without = unanswered(refused)
    if incomplete or without["search"] or without["repeated_search"]:
        return False
    return True if times["repeated_search"] else None


def lost_by_recorder(site, written, offered, dropped):
    """What the recorder did not write, or not whole. Not known is something else than none."""
    cuts = [file.survey and file.survey.cut for file in written.files.values()]
    cut = None if None in cuts else sum(cuts)

    def share(count, total):
        rate = None if count is None or not total else round(1e6 * count / total, 3)
        return dict(known=count is not None, packets=count, per_million=rate)

    return dict(
        dropped=share(dropped, offered["packets"] + (dropped or 0)),
        cut=share(cut, offered["packets"]),
    )


def room_for_lists(profile, factor, seconds, budget):
    """How much of the budget is for the lists of what was written. Nobody knows before how many
    packets a real recorder writes, so they get a tenth of it."""
    if not profile:
        return budget // 10
    room = recorder_traffic.size_of_lists(profile, factor, seconds)
    if room > budget // 2:
        raise SystemExit(
            f"The lists of what is written need about {room} bytes in this run. That is more than "
            "half of --disk-budget. Choose a shorter run or a larger budget."
        )
    return room


def run(args, contract, root):
    """Make the run and return its receipt. However it ends, nothing of it goes on."""
    with contextlib.ExitStack() as last:
        return _run(args, contract, root, last)


def _run(args, contract, root, last):
    site = prepare(args, contract, root)
    factor = args.factor or contract["headroom"]
    room = room_for_lists(site.profile, factor, args.seconds, args.disk_budget)
    receipt = root / "written.jsonl"
    writer = inventory = server = None
    stopped, killed = threading.Event(), not site.profile.get("kill")
    # Correct or not does not depend on how fast the computer is.
    correct, timely = {}, {}
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        if site.synthetic:
            writer = multiprocessing.get_context("spawn").Process(
                target=recorder_traffic.write,
                args=(site.captures, receipt, site.profile, factor, args.seconds),
            )
        else:
            # It must see each file no later than the follower.
            lists = root / "records"
            lists.mkdir()
            inventory = recorder_ledger.Inventory(site.captures, site.recorder, lists, room)
            last.callback(inventory.give_up)
            inventory.start()
        server = Server(
            args.bin.resolve(),
            root,
            site.captures,
            site.description,
            args.disk_budget - room,
            args.decoders,
        )
        watch = Watch(server, site.file_seconds, inventory)
        ahead = bool(site.recorder.ports)
        people = [Person(watch, site.ports, ahead, stopped) for _ in range(site.readers)]
        begin = time.monotonic()
        if writer:
            writer.start()
        for person in people:
            person.start()
        while writer.is_alive() if writer else time.monotonic() - begin < args.seconds:
            watch.look()
            if not killed and time.monotonic() - begin > args.seconds / 2:
                server.kill()
                killed = True
            time.sleep(0.1)
        if inventory:
            inventory.look(again=True)
        end = time.monotonic()
        seconds = end - begin
        behind = watch.behind[:]
        stopped.set()
        for person in people:
            person.join()
        while not watch.settled(end) and time.monotonic() - end < DRAIN:
            watch.look()
            time.sleep(0.1)
        settled = watch.settled(end)
        report = watch.report
        if report is None:
            raise RuntimeError("nothing was imported: " + str(dict(watch.errors)))
        try:
            lists = counted(server, report["snapshot"]) if report["snapshot"] else {}
        except Refused as refused:
            watch.errors[reason(str(refused))] += 1
            lists = {}
    finally:
        stopped.set()
        if writer and writer.is_alive():
            writer.terminate()
        ended = server and server.stop()
        if writer and writer.pid:
            writer.join()
    if writer and writer.exitcode:
        raise RuntimeError("the writer of the traffic broke off, so there is nothing to compare")
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    used = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    size = census(root / "workspace")

    offered = dict(counted_by="writer" if site.synthetic else "this_check")
    if site.synthetic:
        rows, summary = recorder_traffic.written(receipt)
        used -= summary.get("processor_seconds", 0)
        written = of_writer(receipt, rows)
        offered |= {k: sum(row[k] for row in rows) for k in ("packets", "bytes")}
        # A PCAP file has 24 bytes at its beginning, and 16 for each packet.
        on_the_wire = offered["bytes"] - 24 * len(rows) - 16 * offered["packets"]
        offered |= dict(
            files=len(rows),
            messages=sum(row["messages"] for row in rows),
            points=sum(row["points"] for row in rows),
            packets_per_second=round(offered["packets"] / seconds),
            megabits_per_second=round(8 * on_the_wire / seconds / 1e6, 2),
            factor=factor,
            faults=collections.Counter(row["fault"] for row in rows if row["fault"]),
        )
        timely["the_writer_kept_time"] = max(row["behind"] for row in rows) < 1
        gaps, dropped = len(written.lost), 0
    else:
        there, later = inventory.files(end)
        written = Written(there, set(), later, inventory.records)
        surveys = [file.survey for file in there.values() if file.survey]
        came = inventory.came(begin, end)
        offered |= dict(
            files=len(there),
            files_during_the_run=came,
            packets=sum(found.packets or 0 for found in surveys),
            bytes=sum(found.bytes for found in surveys),
        )
        timely["the_recorder_went_on"] = went_on(came, seconds, site.file_seconds)
        gaps, dropped = inventory.gaps(), recorder_ledger.dropped(there)
    noted = recorder_traffic.book_of(receipt) if site.synthetic else root / "records"
    offered["bytes_of_the_lists"] = sum(path.stat().st_size for path in noted.iterdir())
    correct["the_workspace_is_intact"] = intact(args, root, site)
    try:
        found = audit(
            *(root, site, args.bin.resolve(), watch, written),
            seed=secrets.randbelow(2**32) if args.seed is None else args.seed,
            seconds=seconds,
        )
    except Exception as error:
        # Whatever the workspace says, the run ends with a receipt, and that does not pass.
        watch.errors[reason(getattr(error, "code", "internal_error"))] += 1
        found = None

    imported = figures(report, lists)
    every = collections.Counter()
    for person in people:
        every.update(unanswered(person.refused))
        every.update(person.short)
    times = {name: [t for person in people for t in person.times[name]] for name in ASKED}
    measured = {name: percentiles(times[name], every[name], "not_answered") for name in ASKED}
    decoding = report["decode_pending"] is not None
    how, finished = settled or (None, None)
    measured |= dict(
        # A wait begins when the writer gave the file its name, or when this check looked into
        # the folder for the last time before it saw the file.
        waits_begin_with="the_seal_of_the_writer" if site.synthetic else "the_look_before_it_came",
        most_files_waiting=max((row[1] for row in watch.behind), default=None),
        files_undecoded_at_the_end=behind[-1][2] if decoding and behind else None,
        seconds_to_finish_afterwards=round(finished - end, 1) if finished else None,
    )

    correct["everything_is_finished"] = settled is not None
    correct["nothing_is_left_undone"] = how == "complete"
    correct["nothing_holds_it_up"] = not (report["stopped_by"] or report["decode_error"])
    correct["no_file_is_refused"] = not imported["files_refused"]
    correct["no_file_changed_after_its_import"] = not imported["files_changed_later"]
    correct["no_file_came_too_late"] = not imported["files_too_late"]
    known = gaps is not None
    correct["missing_files_are_named"] = imported["files_missing"] == gaps if known else None
    if not site.synthetic:
        none = not (gaps or imported["files_missing"])
        correct["no_file_is_missing"] = none if known or not none else None
    correct |= complete(site, written, found, imported)
    incomplete, refused = (
        sum((getattr(person, name) for person in people), collections.Counter())
        for name in ("incomplete", "refused")
    )
    correct["every_search_is_complete"] = searches(site, times, incomplete, refused)
    correct["no_program_broke_off"] = not (
        watch.errors["internal_error"] or refused["person", "internal_error"]
    )
    correct["the_server_stopped_when_told"] = ended == 0

    for name, column, times_done in (
        ("importing_keeps_up", 1, watch.imported),
        ("decoding_keeps_up", 2, watch.done),
    ):
        at = next((t for t in times_done if t > end), None)
        left = None if at is None else at - end
        timely[name] = keeps_up(behind, begin, seconds, column, left, site.file_seconds)
    if not decoding:
        timely["decoding_keeps_up"] = NOT_APPLICABLE
    if not site.synthetic:
        wanted = recorder_contract.number(contract, "service", "people_at_the_same_time")
        if wanted is not None:
            timely["as_many_people_as_agreed"] = site.readers >= wanted

    for name, (waits, never) in (found["waits"] if found else {}).items():
        if name == "searchable" or decoding:
            measured["seconds_until_" + name] = percentiles(waits, never, "never")
    late = measured.get("seconds_until_searchable", {})
    measured["until_searchable_p95_seconds"] = waited = late.get("p95")
    if waited is not None and site.file_seconds:
        measured["until_searchable_p95_files"] = round(waited / site.file_seconds, 3)
    for name in ASKED:
        measured[name + "_p95_seconds"] = measured[name].get("p95")
    loss = lost_by_recorder(site, written, offered, dropped)
    measured |= {f"{name}_packets_per_million": each["per_million"] for name, each in loss.items()}
    measured |= dict(
        workspace_bytes=size.bytes,
        workspace_entries=size.entries,
        decoders=args.decoders,
        seconds_to_start_again=server.away and round(server.away, 1),
        server_memory_bytes=server.memory,
        memory_bytes_of_all_programs=server.together,
        largest_process_bytes=1024 * after.ru_maxrss,
        processor_seconds=round(used, 1),
    )
    missed = [name + "_p95_seconds" for name in ASKED if every[name]]
    if late.get("never"):
        missed += ["until_searchable_p95_seconds", "until_searchable_p95_files"]
    targets = judge(recorder_contract.agreed(contract), measured, missed, inapplicable(site))
    correct, timely = told(correct), told(timely)
    word, because = outcome(correct, timely, targets)
    questions = recorder_contract.open_questions(contract)
    return dict(
        schema=SCHEMA,
        outcome=word,
        because=because,
        profile=args.profile if site.synthetic else "recorder",
        contract_sha256=digest(contract),
        # A target counts only when the owner has set it.
        provisional=bool(questions),
        open_questions=len(questions),
        traffic="synthetic" if site.synthetic else "recorder",
        started=time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - time.monotonic() + begin)
        ),
        seconds=round(seconds, 1),
        build=build(args.bin),
        host=host(),
        offered=offered,
        lost_by_the_recorder=loss,
        imported=imported,
        left_undone=unfinished(report),
        compared=(found or {}).get("compared", {}),
        second_reader=(found or {}).get("second_reader"),
        seconds_to_compare=(found or {}).get("seconds"),
        why_a_search_of_everything_is_incomplete=(found or {}).get("why"),
        measured=measured,
        correctness=correct,
        performance=timely,
        targets=targets,
        refused_requests={f"{name}: {why}": n for (name, why), n in refused.items()},
        incomplete_searches={f"{name}: {why}": n for (name, why), n in incomplete.items()},
        follower_errors=dict(watch.errors),
    )


def _told_to_end(number, _):
    """Go through every `finally`, as after Ctrl-C, and let nothing more disturb that."""
    for each in ENDINGS:
        signal.signal(each, signal.SIG_IGN)
    raise SystemExit(128 + number)


# How a system or another program ends this one. After `nohup` the second one is ignored.
ENDINGS = signal.SIGTERM, signal.SIGHUP


def main():
    for each in ENDINGS:
        if signal.getsignal(each) == signal.SIG_DFL:
            signal.signal(each, _told_to_end)
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--bin", type=Path, required=True)
    p.add_argument("--scratch", type=Path, required=True, help="a directory with room for the run")
    p.add_argument("--contract", type=Path, default=PROFILES)
    p.add_argument("--profile", help="one of the profiles with synthetic traffic")
    p.add_argument("--factor", type=float, help="times the traffic of the profile")
    p.add_argument("--capture-root", type=Path)
    p.add_argument("--recorder", help="description of a real recorder, below --capture-root")
    p.add_argument("--readers", type=int, default=1, help="people, with --recorder")
    p.add_argument("--seconds", type=float, default=120)
    p.add_argument(
        "--disk-budget",
        type=int,
        default=20 << 30,
        help="for the workspace and for the lists of what was written",
    )
    p.add_argument("--seed", type=int, help="chooses the sample of messages of a long run")
    p.add_argument("--receipt", type=Path)
    helpers.option(p)
    args = p.parse_args()
    if (args.profile is None) == (args.recorder is None and args.capture_root is None):
        p.error("choose --profile, or --capture-root and --recorder")
    contract = recorder_contract.load(args.contract)
    args.scratch.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(args.scratch).free < 2 * args.disk_budget:
        p.error("--scratch needs twice the room of --disk-budget")
    root = Path(tempfile.mkdtemp(prefix="recorder-", dir=args.scratch))
    if args.receipt:
        # If this run breaks off, nobody should take the receipt of an earlier one for its own.
        args.receipt.unlink(missing_ok=True)
    try:
        receipt = run(args, contract, root)
    finally:
        shutil.rmtree(root)
    text = json.dumps(receipt, indent=2)
    if args.receipt:
        args.receipt.write_text(text + "\n")
    print(text)
    return 0 if receipt["outcome"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
