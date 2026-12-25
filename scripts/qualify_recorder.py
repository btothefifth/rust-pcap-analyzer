#!/usr/bin/env python3
"""Follow a recorder with the desktop server while people use it, and compare what was measured
with the targets in docs/product/qualification.json. See docs/product/READINESS.md.

    python3 -B -m scripts.qualify_recorder --bin target/release --scratch DIR --profile mixed
    python3 -B -m scripts.qualify_recorder --bin target/release --scratch DIR \\
        --capture-root ROOT --recorder line4/recorder.json --seconds 86400

The first form makes its own traffic. The second one follows a real recorder. The receipt has
counts, times and reasons, and no address, file name or content."""

import argparse
import collections
import hashlib
import http.client
import json
import math
import multiprocessing
import os
import platform
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from scripts import recorder_traffic
from tools.desktop.investigation import helpers
from tools.desktop.investigation.common import BINARIES, digest
from tools.desktop.storage import census

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ROOT / "docs/product/qualification.json"
SCHEMA = "pcap-evidence.qualification-receipt.v1"
BUDGET = "budget_exhausted"
MINUTE = 60 * 10**9
# The desktop searches with these.
LIMITS = dict(candidates=4096, rows=16384)
# How long the follower may take to finish after the last file, and one request.
DRAIN, PATIENCE = 900, 180
PAGE = os.sysconf("SC_PAGE_SIZE")
ASKED = ("session_page", "open", "search", "repeated_search")


def percentiles(values, refused=0):
    """A request that got no answer counts as slower than all others, so a percentile that falls
    on one is None."""
    values = [round(value, 3) for value in sorted(values)]
    total = len(values) + refused
    if not total:
        return dict(count=0)
    places = {f"p{p}": max(0, math.ceil(p * total / 100) - 1) for p in (50, 95, 99)}
    found = {name: values[at] if at < len(values) else None for name, at in places.items()}
    longest = values[-1] if values else None
    return dict(count=total, **found, longest=longest) | (dict(refused=refused) if refused else {})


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
        self.start()

    def start(self):
        with self.log.open("ab") as log:
            self.process = subprocess.Popen(
                self.command, cwd=ROOT, stdout=subprocess.PIPE, stderr=log, text=True
            )
        address, _, self.token = self.process.stdout.readline().strip().partition("/#token=")
        if not self.token:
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
            answer = json.loads(connection.getresponse().read())
        finally:
            connection.close()
        if "error" in answer and "action" in answer:
            raise Refused(answer["error"])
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
        self.process.kill()
        self.process.wait()
        self.process.stdout.close()
        self.start()

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        try:
            return self.process.wait(60)
        except subprocess.TimeoutExpired:
            self.process.kill()
            return self.process.wait()
        finally:
            self.process.stdout.close()


class Watch:
    """Ask for the status all the time, and note when each file could first be searched."""

    def __init__(self, server):
        self.server = server
        self.report = None
        self.searchable, self.decoded = {}, {}
        self.behind = []
        # When a report said that no file is left to import, and two in a row that nothing is.
        self.imported, self.idle = [], []
        self.errors = collections.Counter()

    def look(self):
        self.server.look()
        try:
            (row,) = self.server.ask("recorders")["recorders"]
        except (OSError, http.client.HTTPException):
            return
        report = row["report"]
        if not report:
            return
        told = time.monotonic() - row["seconds_since_report"]
        if report["error"]:
            self.errors[report["error"]["error"]] += 1
        if report.get("files") is None:
            return
        now = time.monotonic()
        self.report = report
        for name, seen in (("searchable", self.searchable), ("decoded", self.decoded)):
            place = report[name + "_through"]
            if type(place) is int and place not in seen:
                seen[place] = now
        self.behind.append((now, report["pending"]["files"], report["decode_pending"] or 0))
        if report["condition"] != "importing" and not report["error"]:
            if not self.imported or told > self.imported[-1] + 0.5:
                self.imported.append(told)
        if (
            report["condition"] not in ("current", "waiting")
            or report["more"]
            or (report["decode_pending"] and not report["decode_storage_full"])
        ):
            self.idle = []
        elif not self.idle or told > self.idle[-1] + 0.5:  # Not the same report again.
            self.idle.append(told)

    def settled(self, end):
        """When nothing was left to do. A step can have begun before the end and tell of it
        afterwards, so a second report must say the same."""
        idle = [told for told in self.idle if told > end]
        return idle[0] if len(idle) > 1 else None


class Person(threading.Thread):
    """Look at the newest sessions, open one, and search the last minute of one device twice."""

    def __init__(self, watch, times, errors, incomplete, stopped):
        super().__init__(daemon=True)
        self.watch, self.times, self.errors = watch, times, errors
        self.incomplete, self.stopped = incomplete, stopped

    def timed(self, name, operation, **request):
        start = time.monotonic()
        try:
            answer = self.watch.server.ask(operation, **request)
        except Refused as reason:
            self.errors[name, str(reason)] += 1
        except (OSError, http.client.HTTPException):
            self.errors[name, "unreachable"] += 1
        else:
            self.times[name].append(time.monotonic() - start)
            return answer
        return None

    def run(self):
        while not self.stopped.wait(1):
            report = self.watch.report
            if not report or not report["snapshot"]:
                continue
            self.look(report)

    def look(self, report):
        newest = dict(field="last_ns", direction="desc")
        page = self.timed(
            "session_page", "search-sessions", snapshot=report["snapshot"], limit=50, sort=newest
        )
        if not page or not page["rows"]:
            return
        decoded = report["decoded_snapshot"]
        if not decoded:
            self.timed("open", "open", snapshot=report["snapshot"], link=page["rows"][0]["link"])
            return
        port = dict(responder_port=recorder_traffic.MODBUS)
        polled = self.timed(
            "session_page", "search-sessions", snapshot=decoded, limit=50, sort=newest, where=port
        )
        if not polled or not polled["rows"]:
            return
        row = polled["rows"][len(self.times["search"]) % len(polled["rows"])]
        end = int(row["last_ns"]) + 1
        selector, where = period(end - MINUTE, end)
        request = dict(
            snapshot=decoded,
            mode="complete",
            page_size=50,
            include_quality=False,
            include_sessions=False,
            selector=dict(address=row["responder_ip"], port=recorder_traffic.MODBUS, **selector),
            where=where,
            limits=LIMITS,
        )
        found = self.timed("search", "search-transactions", **request)
        if found:
            self.timed("repeated_search", "search-transactions", **request)
            self.incomplete.update(why for why in found["reasons"] if why != BUDGET)
            self.incomplete.update(f"{BUDGET}: {name}" for name in found["exhausted"])
        if found and found["rows"]:
            first = found["rows"][0]
            request = {k: first[k] for k in ("session", "part", "bundle_sha256") if first.get(k)}
            self.timed("open", "open-job", snapshot=decoded, key=first["analysis_key"], **request)


def counted(server, snapshot):
    """Every packet is in a session or in the list of those that are in none."""
    total, cursor = 0, {}
    while True:
        page = server.ask("search-sessions", snapshot=snapshot, limit=100, **cursor)
        total += sum(int(row["frame_count"]) for row in page["rows"])
        if not page["next_cursor"]:
            break
        cursor = dict(cursor=page["next_cursor"])
    return dict(sessions=page["coverage"]["sessions"], packets_in_sessions=total)


def period(start, end):
    """Choose the connections of a period and, of these, only the rows of that period."""
    start, end = str(start), str(end)
    return dict(time_ns=[start, end]), dict(request_time_ns_ge=start, request_time_ns_lt=end)


def polls(server, snapshot, begin, seconds, per_second):
    """Count the polls of the whole run that have their answer, some thousands at a time."""
    step = math.ceil(4000 / per_second * 1e9)
    found, reasons = 0, set()
    for at in range(begin, begin + math.ceil((seconds + 1) * 1e9), step):
        selector, where = period(at, at + step)
        page = server.ask(
            "search-transactions",
            snapshot=snapshot,
            mode="complete",
            relation="exchanges",
            page_size=1,
            include_quality=False,
            include_sessions=False,
            limits=dict(LIMITS, replay_jobs=512, time_ms=120000),
            selector=dict(port=recorder_traffic.MODBUS, **selector),
            where=dict(where, outcome="answered"),
        )
        found += page["counts"]["matched"]
        reasons.update(page["reasons"])
    return dict(polls=found, why_incomplete=sorted(reasons))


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


def keeps_up(rows, begin, seconds, column, left, file_seconds):
    """Whether no more files wait in the last quarter of a run than in the second one, except
    for one that has just come, and what was left at the end was soon done. `left` is how long
    that took: a program that is too slow by a tenth needs a tenth of the run."""
    means = []
    for quarter in (1, 3):
        first = begin + quarter * seconds / 4
        found = [row[column] for row in rows if first <= row[0] < first + seconds / 4]
        means.append(sum(found) / len(found) if found else 0)
    # The follower looks for files every two seconds.
    allowed = max(seconds / 20, file_seconds or 0, 5)
    return means[1] <= means[0] + 1 and left is not None and left <= allowed


def judge(targets, measured, refused=(), without=()):
    """A target that was not measured is never met, and one that most requests of its kind did
    not reach is missed. `without` names those that the traffic of a profile cannot have."""
    rows = []
    for name, most in targets.items():
        value = measured.get(name)
        if name in without:
            result = "not_applicable"
        elif value is None:
            result = "missed" if name in refused else "not_measured"
        else:
            result = "met" if value <= most else "missed"
        rows.append(dict(target=name, at_most=most, measured=value, result=result))
    return rows


def agreed(contract):
    """The targets, with what the owner of the network has set."""
    limit = contract["owner"].get("service", {}).get("seconds_until_searchable")
    return contract["targets"] | ({} if limit is None else dict(until_searchable_p95_seconds=limit))


def inapplicable(profile):
    """Without decoding there is nothing to search for. A file that comes late on purpose is
    not one that the program was slow with."""
    names = [] if profile["decode"] else ["repeated_search_p95_seconds"]
    if any(profile.get(name) for name in ("late_every", "missing_every", "damaged_every")):
        names += ["until_searchable_p95_files", "until_searchable_p95_seconds"]
    return names


def written(path):
    """What the writer says about its files and, once it is done, about itself."""
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    return rows, rows.pop() if rows and "files" in rows[-1] else {}


def compare(rows, offered, imported, watch, measured, checks, found):
    """Hold the writer's own list against what the server imported."""
    given = [row for row in rows if row["fault"] != "missing"]
    checks["every_file_is_imported"] = imported["files"] == len(given)
    checks["every_packet_is_imported"] = imported["packets"] == sum(r["packets"] for r in given)
    checks["missing_files_are_named"] = imported["files_missing"] == len(rows) - len(given)
    checks["the_writer_kept_time"] = max(row["behind"] for row in rows) < 1

    def waits(seen):
        # The status names the last of the files that came together.
        found = []
        for row in rows:
            if row["sealed"] is not None:
                later = [t for place, t in seen.items() if place >= row["file"]]
                if later:
                    found.append(min(later) - row["sealed"])
        return percentiles(found)

    measured["seconds_until_searchable"] = waits(watch.searchable)
    if watch.decoded:
        measured["seconds_until_decoded"] = waits(watch.decoded)
    if found:
        lost = offered["polls_in_missing_files"]
        checks["every_poll_is_found"] = found["polls"] == offered["polls"] - lost


def run(args, contract, root):
    synthetic = args.recorder is None
    profile = contract["profiles"][args.profile] if synthetic else dict(readers=args.readers)
    file_seconds = (
        profile["file_seconds"]
        if synthetic
        else contract["owner"].get("traffic", {}).get("file_seconds")
    )
    factor = args.factor or contract["headroom"]
    captures, description = args.capture_root, args.recorder
    receipt = root / "written.jsonl"
    writer = None
    if synthetic:
        captures, description = root / "captures", "recorder.json"
        captures.mkdir()
        described = dict(
            schema="pcap-evidence.recorder.v1",
            capture_point="synthetic",
            recording="run",
            files="{n}.pcap",
            sealed="renamed",
            first=1,
            missing_after=4,
        )
        if profile["decode"]:
            described["decode"] = [recorder_traffic.MODBUS]
        (captures / description).write_text(json.dumps(described))
        writer = multiprocessing.get_context("spawn").Process(
            target=recorder_traffic.write,
            args=(captures, receipt, profile, factor, args.seconds),
        )
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    server = Server(
        args.bin.resolve(),
        root,
        captures.resolve(),
        description,
        args.disk_budget,
        args.decoders,
    )
    watch, stopped = Watch(server), threading.Event()
    times = collections.defaultdict(list)
    errors, incomplete = collections.Counter(), collections.Counter()
    people = [Person(watch, times, errors, incomplete, stopped) for _ in range(profile["readers"])]
    killed = not profile.get("kill")
    begin = time.monotonic()
    try:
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
        end = time.monotonic()
        seconds = end - begin
        behind = watch.behind[:]
        stopped.set()
        for person in people:
            person.join()
        while not watch.settled(end) and time.monotonic() - end < DRAIN:
            watch.look()
            time.sleep(0.1)
        finished = watch.settled(end)
        report, checks = watch.report, {}
        if report is None:
            raise RuntimeError("nothing was imported: " + str(dict(watch.errors)))
        imported = dict(
            files=report["files"],
            packets=report["packets"],
            files_missing=report["missing"]["count"],
            files_refused=report["refused"]["count"],
            files_changed_later=report["changed_after_import"]["count"],
            files_too_late=report["too_late"]["count"],
            packets_dropped_by_recorder=(report["packets_dropped_by_recorder"] or {}).get(
                "packets"
            ),
            packets_cut_by_snaplen=report["packets_cut_by_snaplen"],
        )
        decoding = report["decode_pending"] is not None
        refused = collections.Counter()
        for (name, _), number in errors.items():
            refused[name] += number
        measured = dict(
            **{name: percentiles(times[name], refused[name]) for name in ASKED},
            seconds_until_searchable={
                k: v for k, v in report["seconds_to_searchable"].items() if k != "files"
            },
            most_files_waiting=max(row[1] for row in watch.behind),
            files_undecoded_at_the_end=behind[-1][2] if decoding and behind else None,
            seconds_to_finish_afterwards=round(finished - end, 1) if finished else None,
        )
        checks["everything_is_finished"] = finished is not None
        imported_at = next((told for told in watch.imported if told > end), None)
        for name, column, at in (
            ("importing_keeps_up", 1, imported_at),
            *([("decoding_keeps_up", 2, finished)] if decoding else []),
        ):
            left = None if at is None else at - end
            checks[name] = keeps_up(behind, begin, seconds, column, left, file_seconds)
        # An answer that says it lacks something may have come too easily.
        checks["every_search_fits_its_limits"] = not any(BUDGET in why for why in incomplete)
        imported["stopped_by"] = (report["stopped_by"] or {}).get("reason")
        checks["nothing_holds_it_up"] = not (report["stopped_by"] or report["decode_error"])
        checks["no_file_is_refused"] = not imported["files_refused"]
        checks["no_file_changed_after_its_import"] = not imported["files_changed_later"]
        checks["no_file_came_too_late"] = not imported["files_too_late"]
        if not synthetic:
            checks["no_file_is_missing"] = not imported["files_missing"]
            people_wanted = contract["owner"].get("service", {}).get("people_at_the_same_time")
            if people_wanted is not None:
                checks["as_many_people_as_agreed"] = profile["readers"] >= people_wanted
        try:
            imported |= counted(server, report["snapshot"])
            unassigned = len(server.ask("unassigned", snapshot=report["snapshot"])["rows"])
            imported["packets_in_none"] = unassigned
            checks["every_packet_is_in_a_list"] = (
                imported["packets_in_sessions"] + unassigned == imported["packets"]
            )
        except Refused as reason:
            errors["count", str(reason)] += 1
            checks["every_packet_is_in_a_list"] = False
        found = None
        if synthetic and report["decoded_snapshot"]:
            begun = written(receipt)[1]["began_ns"]
            per_second = factor * sum(
                spec["per_second"] for spec in profile["traffic"] if spec["kind"] == "modbus"
            )
            found = polls(server, report["decoded_snapshot"], begun, seconds, per_second)
            measured["polls_found"] = found["polls"]
            measured["why_a_search_of_everything_is_incomplete"] = found["why_incomplete"]
    finally:
        stopped.set()
        if writer and writer.is_alive():
            writer.terminate()
        ended = server.stop()
        if writer and writer.pid:
            writer.join()
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    used = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    offered = None
    if synthetic:
        rows, of_writer = written(receipt)
        used -= of_writer.get("processor_seconds", 0)
        total = {k: sum(row[k] for row in rows) for k in ("packets", "bytes")}
        # A PCAP file has 24 bytes at its beginning, and 16 for each packet.
        on_the_wire = total["bytes"] - 24 * len(rows) - 16 * total["packets"]
        offered = dict(
            files=len(rows),
            **total,
            polls=sum(row["taken"].get("modbus", 0) for row in rows),
            polls_in_missing_files=sum(
                row["taken"].get("modbus", 0) for row in rows if row["fault"] == "missing"
            ),
            packets_per_second=round(total["packets"] / seconds),
            megabits_per_second=round(8 * on_the_wire / seconds / 1e6, 2),
            factor=factor,
            faults=collections.Counter(row["fault"] for row in rows if row["fault"]),
        )
        compare(rows, offered, imported, watch, measured, checks, found)
    # For a real recorder this begins when the follower first sees a file, up to two seconds after
    # it was finished.
    waited = measured["seconds_until_searchable"].get("p95")
    measured["until_searchable_p95_seconds"] = waited
    if waited is not None and file_seconds:
        measured["until_searchable_p95_files"] = round(waited / file_seconds, 3)
    for name in ASKED:
        measured[name + "_p95_seconds"] = measured[name].get("p95")
    size = census(root / "workspace")
    measured |= dict(
        workspace_bytes=size.bytes,
        workspace_entries=size.entries,
        decoders=args.decoders,
        server_memory_bytes=server.memory,
        memory_bytes_of_all_programs=server.together,
        largest_process_bytes=1024 * after.ru_maxrss,
        processor_seconds=round(used, 1),
    )
    verified = subprocess.run(
        [
            *(sys.executable, "-B", "-m", "tools.desktop.workspace"),
            *("--workspace", str(root / "workspace"), "--capture-root", str(captures)),
            *("--bin-dir", str(args.bin.resolve()), "verify-workspace", "{}"),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    checks["the_workspace_is_intact"] = (
        verified.returncode == 0 and json.loads(verified.stdout)["intact"]
    )
    checks["the_server_stopped_when_told"] = ended == 0
    targets = judge(
        agreed(contract),
        measured,
        [name + "_p95_seconds" for name in ASKED if refused[name]],
        inapplicable(profile) if synthetic else (),
    )
    return dict(
        schema=SCHEMA,
        profile=args.profile if synthetic else "recorder",
        contract_sha256=digest(contract),
        # A target counts only when the owner has set it.
        provisional=any(
            value is None for part in contract["owner"].values() for value in part.values()
        ),
        traffic="synthetic" if synthetic else "recorder",
        started=time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - time.monotonic() + begin)
        ),
        seconds=round(seconds, 1),
        build=build(args.bin),
        host=host(),
        offered=offered,
        imported=imported,
        measured=measured,
        checks=checks,
        targets=targets,
        refused_requests={f"{name}: {reason}": n for (name, reason), n in errors.items()},
        incomplete_searches=dict(incomplete),
        follower_errors=dict(watch.errors),
        passed=all(checks.values())
        and all(row["result"] in ("met", "not_applicable") for row in targets),
    )


def load(path):
    contract = json.loads(path.read_text())
    if contract.get("schema") != "pcap-evidence.qualification-profile.v1":
        raise ValueError("not a qualification profile")
    return contract


def main():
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
    p.add_argument("--disk-budget", type=int, default=20 << 30)
    p.add_argument("--receipt", type=Path)
    helpers.option(p)
    args = p.parse_args()
    if (args.profile is None) == (args.recorder is None and args.capture_root is None):
        p.error("choose --profile, or --capture-root and --recorder")
    contract = load(args.contract)
    args.scratch.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(args.scratch).free < 2 * args.disk_budget:
        p.error("--scratch needs twice the room of --disk-budget")
    root = Path(tempfile.mkdtemp(prefix="recorder-", dir=args.scratch))
    try:
        receipt = run(args, contract, root)
    finally:
        shutil.rmtree(root)
    text = json.dumps(receipt, indent=2)
    if args.receipt:
        args.receipt.write_text(text + "\n")
    print(text)
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
