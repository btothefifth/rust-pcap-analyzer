"""Compare a pinned session workload. One backend per process, synthetic inputs only."""

import json
import resource
import statistics
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from pathlib import Path

from scripts import bench_search, demo, local_services, query_backends
from scripts.demo import require
from tools.desktop.investigation.common import canonical, digest
from tools.desktop.investigation.session_index import observations
from tools.desktop.investigation.session_query import PAGE_SIZE, Plan
from tools.desktop.workspace import Workspace


def prepare(root, binary, scale=1, timings=None):
    source = root / "captures"
    source.mkdir()
    targets = [demo.fixture(source, name) for name in ("modbus", "dnp3")]
    bench_search.generate(source, bench_search.UDP_PACKETS)
    workspace = Workspace(root / "ws", source, binary, max_bytes=512 << 20)
    workspace.call("init", {})
    start = time.perf_counter_ns()
    for n in range(scale):
        request = dict(path="1.pcap")
        if n:
            request["capture_point"] = f"observation-{n}"
        workspace.call("import", request)
    for name in ("modbus/chain.json", "dnp3/chain.json"):
        workspace.call("import", dict(path=name))
    pin = workspace.call("refresh", {})["snapshot"]
    ready = time.perf_counter_ns()
    query = dict(snapshot=pin, where={"transport": "tcp"})
    first, elapsed = timed(workspace.call, "search-sessions", query)
    require(len(first["rows"]) == 8 + scale, "workspace", "tcp")
    warm = []
    for _ in range(5):
        again, ns = timed(workspace.call, "search-sessions", query)
        require(again == first, "workspace", "warm")
        warm.append(ns)
    if timings is not None:
        timings.update(import_and_refresh_ns=ready - start, first_ns=elapsed, warm_ns=warm)
    _, data = workspace.repo.open_snapshot(workspace.repo.load(), pin)
    rows = list(observations(data, workspace.native.flag))
    require(len(rows) == 2443 * scale + 10, "fixture", "sessions")
    for target in targets:
        page = workspace.call(
            "search-sessions", dict(snapshot=pin, where=dict(session=target["identity"]))
        )
        (hit,) = page["rows"]
        require(int(hit["frame_count"]) == len(target["packets"]), "fixture", "rotated")
        workspace.call("open", dict(snapshot=pin, link=hit["link"]))
    return pin, rows, targets[0]["identity"]


def workload(pin, target):
    specs = dict(
        exact=dict(where=dict(session=target)),
        selective=dict(where=dict(transport="tcp", responder_port=502)),
        endpoint=dict(
            where={"or": [dict(initiator_ip="192.0.2.2"), dict(responder_ip="192.0.2.2")]},
            sort=dict(field="frame_count", direction="desc"),
        ),
        interval=dict(
            where=dict(first_ns_lt="1700000001000000000", last_ns_ge="1700000000000000000")
        ),
        groups=dict(group_by="transport"),
        unknown=dict(group_by="tcp_closed"),
        negation=dict(where={"not": {"or": [{"tcp_closed": True}, {"frame_count_lt": "2"}]}}),
        missing=dict(where=dict(tcp_closed=None), group_by="responder_port"),
        absent=dict(where={"not": {}}),
        all_rows={},
    )
    return {k: Plan.parse(dict(snapshot=pin, **v)) for k, v in specs.items()}


def timed(fn, *args):
    start = time.perf_counter_ns()
    result = fn(*args)
    return result, time.perf_counter_ns() - start


def check(db, plans, expected):
    latencies = {}
    for key, plan in plans.items():
        result, t = timed(db.run, plan)
        require(plan.page(result, {}) == expected[key], "query_parity", key)
        latencies[key] = t
    return latencies


def audit(db, plans, expected):
    page = plans["all_rows"]
    seen = []
    while True:
        result = page.page(db.run(page), {})
        seen.extend(result["rows"])
        require(len(seen) <= len(expected), "query_rows", "overflow")
        if not result["next_cursor"]:
            break
        page = Plan.parse(dict(snapshot=page.snapshot, cursor=result["next_cursor"]))
    require(seen == expected, "query_rows", "contents")
    return digest(seen)


def concurrent_reads(db, plans, expected):
    queries = list(plans) * 4

    def read(key):
        return check(db, {key: plans[key]}, expected)[key]

    with ThreadPoolExecutor(max_workers=4) as pool:
        start = time.perf_counter_ns()
        samples = list(pool.map(read, queries))
        return dict(elapsed_ns=time.perf_counter_ns() - start, latencies_ns=samples)


def memory_peak(client):
    pid = local_services.podman("inspect", "--format", "{{.State.Pid}}", client.container)
    require(pid.isdecimal(), "service_pid", "podman")
    for line in Path("/proc", pid, "cgroup").read_text().splitlines():
        if line.startswith("0::/"):
            path = Path("/sys/fs/cgroup") / line[4:] / "memory.peak"
            if path.is_file() and client.container[:12] in str(path):
                return int(path.read_text())
    return None


def run(root, binary, backend, scale=1):
    timings = {}
    pin, rows, target = prepare(root, binary, scale, timings)
    plans = workload(pin, target)
    report = dict(
        backend=backend,
        workspace=timings,
        snapshot=pin,
        sessions=len(rows),
        rows_sha256=digest(rows),
        input_bytes=len(canonical(rows)),
    )
    if backend == "duckdb":
        import duckdb

        report["version"] = duckdb.__version__
    if backend == "sqlite":
        import sqlite3

        report["version"] = sqlite3.sqlite_version
    remote = backend in ("search", "column")
    if remote:
        report["image"] = local_services.IMAGES[backend]
    # Use separate storage for the oracle and each tested index.
    oracle = root / "reference"
    oracle.mkdir()
    with query_backends.embedded("sqlite", oracle, rows) as db:
        expected = {k: p.page(db.run(p), {}) for k, p in plans.items()}
    whole = []
    ordered = sorted(rows)
    for start in range(0, len(rows), PAGE_SIZE):
        whole.extend(plans["all_rows"].page(ordered[start : start + PAGE_SIZE], {})["rows"])
    require(
        len(expected["exact"]["rows"]) == 1
        and expected["groups"]["rows"]
        == [dict(value="tcp", sessions=8 + scale), dict(value="udp", sessions=2442 * scale + 2)],
        "fixture",
        "counts",
    )

    @contextmanager
    def open_db(volume, load):
        if remote:
            with query_backends.server(backend, volume) as db:
                if load:
                    _, report["load_ns"] = timed(db.load, rows)
                elif backend == "search":
                    _, health = db.client.json(
                        "GET", "/_cluster/health/sessions?wait_for_status=green&timeout=20s"
                    )
                    require(
                        not health["timed_out"] and health["active_primary_shards"] == 1,
                        "recovery_timeout",
                        "search",
                    )
                yield db
        else:
            start = time.perf_counter_ns()
            with query_backends.embedded(backend, root, rows if load else None) as db:
                if load:
                    report["load_ns"] = time.perf_counter_ns() - start
                yield db

    with local_services.data_volume(True) if remote else nullcontext(None) as volume:
        with open_db(volume, True) as db:
            report["first_ns"] = check(db, plans, expected)
            report["full_sha256"] = audit(db, plans, whole)
            trials = [check(db, plans, expected) for _ in range(8)]
            report["warm_medians_ns"] = {k: statistics.median(t[k] for t in trials) for k in plans}
            report["trials_ns"] = trials
            report["parallel"] = concurrent_reads(db, plans, expected)
            report["index_bytes"] = db.size()
            if remote:
                report["container_peak_bytes"] = memory_peak(db.client)
        start = time.perf_counter_ns()
        with open_db(volume, False) as reopened:
            report["reopen_ns"] = time.perf_counter_ns() - start
            report["after_restart_ns"] = check(reopened, plans, expected)
            require(audit(reopened, plans, whole) == report["full_sha256"], "recovery", "contents")
    report["client_peak_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    report["result_sha256"] = digest(expected)
    return report


def main():
    parser = demo.common_parser(__doc__)
    parser.add_argument("--scratch", required=True, type=Path)
    parser.add_argument("backend", choices=("sqlite", "duckdb", "column", "search"))
    parser.add_argument("--scale", type=int, choices=range(1, 7), default=1)
    args = parser.parse_args()
    demo.preflight(args.bin, args.scratch, args.external_bytes, reserve=4 << 30)
    with tempfile.TemporaryDirectory(dir=args.scratch) as folder:
        print(json.dumps(run(Path(folder), args.bin, args.backend, args.scale)))


if __name__ == "__main__":
    main()
