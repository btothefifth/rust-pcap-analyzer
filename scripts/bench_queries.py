"""Compare a pinned session workload. One backend per process, synthetic inputs only."""

import json
import platform
import resource
import statistics
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from pathlib import Path

from scripts import bench_search, demo, local_services, query_backends, session_reference
from scripts.demo import require
from tools.desktop.investigation.common import canonical, digest
from tools.desktop.investigation.repository import file_hash
from tools.desktop.investigation.session_index import observations
from tools.desktop.investigation.session_query import Plan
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
    return pin, rows, targets, workspace, data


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
    specs.update(
        sessions=dict(group_by="session"),
        rare=dict(
            where=dict(transport="tcp"), sort=dict(field="tcp_closed", direction="desc"), limit=2
        ),
        ipv6=dict(where=dict(initiator_ip="2001:db8::1")),
    )
    return {k: dict(snapshot=pin, **v) for k, v in specs.items()}


def timed(fn, *args):
    start = time.perf_counter_ns()
    result = fn(*args)
    return result, time.perf_counter_ns() - start


def check(db, plans, expected):
    latencies = {}
    for key, plan in plans.items():
        result, t = timed(db.run, plan)
        require(plan.page(result, expected[key]["coverage"]) == expected[key], "query_parity", key)
        latencies[key] = t
    return latencies


def audit(db, requests, expected, workspace, targets):
    checks = {}
    for key, request in requests.items():
        cursor = None
        for page in expected[key]:
            plan = Plan.parse(dict(request, cursor=cursor) if cursor else request)
            result = plan.page(db.run(plan), page["coverage"])
            require(result == page, "query_page", key)
            cursor = result["next_cursor"]
        require(cursor is None, "query_rows", key)
        checks[key] = len(expected[key])
    # Export through the links returned by this exact engine.
    evidence = []
    for target in targets:
        pin = requests["exact"]["snapshot"]
        plan = Plan.parse(dict(snapshot=pin, where=dict(session=target["identity"])))
        (hit,) = plan.page(db.run(plan), expected["exact"][0]["coverage"])["rows"]
        opened = workspace.call("open", dict(snapshot=pin, link=hit["link"]))
        require(
            opened["verification"] == "record_verified" and opened["bundles"],
            "fixture",
            "verification",
        )
        evidence.append(digest(opened))
    return dict(pages=checks, opened=evidence)


def concurrent_reads(db, plans, expected):
    queries = list(plans)[:10] * 4

    def read(key):
        return check(db, {key: plans[key]}, expected)[key]

    opening = time.perf_counter_ns()
    with (
        db.readers(4) if hasattr(db, "readers") else nullcontext(),
        ThreadPoolExecutor(max_workers=4) as pool,
    ):
        start = time.perf_counter_ns()
        samples = list(pool.map(read, queries))
        return dict(
            elapsed_ns=time.perf_counter_ns() - start, open_ns=start - opening, latencies_ns=samples
        )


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
    begin = time.process_time_ns()
    timings = {}
    pin, rows, targets, workspace, data = prepare(root, binary, scale, timings)
    requests = workload(pin, targets[0]["identity"])
    plans = {k: Plan.parse(r) for k, r in requests.items()}
    source, coverage = session_reference.native_rows(data)
    pages = {k: list(session_reference.pages(r, source, coverage)) for k, r in requests.items()}
    expected = {k: v[0] for k, v in pages.items()}
    report = dict(
        schema="pcap-evidence.session-benchmark.v2",
        revision=subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=Path(__file__).resolve().parent, timeout=5, text=True
        ).strip()
        if (demo.ROOT / ".git").exists()
        else None,
        implementation_sha256={
            p.name: file_hash(p)
            for p in (
                Path(__file__),
                Path(query_backends.__file__),
                Path(session_reference.__file__),
                *sorted((demo.ROOT / "tools/desktop/investigation").glob("session*.py")),
            )
        },
        successful=len(plans) * 9 + 40 + sum(len(v) for v in pages.values()) * 2 + len(plans) + 4,
        failure_count=0,
        rows_returned={k: sum(len(page["rows"]) for page in v) for k, v in pages.items()},
        backend=backend,
        scale=scale,
        platform=platform.platform(),
        python=platform.python_version(),
        controls=dict(warm_repeats=8, readers=4, cache="unchanged_host", volume="private"),
        workload=requests,
        reference_sha256=digest(source),
        coverage=coverage,
        binaries={name: file_hash(path) for name, path in workspace.native.paths.items()},
        source_files={
            str(path.relative_to(root)): file_hash(path)
            for path in sorted((root / "captures").rglob("*.pcap"))
        },
        workspace=timings,
        snapshot=pin,
        sessions=len(rows),
        rows_sha256=digest(rows),
        input_bytes=len(canonical(rows)),
    )
    if backend.startswith(("duckdb", "parquet")):
        import duckdb

        report["version"] = duckdb.__version__
    if backend.startswith("sqlite"):
        import sqlite3

        report["version"] = sqlite3.sqlite_version
    remote = query_backends.REMOTE.get(backend)
    if remote:
        report["image"] = local_services.IMAGES[remote]
    report["full_sha256"] = digest(pages)
    report["reference_bytes"] = len(canonical(pages))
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
                elif remote == "search":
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
            report["audit"] = audit(db, requests, pages, workspace, targets)
            trials = [
                check(db, dict(reversed(plans.items())) if n % 2 else plans, expected)
                for n in range(8)
            ]
            report["warm_medians_ns"] = {k: statistics.median(t[k] for t in trials) for k in plans}
            report["trials_ns"] = trials
            report["parallel"] = concurrent_reads(db, plans, expected)
            report["index_bytes"] = db.size()
            if hasattr(db, "explain"):
                report["plans"] = {
                    key: db.explain(plans[key])
                    for key in ("selective", "endpoint", "interval", "groups", "exact")
                }
            if hasattr(db, "metrics"):
                report["layout"] = db.metrics()
            if not remote:
                report["files"] = {
                    p.name: dict(
                        bytes=p.stat().st_size,
                        allocated=p.stat().st_blocks * 512,
                        sha256=file_hash(p),
                    )
                    for p in root.iterdir()
                    if p.is_file()
                }
            else:
                report["service_bodies"] = db.client.metrics() if remote != "postgres" else None
            if remote:
                report["container_peak_bytes"] = memory_peak(db.client)
        start = time.perf_counter_ns()
        with open_db(volume, False) as reopened:
            report["reopen_ns"] = time.perf_counter_ns() - start
            report["after_restart_ns"] = check(reopened, plans, expected)
            require(
                audit(reopened, requests, pages, workspace, targets) == report["audit"],
                "recovery",
                "contents",
            )
    report["client_cpu_ns"] = time.process_time_ns() - begin
    report["client_peak_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    report["result_sha256"] = digest(expected)
    return report


def main():
    parser = demo.common_parser(__doc__)
    parser.add_argument("--scratch", required=True, type=Path)
    parser.add_argument("backend", choices=(*query_backends.EMBEDDED, *query_backends.REMOTE))
    parser.add_argument("--scale", type=int, choices=range(1, 7), default=1)
    args = parser.parse_args()
    demo.preflight(args.bin, args.scratch, args.external_bytes, reserve=4 << 30)
    with tempfile.TemporaryDirectory(dir=args.scratch) as folder:
        print(json.dumps(run(Path(folder), args.bin, args.backend, args.scale)))


if __name__ == "__main__":
    main()
