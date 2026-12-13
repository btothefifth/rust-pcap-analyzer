"""Qualify the desktop's actual worker, archive and browser on the fixed mixed capture."""

import argparse
import hashlib
import json
import os
import platform
import sqlite3
import subprocess
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from scripts import bench, demo
from tools.desktop import (
    compact,
    event_archive,
    event_build,
    frames,
    observed_protocols,
    quick,
    store,
)
from tools.desktop.server import Manager, Server
from tools.desktop.storage import census
from tools.evidence import index

EXPECTED = "cd8f6858fe040e621938f2f316dae7634643bb3a056f544d7c567a62509f3b29"
MIB = 1 << 20
RUN = "b" * 32
WORKLOAD = dict(
    source_sha256=EXPECTED,
    packets=13152,
    events=44406,
    profile="ics-full",
    desktop_mib=768,
    storage_targets=[5_000_000, 10_000_000, 50_000_000],
    time_targets_ms=dict(first_frame=500, first_miss=50, standalone=3000),
    cache="fresh process with warm filesystem permitted",
    readers=1,
)


def require(value, field):
    if not value:
        raise ValueError(field)


def timed(operation):
    begin = time.perf_counter_ns()
    result = operation()
    return result, (time.perf_counter_ns() - begin) / 1e6


def browser(root, binary, layout, *, fail=False, cancel=False):
    budget = (32 if fail and layout == "compact" else 768) * MIB
    with tempfile.TemporaryDirectory(dir=root) as name:
        workspace = Path(name)
        manager = Manager(root / "captures", workspace, engine=binary, disk_budget=budget)
        try:
            with Server(("127.0.0.1", 0), manager) as server:
                thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
                thread.start()
                try:
                    scenario = dict(
                        layout=layout,
                        fail=fail,
                        packets=66,
                        pause=layout == "progressive",
                        cancel=cancel,
                    )
                    result = subprocess.run(
                        ["node", Path(__file__).with_name("test_browser.cjs")],
                        input=json.dumps(
                            dict(origin=server.origin, token=server.token, storage=scenario)
                        ),
                        text=True,
                        check=True,
                        capture_output=True,
                        timeout=90,
                    )
                except subprocess.CalledProcessError as error:
                    raise RuntimeError(error.stderr[:600]) from None
                finally:
                    server.shutdown()
                    thread.join(5)
        finally:
            manager.close()
        lines = result.stdout.splitlines()
        status = json.loads(next(workspace.glob("runs/*/state.json")).read_bytes())
        require(
            status["state"] == ("failed" if fail else "cancelled" if cancel else "complete"),
            "terminal",
        )
        if fail and layout == "legacy":
            require(status["error_code"] == "SQLITE_FULL", "legacy cause")
        if fail and layout == "compact":
            require(status["error_code"] == "native_output_budget", "compact refusal")
        if not (fail or cancel) and layout != "quick":
            require(
                status["events"] == "44406" and status["source_sha256"] == EXPECTED,
                "browser binding",
            )
            folder = workspace / "runs" / status["id"]
            require(
                event_archive.export(folder, root / "captures/mixed.pcap", max_bytes=128 * MIB)
                == status["archive"],
                "completed browser archive",
            )
        return dict(
            scenario=scenario,
            timing=json.loads(lines[0]),
            runtime=lines[-1],
            status=status,
            retained=census(workspace).bytes,
        )


def worker_trial(root, source, binary):
    with tempfile.TemporaryDirectory(dir=root) as name:
        manager = Manager(source.parent, Path(name), engine=binary, disk_budget=768 * MIB)
        try:
            job = manager.start(source.name, "rust", "ics-full", "quick")["id"]
            require(manager.children[job].wait(timeout=45) == 0, "quick")
            status = manager.status(job)
            view = status["preview"]
            require(view["packets"] == "13152" and view["source_sha256"] == EXPECTED, "preview")
            start = census(manager.workspace).bytes
            first = quick.page(manager.path(job), source, view["snapshot"], frame="1")["rows"][0]
            with source.open("rb") as handle:
                handle.seek(int(first["source_start"]))
                require(handle.read(first["bytes"]).hex() == first["hex"], "original frame")
            trials = []
            for hit in (False, True):
                response, elapsed = timed(
                    lambda: quick.decode(manager, job, view["snapshot"], first["session"])
                )
                require(
                    response["cache_hit"] == hit and response["packets"] == 66, "selected session"
                )
                trials.append(
                    dict(elapsed_ms=elapsed, cache_hit=hit, bytes=census(manager.workspace).bytes)
                )
            require(trials[0]["bytes"] == trials[1]["bytes"], "duplicate replay")
            return dict(initial=start, indexed_seconds=status["indexed_seconds"], replay=trials)
        finally:
            manager.close()


def prepare_control(run, source, binary):
    log = run / "events.ndjson"
    with log.open("xb") as out:
        subprocess.run(
            [
                binary,
                "analyze",
                source,
                "--profile",
                "ics-full",
                "--format",
                "ndjson",
                "--run-id",
                RUN,
                "--max-source-bytes",
                str(2 * MIB),
                "--max-packets",
                str(WORKLOAD["packets"]),
                "--max-output-bytes",
                str(201293824),
            ],
            stdout=out,
            timeout=90,
            check=True,
        )
    legacy = run / "control.sqlite"
    with log.open("rb") as file:
        _, reference_ms = timed(
            lambda: index.build(file, legacy, source=source, max_disk=512 * MIB)
        )
    # Independent SQL/JSON reference scan, with the whole finite fixture admitted.
    with (
        closing(index.connect_read(legacy, immutable=True)) as db,
        patch.object(observed_protocols, "MAX_EVENTS", 44406),
        patch.object(observed_protocols, "MAX_LINKS", 1_000_000),
    ):
        reference = observed_protocols.protocol_statistics(db)
        require(not reference["partial"], "statistics oracle")
    return log, legacy, reference_ms, reference


def compare(root, source, binary):
    with tempfile.TemporaryDirectory(dir=root) as name:
        run = Path(name)
        path = run / "events.sqlite"
        log, legacy, reference_ms, reference = prepare_control(run, source, binary)
        profiles = []
        for batch, cadence in ((64, 1), (128, 1), (128, 4), (1000, 1), (4096, 1), (8192, 1)):
            result, elapsed = timed(
                lambda b=batch, c=cadence: event_build.build(
                    log, path, source, batch=b, checkpoint=c, disk_bytes=768 * MIB
                )
            )
            require(store.overview(path)["protocol_statistics"] == reference, "protocol totals")
            require(frames.page(path, {}) == frames.page(legacy, {}), "frames")
            require(result["seal"]["log_sha256"] == quick.sha(log), "log hash")
            page_times = []
            for _ in range(6):
                for db_path in (legacy, path) if len(page_times) % 4 == 0 else (path, legacy):
                    page, t = timed(lambda p=db_path: store.query(p, dict(field="no_such_name")))
                    require(
                        page == dict(rows=[], scanned=1000, has_more=True, next="1000", limit=200),
                        "page",
                    )
                    page_times.append((db_path.name, t))
            export = run / "recovered.ndjson"
            with closing(sqlite3.connect(path)) as db, export.open("xb") as output:
                seal = compact.verify(db, output=output)
            require(seal == result["seal"] and quick.sha(export) == quick.sha(log), "round trip")
            with closing(sqlite3.connect(path)) as db:
                result["pages"] = (
                    list(
                        db.execute(
                            "SELECT name,pagetype,count(*),sum(pgsize),sum(payload),sum(unused) "
                            "FROM dbstat GROUP BY 1,2 ORDER BY 1,2"
                        )
                    )
                    if db.execute(
                        "select sqlite_compileoption_used('ENABLE_DBSTAT_VTAB')"
                    ).fetchone()[0]
                    else None
                )
                result["page_size"] = db.execute("pragma page_size").fetchone()[0]
                result["freelist"] = db.execute("pragma freelist_count").fetchone()[0]
            profiles.append(dict(result, elapsed_ms=elapsed, query_ms=page_times))
            export.unlink()
            path.unlink()
        return dict(
            log=log.stat().st_size,
            control=legacy.stat().st_size,
            control_ms=reference_ms,
            profiles=profiles,
            statistics=reference,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("target/release"))
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--external-bytes", type=int, required=True)
    parser.add_argument("--browser", action="store_true")
    parser.add_argument("--browser-only", action="store_true")
    args = parser.parse_args()
    demo.preflight(args.bin, args.scratch, args.external_bytes, reserve=3 << 30)
    binary = (args.bin / "pcap-product").resolve(strict=True)
    print(
        json.dumps(
            dict(
                manifest=WORKLOAD,
                binary_sha256=quick.sha(binary),
                host=platform.platform(),
                python=platform.python_version(),
                sqlite=sqlite3.sqlite_version,
                cpus=os.cpu_count(),
                schema=hashlib.sha256(compact.SCHEMA.encode()).hexdigest(),
            )
        ),
        flush=True,
    )
    with tempfile.TemporaryDirectory(dir=args.scratch) as name:
        root = Path(name)
        (root / "captures").mkdir()
        source = root / "captures/mixed.pcap"
        bench.generate(source, 1)
        require(quick.sha(source) == EXPECTED and source.stat().st_size == 1093848, "input")
        if args.browser or args.browser_only:
            for layout, fail, cancel in (
                ("legacy", True, False),
                ("quick", False, False),
                ("progressive", False, True),
                ("progressive", False, False),
                ("compact", True, False),
                ("compact", False, False),
            ):
                print(
                    json.dumps(browser(root, binary, layout, fail=fail, cancel=cancel)), flush=True
                )
        if not args.browser_only:
            print(json.dumps(worker_trial(root, source, binary)), flush=True)
            print(json.dumps(compare(root, source, binary)), flush=True)


if __name__ == "__main__":
    main()
