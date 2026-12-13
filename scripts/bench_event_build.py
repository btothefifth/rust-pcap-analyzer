"""Repeat the default offline index build and compare each archive with the legacy projection."""

import argparse
import json
import os
import platform
import sqlite3
import statistics
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from scripts import bench, demo
from scripts.bench_desktop import EXPECTED, MIB, WORKLOAD, prepare_control, require, timed
from tools.desktop import compact
from tools.evidence import index
from tools.evidence.common import digest_file

TARGET_MS = WORKLOAD["time_targets_ms"]["standalone"]


class ExactExport:
    """Compare each exported block directly, without retaining another copy of the log."""

    def __init__(self, original):
        self.original = original

    def write(self, block):
        require(self.original.read(len(block)) == block, "export bytes")
        return len(block)


def verify(db, control, log, seal, reference):
    with log.open("rb") as original:
        require(compact.verify(db, output=ExactExport(original)) == seal, "archive seal")
        require(not original.read(1), "truncated export")
    counts, statistics = compact.overview(db)
    require(statistics == reference, "protocol statistics")
    for field in ("kind", "status", "protocol"):
        sql = f"SELECT {field}, count(*) FROM events WHERE {field} IS NOT NULL GROUP BY {field}"
        require(counts[field] == dict(control.execute(sql)), f"{field} counts")
    rows = {}
    for table in (
        "events",
        "packets",
        "sessions",
        "event_packets",
        "spans",
        "relations",
        "stream_constraints",
    ):
        columns = (
            "seq,seq_sort,kind,status,session,direction,protocol" if table == "events" else "*"
        )
        query = f"SELECT {columns} FROM {table} ORDER BY {index.TABLE_KEYS[table]}"
        count = 0
        for actual, expected in zip(db.execute(query), control.execute(query), strict=True):
            require(actual == expected, f"{table} row {count + 1}")
            count += 1
        rows[table] = count
    for name in ("events", "packets"):
        require(rows[name] == WORKLOAD[name], name)
    return rows


def trial(root, log, source, control, reference):
    with tempfile.TemporaryDirectory(dir=root) as name:
        out = Path(name) / "events.sqlite"
        command = [
            sys.executable,
            "-B",
            "-m",
            "tools.desktop.event_build",
            "--log",
            log,
            "--source",
            source,
            "--out",
            out,
            "--disk-bytes",
            str(WORKLOAD["desktop_mib"] * MIB),
        ]
        raw, elapsed = timed(lambda: subprocess.check_output(command, timeout=60))
        result = json.loads(raw)
        with closing(sqlite3.connect(out.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            rows = verify(db, control, log, result["seal"], reference)
        return dict(elapsed_ms=elapsed, verified_rows=rows, exact_export=True, **result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("target/release"))
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--external-bytes", type=int, required=True)
    parser.add_argument("--trials", type=int, choices=range(1, 11), default=5)
    args = parser.parse_args()
    used = demo.preflight(args.bin, args.scratch, args.external_bytes, reserve=3 << 30)
    binary = (args.bin / ("pcap-product.exe" if os.name == "nt" else "pcap-product")).resolve(
        strict=True
    )
    with tempfile.TemporaryDirectory(dir=args.scratch) as name:
        root = Path(name).resolve()
        source = root / "mixed.pcap"
        bench.generate(source, 1)
        require(digest_file(source) == EXPECTED and source.stat().st_size == 1093848, "input")
        log, legacy, reference_ms, reference = prepare_control(root, source, binary)
        print(
            json.dumps(
                dict(
                    workload=WORKLOAD,
                    interval="fresh CLI start through exit, warm files, all trials",
                    verification="after each trial, against the original log and legacy index",
                    host=platform.platform(),
                    python=platform.python_version(),
                    sqlite=sqlite3.sqlite_version,
                    binary_sha256=digest_file(binary),
                    initial_project_bytes=used,
                    log_bytes=log.stat().st_size,
                    log_sha256=digest_file(log),
                    legacy_bytes=legacy.stat().st_size,
                    legacy_in_process_ms=reference_ms,
                )
            ),
            flush=True,
        )
        times = []
        with closing(index.connect_read(legacy, immutable=True)) as control:
            for n in range(args.trials):
                result = trial(root, log, source, control, reference)
                times.append(result["elapsed_ms"])
                print(json.dumps(dict(trial=n + 1, **result)), flush=True)
        print(
            json.dumps(
                dict(
                    trials=len(times),
                    median_ms=statistics.median(times),
                    max_ms=max(times),
                    target_ms=TARGET_MS,
                    all_below_target=max(times) < TARGET_MS,
                )
            )
        )


if __name__ == "__main__":
    main()
