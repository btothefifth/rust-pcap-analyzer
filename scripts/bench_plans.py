"""Divide long connections of a recording that grows file by file, from their first packet and
with what was found after the file before, on Linux.

    python3 -B -m scripts.bench_plans --bin target/release --scratch DIR

Both ways must give the same parts. Print one JSON document."""

import argparse
import json
import tempfile
import time
from contextlib import closing
from pathlib import Path

from scripts.bench_replay import _machine
from tools.desktop.investigation import parts, plan_store, recorder, semantic_search
from tools.desktop.investigation.common import canonical
from tools.desktop.workspace import Workspace
from tools.tests.captures import Plant

LIMIT = 20 << 30
RECORDER = dict(
    schema=recorder.SCHEMA,
    capture_point="tap",
    recording="run-1",
    files="trace_{n}.pcap",
    sealed="renamed",
)


def recorded(files, connections, polls):
    """The bytes of each file. All connections go on through all of them."""
    plant = Plant()
    for n in range(connections):
        plant.connect(n, client=f"192.0.2.{1 + n}")
    for file in range(files):
        for i in range(file * polls, (file + 1) * polls):
            for n in range(connections):
                plant.read(n, 100, i % 65536, tid=i % 65536)
        yield plant.pcap()
        plant.records = []


def timed(planner, data, sessions):
    started = time.perf_counter()
    found = planner.plan(data, sessions)
    return round(time.perf_counter() - started, 3), found


def grow(workspace, folder, files):
    rows, size = [], 0
    for number, raw in enumerate(files, 1):
        size += len(raw)
        path = folder / f"trace_{number:05}.pcap"
        path.with_suffix(".part").write_bytes(raw)
        path.with_suffix(".part").rename(path)
        while (report := workspace.follow(dict(path="line/recorder.json")))["more"]:
            pass
        _, inputs = workspace.repo.open_snapshot(workspace.repo.load(), report["snapshot"])
        (data,) = inputs.values()
        sessions = list(semantic_search.sessions(data))
        # Like a program that starts now and finds what another one left.
        going, found = timed(parts.Plans(workspace.native, workspace.repo.path), data, sessions)
        if number & (number - 1) and number % 20:
            continue
        whole, expected = timed(parts.Plans(workspace.native), data, sessions)
        if found != expected:
            raise RuntimeError("the parts depend on the file")
        rows.append(
            dict(
                files=number,
                capture_bytes=size,
                parts=sum(map(len, found)),
                seconds=going,
                seconds_from_the_start=whole,
                store_bytes=(workspace.repo.path / plan_store.NAME).stat().st_size,
            )
        )
    return rows


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--bin", type=Path, required=True)
    p.add_argument("--scratch", type=Path, required=True)
    p.add_argument("--files", type=int, default=80)
    p.add_argument("--connections", type=int, default=4, help="1 to 200")
    p.add_argument("--polls", type=int, default=2500, help="for each connection and file")
    a = p.parse_args()
    with tempfile.TemporaryDirectory(dir=a.scratch) as name:
        root = Path(name).resolve()
        folder = root / "captures/line"
        folder.mkdir(parents=True)
        (folder / "recorder.json").write_bytes(canonical(RECORDER))
        options = dict(max_bytes=LIMIT, decoders=1)
        with closing(
            Workspace(root / "work", root / "captures", a.bin.resolve(), **options)
        ) as workspace:
            rows = grow(workspace, folder, recorded(a.files, a.connections, a.polls))
    shape = dict(connections=a.connections, polls=a.polls)
    print(json.dumps(dict(machine=_machine(), **shape, rows=rows), indent=2))


if __name__ == "__main__":
    main()
