"""Search decoded Modbus polls that have three rare events, with the outlines of their rows and
without, on Linux.

    python3 -B -m scripts.bench_outlines --bin target/release --scratch DIR

Decoding is done before. Both ways must give the same answer. Print one JSON document."""

import argparse
import json
import statistics
import tempfile
import time
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from scripts.bench_replay import _machine
from tools.desktop.investigation import transaction_store
from tools.desktop.workspace import Workspace
from tools.tests.captures import Plant

LIMIT = 20 << 30
SEARCHES = {
    "every value": ("items", {}),
    "every value of one register": ("items", dict(address=105)),
    "one register above a value": ("items", dict(address=105, value_ge=60_000)),
    "an address that nobody reads": ("items", dict(address=9999)),
    "a write": ("items", dict(operation="write")),
    "a request without a response": ("exchanges", dict(outcome="unanswered")),
    "a rejected request": ("exchanges", dict(outcome="exception")),
}


def capture(connections, polls, registers):
    plant = Plant()
    for n in range(connections):
        plant.connect(n, client=f"192.0.2.{1 + n}")
    for i in range(polls):
        for n in range(connections):
            plant.read(n, 100, *(i + k for k in range(registers)), tid=i)
    # Each in another connection, near its end.
    plant.write(0, 105, 60_000, tid=polls)
    plant.exchange(1, "0300640001", "8302", tid=polls)
    plant.exchange(2, "0300640001", None, tid=polls)
    for n in range(connections):
        plant.close(n)
    return plant.pcap()


def timed(workspace, request, runs):
    times, answers = [], []
    for _ in range(runs):
        started = time.perf_counter()
        answers.append(workspace.call("search-transactions", request))
        times.append(time.perf_counter() - started)
    return round(statistics.median(times), 2), answers


def compare(workspace, runs):
    request = dict(
        snapshot=workspace.call("refresh", {})["snapshot"],
        mode="complete",
        include_sessions=False,
        limits=dict(candidates=4096, rows=16384, replay_jobs=512, time_ms=120_000),
    )
    counts = workspace.call("search-transactions", request)["counts"]
    if counts["pending"] or counts["unavailable"]:
        raise RuntimeError("not everything was decoded")
    rows = []
    for name, (relation, where) in SEARCHES.items():
        asked = dict(request, relation=relation, where=where)
        with patch.object(transaction_store._Batch, "without_match", return_value=None):
            without, answers = timed(workspace, asked, runs)
        with_outlines, others = timed(workspace, asked, runs)
        if any(answer != answers[0] for answer in answers + others):
            raise RuntimeError("the answer depends on the outlines")
        matched = answers[0]["counts"]["matched"]
        rows.append(
            dict(search=name, matched=matched, seconds=with_outlines, seconds_without=without)
        )
    size = (workspace.repo.path / transaction_store.NAME).stat().st_size
    return dict(results=counts["evaluated"], store_bytes=size, searches=rows)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--bin", type=Path, required=True)
    p.add_argument("--scratch", type=Path, required=True)
    p.add_argument("--connections", type=int, default=20, help="3 to 200")
    p.add_argument("--polls", type=int, default=4000, help="for each connection")
    p.add_argument("--registers", type=int, default=10, help="for each poll")
    p.add_argument("--decoders", type=int, default=8)
    p.add_argument("--runs", type=int, default=3)
    a = p.parse_args()
    with tempfile.TemporaryDirectory(dir=a.scratch) as folder:
        root = Path(folder).resolve()
        source = root / "captures"
        source.mkdir()
        (source / "polls.pcap").write_bytes(capture(a.connections, a.polls, a.registers))
        options = dict(max_bytes=LIMIT, decoders=a.decoders)
        with closing(Workspace(root / "work", source, a.bin.resolve(), **options)) as workspace:
            workspace.call("import", dict(path="polls.pcap"))
            found = compare(workspace, a.runs)
    shape = dict(connections=a.connections, polls=a.polls, registers=a.registers)
    print(json.dumps(dict(machine=_machine(), **shape, **found), indent=2))


if __name__ == "__main__":
    main()
