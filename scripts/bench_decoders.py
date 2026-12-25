"""Decode the same synthetic Modbus connections with one helper program or several, on Linux.

    python3 -B -m scripts.bench_decoders --bin target/release --scratch DIR

Every run has a new workspace, and the import is not measured. All answers must be the same
bytes. Print one JSON document."""

import argparse
import json
import statistics
import tempfile
import threading
import time
from pathlib import Path

from scripts.bench_replay import _machine
from tools.desktop.investigation.common import digest
from tools.desktop.workspace import Workspace
from tools.tests.captures import Plant

LIMIT = 8 << 30


def capture(connections, polls, registers):
    plant = Plant()
    for n in range(connections):
        plant.connect(n, client=f"192.0.2.{1 + n}")
    for i in range(polls):
        for n in range(connections):
            plant.read(n, 100, *(i + k for k in range(registers)), tid=i)
    for n in range(connections):
        plant.close(n)
    return plant.pcap()


def memory(pool):
    """What the helpers hold now, without what they run."""
    size = 0
    for thread in pool.threads if pool else ():
        try:
            status = Path(f"/proc/{thread.process.pid}/status").read_text()
        except (AttributeError, OSError):
            continue  # It has not started, or it has ended.
        size += sum(int(row.split()[1]) for row in status.splitlines() if row[:6] == "VmRSS:")
    return 1024 * size


def run(root, source, binaries, decoders):
    workspace = Workspace(root, source, binaries, max_bytes=LIMIT, decoders=decoders)
    workspace.call("import", dict(path="polls.pcap"))
    pin = workspace.call("refresh", {})["snapshot"]
    request = dict(
        snapshot=pin,
        mode="complete",
        include_sessions=False,
        limits=dict(replay_jobs=512, replay_bytes=0x10000000, time_ms=120_000),
    )
    most, done = [0], threading.Event()

    def look():
        while not done.wait(0.1):
            most[0] = max(most[0], memory(workspace.helpers))

    watcher = threading.Thread(target=look)
    watcher.start()
    try:
        started = time.perf_counter()
        answer = workspace.call("search-transactions", request)
        elapsed = time.perf_counter() - started
    finally:
        done.set()
        watcher.join()
        workspace.close()
    if answer["counts"]["pending"] or answer["counts"]["unavailable"]:
        raise RuntimeError(f"not everything was decoded: {answer['exhausted']}")
    return elapsed, most[0], digest(answer)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--bin", type=Path, required=True)
    p.add_argument("--scratch", type=Path, required=True)
    p.add_argument("--connections", type=int, default=20, help="at most 200")
    p.add_argument("--polls", type=int, default=500, help="for each connection")
    p.add_argument("--registers", type=int, default=1, help="for each poll")
    p.add_argument("--decoders", type=int, nargs="+", default=[1, 2, 4, 8])
    p.add_argument("--runs", type=int, default=3)
    a = p.parse_args()
    rows, answers = [], set()
    with tempfile.TemporaryDirectory(dir=a.scratch) as folder:
        source = Path(folder).resolve() / "captures"
        source.mkdir()
        (source / "polls.pcap").write_bytes(capture(a.connections, a.polls, a.registers))
        for n in a.decoders:
            times, sizes = [], []
            for _ in range(a.runs):
                with tempfile.TemporaryDirectory(dir=folder) as root:
                    elapsed, size, answer = run(root, source, a.bin.resolve(), n)
                times.append(elapsed)
                sizes.append(size)
                answers.add(answer)
            middle = statistics.median(times)
            rows.append(
                dict(
                    decoders=n,
                    seconds=[round(t, 2) for t in times],
                    polls_per_second=round(a.connections * a.polls / middle),
                    helpers_memory_bytes=max(sizes),
                )
            )
    if len(answers) != 1:
        raise RuntimeError("the answer depends on the number of helpers")
    shape = dict(connections=a.connections, polls=a.polls, registers=a.registers)
    print(json.dumps(dict(machine=_machine(), **shape, results=rows), indent=2))


if __name__ == "__main__":
    main()
