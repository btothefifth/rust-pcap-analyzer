"""Exercise recorder credit, a delayed file, restart and concurrent pinned reads on Linux."""

import hashlib
import json
import os
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from scripts import bench_rotation as rotation
from scripts import demo
from scripts.demo import require
from scripts.make_rotated_fixtures import sealed_declaration

SEARCH = (
    "--members 256 --indices 256 --shards 256 --documents 8192 --projection-bytes 16777216"
).split()
QUEUE = 8


def replace(path, data):
    temporary = path.with_suffix(".partial")
    with temporary.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    temporary.replace(path)


def trial(root, binary, count, interval_ms):
    files = rotation.captures(count)
    hashes = [hashlib.sha256(f).digest() for f in files]
    consumer = rotation.Consumer(root, binary, search_limits=SEARCH)
    cv = threading.Condition()
    published = 0
    waiting = False
    stopped = False
    seals = [0] * count
    visible = []
    waits = []
    pressure = 0
    max_age = 0

    def deliver(n):
        seals[n - 1] = time.monotonic_ns()
        replace(consumer.sources / f"{n}.pcap", files[n - 1])

    def declare(n):
        doc = sealed_declaration("modbus", hashes[:n])
        replace(consumer.declaration, json.dumps(doc).encode())

    for i in (1, 2):
        deliver(i)
    declare(2)
    early = consumer.search("ingest", consumer.sources)
    visible.extend([time.monotonic_ns()] * 2)
    # Simulate a stop between the ledger commit and the visibility swap.
    deliver(3)
    declare(3)
    consumer.index("chain")
    require(consumer.search("query") == early, "premature_publication", "catalog")
    deliver(5)
    declare(5)

    def writer():
        nonlocal pressure
        for n in [4, *range(6, count + 1)]:
            with cv:
                start = time.monotonic_ns()
                if n > published + QUEUE:
                    pressure += 1
                if not cv.wait_for(
                    lambda n=n: stopped or (waiting and n <= published + QUEUE), timeout=30
                ):
                    raise TimeoutError("recorder stalled")
                if stopped:
                    return
                waits.append(time.monotonic_ns() - start)
            if interval_ms:
                time.sleep(interval_ms / 1000)
            deliver(n)
            if n > 5:
                declare(n)

    def follow(restart):
        nonlocal published, waiting, max_age
        command = [
            "prlimit",
            "--as=536870912",
            "--fsize=16777216",
            "--",
            binary / "pcap-search",
            "follow",
            *consumer.chain,
            root / "catalog",
            consumer.sources,
            "--through",
            str(count),
            "--batch-members",
            "4",
            "--queue-members",
            str(QUEUE),
            "--polls",
            "6000",
            "--poll-ms",
            "10",
            *rotation.INDEX,
            *SEARCH,
        ]
        start = time.monotonic_ns()
        first = None
        with subprocess.Popen(command, stdout=subprocess.PIPE) as process:
            deadline = threading.Timer(150, process.kill)
            deadline.start()
            try:
                for line in process.stdout:
                    event = json.loads(line)
                    n = event["published"]
                    require(
                        published <= n <= count and event["admit_through"] == min(count, n + QUEUE),
                        "credit",
                        "follow",
                    )
                    require(n <= event["committed"] <= event["declared"], "watermark", "follow")
                    if event["oldest_pending_mtime_age_ms"] is not None:
                        max_age = max(max_age, int(event["oldest_pending_mtime_age_ms"]))
                    if not waiting:
                        require(
                            n == 3
                            and event["state"] == "waiting_for_file"
                            and event["window_sealed"] == 1,
                            "late_file",
                            "follow",
                        )
                    if n > published or first is None:
                        view = consumer.search("query", *rotation.pin(event))
                        packets = sum(int(s["frame_count"]) for s in view["sessions"])
                        require(packets == 22 + (n - 2) * rotation.FRAMES, "packet_count", "query")
                        t = time.monotonic_ns()
                        visible.extend([t] * (n - len(visible)))
                        if first is None:
                            first = (t - start) / 1e6
                    with cv:
                        published = n
                        waiting = True
                        cv.notify_all()
                    if not restart and n >= count // 2:
                        process.kill()
                        process.wait()
                        return first
                require(process.wait() == 0 and published == count, "incomplete", "follow")
                return first
            finally:
                deadline.cancel()
                if process.poll() is None:
                    process.kill()

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(writer)
        try:
            startup = follow(False)
            restart = follow(True)
            future.result()
        finally:
            with cv:
                stopped = True
                cv.notify_all()
    consumer.check_replay(early)
    require(consumer.index("verify-chain")["verified_members"] == count, "history", "follow")
    result = rotation.metrics(seals, visible, map(len, files))
    require(result["peak_pending"] <= QUEUE and all(seals), "queue_bound", "writer")
    return dict(
        **result,
        members=count,
        packets=22 + (count - 2) * rotation.FRAMES,
        interval_ms=interval_ms,
        queue=QUEUE,
        blocked_deliveries=pressure,
        producer_wait_ms=sum(waits) / 1e6,
        oldest_observed_mtime_ms=max_age,
        recovery_ms=startup,
        restart_ms=restart,
        source_bytes=sum(map(len, files)),
        verified_bytes_per_second=sum(map(len, files)) * 1e9 / result["elapsed_ns"],
        sessions_sha256=hashlib.sha256(
            json.dumps(consumer.search("query")["sessions"], sort_keys=True).encode()
        ).hexdigest(),
    )


def fastest_paced(trials, target):
    """Require every repeat at that pace to pass without waiting for queue credit."""
    passed = {}
    for trial in trials:
        interval = trial["interval_ms"]
        ok = trial["p95_ms"] <= target and trial["blocked_deliveries"] == 0
        passed[interval] = ok and passed.get(interval, True)
    return min((interval for interval, ok in passed.items() if interval and ok), default=None)


def main():
    parser = demo.common_parser(__doc__)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument(
        "--members", type=int, choices=range(24, 257), metavar="24..256", default=128
    )
    parser.add_argument(
        "--interval-ms", type=int, action="append", help="repeat a pace for independent trials"
    )
    parser.add_argument("--target-ms", type=int, help="optional p95 target")
    args = parser.parse_args()
    intervals = args.interval_ms or [80, 0]
    if len(intervals) > 12 or any(not 0 <= ms <= 500 for ms in intervals):
        parser.error("select up to 12 intervals in 0..500 ms")
    if args.target_ms is not None and args.target_ms <= 0:
        parser.error("target must be positive")
    demo.preflight(args.bin, args.scratch, args.external_bytes, reserve=2 << 30)
    binaries = rotation.executable_digests(args.bin)
    trials = []
    for interval in intervals:
        with tempfile.TemporaryDirectory(dir=args.scratch) as directory:
            trials.append(trial(Path(directory), args.bin, args.members, interval))
    require(len({t["sessions_sha256"] for t in trials}) == 1, "schedule", "sessions")
    require(rotation.executable_digests(args.bin) == binaries, "changed", "binaries")
    result = dict(binaries=binaries, trials=trials)
    if args.target_ms is not None:
        result.update(
            target_p95_ms=args.target_ms,
            fastest_passing_interval_ms=fastest_paced(trials, args.target_ms),
        )
    print(json.dumps(result))


if __name__ == "__main__":
    main()
