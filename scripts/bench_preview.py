"""Time visible packet controls in fresh Chrome processes and exercise concurrent reads."""

import http.client
import json
import platform
import statistics
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlencode

from scripts import bench, demo
from scripts.bench_desktop import EXPECTED, MIB, browser, require, timed
from tools.desktop import event_archive, quick, store
from tools.desktop.server import Manager, Server


def report(value):
    print(json.dumps(value), flush=True)


def timing(root, binary, trials):
    capture = root / "captures/mixed.pcap"
    bench.generate(capture, 1)
    require(quick.sha(capture) == EXPECTED, "mixed source")
    samples = {"quick": [], "progressive": []}
    for i in range(trials):
        for layout in reversed(samples) if i % 2 else samples:
            result = browser(root, binary, layout)
            trial = result["timing"]
            preview = result["status"]["preview"]
            require(preview["packets"] == "13152" and preview["source_sha256"] == EXPECTED, "pin")
            samples[layout].append(trial["first_packet_ms"])
            report(dict(trial=i + 1, runtime=result["runtime"], **trial))
    for layout, values in samples.items():
        report(
            dict(
                layout=layout,
                first_packet_ms=values,
                median_ms=statistics.median(values),
                max_ms=max(values),
                under_500_ms=sum(v < 500 for v in values),
            )
        )


def fetch(server, endpoint, **args):
    conn = http.client.HTTPConnection(*server.server_address, timeout=10)
    try:
        conn.request(
            "GET",
            "/api/" + endpoint + "?" + urlencode(args),
            headers={"Origin": server.origin, "Authorization": "Bearer " + server.token},
        )
        reply = conn.getresponse()
        data = reply.read(8 * MIB + 1)
        require(reply.status == 200 and len(data) <= 8 * MIB, endpoint + str(data[:128]))
        return json.loads(data)
    finally:
        conn.close()


def concurrent(root, binary, shape, size):
    source = root / "captures" / f"{shape}-{size}.pcap"
    fixture = bench.generate(source, size, shape)
    del fixture["capture"]
    digest = quick.sha(source)
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(dir=root))
        manager = Manager(source.parent, directory, engine=binary, disk_budget=1024 * MIB)
        stack.callback(manager.close)
        server = stack.enter_context(Server(("127.0.0.1", 0), manager))
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        stack.callback(thread.join, 5)
        stack.callback(server.shutdown)
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=4))
        started = time.monotonic()
        job = manager.start(source.name, "rust", "ics-full", "progressive")["id"]
        deadline = started + 90
        while True:
            status = manager.status(job)
            if int(status["events"]) >= 100 or status["state"] not in ("queued", "running"):
                break
            require(time.monotonic() < deadline, "worker deadline")
            time.sleep(0.02)
        require(status["state"] == "running" and int(status["events"]) >= 100, str(status)[:512])
        preview = status["preview"]
        require(preview["source_sha256"] == digest, "source identity")

        def read(i):
            if i % 2:
                return fetch(server, "query", job=job, limit=25)["rows"]
            return fetch(
                server, "quick", job=job, frame=fixture["packets"], snapshot=preview["snapshot"]
            )["rows"]

        def batch():
            frame, events, other_frame, other_events = pool.map(read, range(4))
            require(
                frame == other_frame and events == other_events and len(events) == 25, "readers"
            )
            return frame, events

        prefix, during = timed(batch)
        code = manager.children[job].wait(timeout=max(1, deadline - time.monotonic()))
        final = manager.status(job)
        require(code == 0, f"progressive completion: {final.get('error_code')}")
        require(
            final["state"] == "complete"
            and int(final["packets"]) == fixture["packets"]
            and final["source_sha256"] == digest,
            "completion proof",
        )
        path = event_archive.current(manager.path(job))
        require(store.query(path, {"limit": "25"})["rows"] == prefix[1], "committed rows")
        with source.open("rb") as stream:
            row = prefix[0][0]
            stream.seek(int(row["source_start"]))
            require(stream.read(len(row["hex"]) // 2).hex() == row["hex"] and row["hex"], "packet")
        times = []
        for _ in range(6):
            sealed, elapsed = timed(batch)
            require(prefix == sealed, "sealed parity")
            times.append(elapsed)
        return dict(
            fixture=fixture,
            source_sha256=digest,
            readers=4,
            live_events=status["events"],
            final_events=final["events"],
            index_seconds=final["indexed_seconds"],
            live_batch_ms=during,
            sealed_batch_ms=times,
            archive_bytes=path.stat().st_size,
        )


def main():
    parser = demo.common_parser(__doc__)
    parser.add_argument("--scratch", required=True, type=Path)
    parser.add_argument("--trials", type=int, choices=range(1, 11), default=5)
    parser.add_argument("--concurrent-only", action="store_true")
    args = parser.parse_args()
    demo.preflight(args.bin, args.scratch, args.external_bytes, reserve=3 << 30)
    binary = (args.bin / "pcap-product").resolve(strict=True)
    report(
        dict(
            platform=platform.platform(),
            python=platform.python_version(),
            binary=quick.sha(binary),
            mixed_sha256=EXPECTED,
            cache="fresh process, warm files permitted",
            browser_disk_mib=768,
            concurrent_disk_mib=1024,
        )
    )
    with tempfile.TemporaryDirectory(dir=args.scratch) as directory:
        root = Path(directory)
        (root / "captures").mkdir()
        if not args.concurrent_only:
            timing(root, binary, args.trials)
        for shape, size in (("mixed", 2), ("large", 17)):
            report(concurrent(root, binary, shape, size))


if __name__ == "__main__":
    main()
