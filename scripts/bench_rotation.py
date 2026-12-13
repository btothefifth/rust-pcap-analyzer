"""Measure a rotating file producer and a serial, restartable local indexer on Linux."""

import argparse
import hashlib
import json
import math
import os
import platform
import statistics
import struct
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Empty, Queue

from scripts import bench, demo
from scripts.fixture_builder import pcapng_block, pcapng_section_header
from scripts.make_rotated_fixtures import declaration
from tools.desktop.storage import census

MEMBERS = 24
FRAMES = 512
FIXTURE = demo.FIXTURES / "modbus"
INDEX = (
    "--source-bytes 262144 --max-sessions 64 --sort-memory 524288 --work-bytes 4194304 "
    "--fragment-bytes 65536 --metadata-records 128 --tcp-provisional-fins 8"
).split()
SEARCH = (
    "--members 32 --indices 32 --shards 32 --documents 1024 --projection-bytes 2097152"
).split()


def captures(count=MEMBERS):
    """Start with the split FC23 exchange, then carry sixteen UDP sessions."""
    files = [(FIXTURE / f"{n}.pcap").read_bytes() for n in (1, 2)]
    header = pcapng_section_header() + 2 * pcapng_block(1, struct.pack("<HHI", 1, 0, 65535))
    for n in range(3, count + 1):
        data = bytearray(header)
        for i in range(FRAMES):
            packet = bench.dns(n * FRAMES + i)
            ticks = (1_700_000_000 + n) * 1_000_000 + i
            epb = struct.pack(
                "<IIIII", 1, ticks >> 32, ticks & 0xFFFFFFFF, len(packet), len(packet)
            )
            data.extend(pcapng_block(6, epb + packet))
        files.append(bytes(data))
    return files


def record(files, spool, interval_ms, sealed):
    for n, data in enumerate(files, 1):
        if n > 1:
            time.sleep(interval_ms / 1000)
        part = spool / f"{n}.partial"
        with part.open("xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        part.rename(spool / f"{n}.pcap")
        sealed.put(time.monotonic_ns())


def metrics(seals, visible, sizes=None):
    """A member counts as pending until a fresh pinned query returns it."""
    if not seals or len(seals) != len(visible):
        raise ValueError("incomplete drain")
    if sizes is None:
        sizes = [0] * len(seals)
    pending = []
    peak = backlog = queued_bytes = peak_bytes = 0
    lag = []
    for s, v, size in zip(seals, visible, sizes, strict=True):
        if type(size) is not int or size < 0:
            raise ValueError("member byte count")
        if s != v:
            pending.extend(((s, 1, size), (v, -1, -size)))
        if v < s:
            raise ValueError("visibility before seal")
        lag.append((v - s) / 1e6)
    for _, delta, weight in sorted(pending):
        queued_bytes += weight
        peak_bytes = max(queued_bytes, peak_bytes)
        backlog += delta
        peak = max(peak, backlog)
    return dict(
        peak_pending=peak,
        peak_pending_bytes=peak_bytes,
        elapsed_ns=max(visible) - min(seals),
        drain_after_last_seal_ms=(max(visible) - max(seals)) / 1e6,
        p50_ms=statistics.median(lag),
        p95_ms=sorted(lag)[math.ceil(len(lag) * 0.95) - 1],
        max_ms=max(lag),
        seal_ns=[t - seals[0] for t in seals],
        verified_ns=[t - seals[0] for t in visible],
    )


def pin(view):
    return ["--pin", view["visibility_sequence"], view["projection_manifest_sha256"]]


def check_origins(manifest, packets):
    fields = (
        "member",
        "object",
        "source_sha256",
        "section",
        "interface",
        "frame",
        "record_offset",
        "data_offset",
        "record_sha256",
    )
    expected = [{key: packet[key] for key in fields} for packet in packets]
    if (
        manifest["verification"] != "record_verified"
        or [row["origin"] for row in manifest["packets"]] != expected
    ):
        raise ValueError("changed split FC23 packet origins")


class Consumer:
    def __init__(self, root, binary, *, incremental=False, search_limits=SEARCH):
        self.search_limits = search_limits
        self.incremental = incremental
        self.root = root
        self.binary = binary
        self.sources = root / "sources"
        self.sources.mkdir()
        self.declaration = root / "chain.json"
        self.chain = [self.declaration, root / "ledger"]

    def run(self, name, *args):
        with (self.root / "result").open("w+b") as output:
            subprocess.run(
                [
                    "timeout",
                    "-k",
                    "2",
                    "15",
                    "prlimit",
                    "--as=536870912",
                    "--fsize=16777216",
                    "--",
                    self.binary / name,
                    *args,
                ],
                stdout=output,
                check=True,
            )
            if output.tell() > 2 << 20:
                raise ValueError("output budget")
            output.seek(0)
            return json.load(output)

    def search(self, cmd, *args):
        if self.incremental and cmd == "ingest":
            args = (*args, "--batch-members", "4")
        return self.run(
            "pcap-search",
            cmd,
            *self.chain,
            self.root / "catalog",
            *args,
            *INDEX,
            *self.search_limits,
        )

    def index(self, cmd):
        return self.run("pcap-index", cmd, *self.chain, self.sources, *INDEX)

    def publish(self, command, n):
        view = self.search(command, self.sources)
        verified = self.search("query", *pin(view))
        end = time.monotonic_ns()
        if verified != view or int(view["cursor_sequence"]) != n:
            raise ValueError("inconsistent visible generation")
        expected = 8 if n == 1 else 22 + (n - 2) * FRAMES
        if sum(int(s["frame_count"]) for s in view["sessions"]) != expected:
            raise ValueError("unexpected frame count")
        return view, end, expected

    def check_replay(self, early):
        if self.search("query", *pin(early)) != early:
            raise ValueError("the earlier search changed")
        session = json.loads((FIXTURE / "expected.json").read_bytes())["sessions"]["target"]
        folder = self.root / "export"
        folder.mkdir()
        manifest = self.search("export-session", session["identity"], folder, *pin(early))
        check_origins(manifest, session["packets"])
        replay = self.run(
            "pcap-session",
            "replay-session",
            folder,
            "--snapshot",
            early["projection_manifest_sha256"],
            "--max-packets",
            "16",
            "--max-bytes",
            "1048576",
            "--document-bytes",
            "2097152",
        )["analysis"]
        (transaction,) = replay["transaction_candidates"]
        mapping = transaction["read_mapping"]
        if (
            replay["correlation_error"] is not None
            or transaction["protocol"] != "modbus"
            or mapping["status"] != "candidate"
            or len(replay["packets"]) != len(session["packets"])
            or mapping["starting_address_zero_based"] != 43981
            or mapping["quantity"] != 2
            or [mapping["request"]] != transaction["requests"]
            or [mapping["response"]] != transaction["responses"]
        ):
            raise ValueError("changed split FC23 replay")


def batches(sealed, seals, count, profile):
    """Drain only ready notifications. Stop at each fault injection point."""
    while len(seals) < count:
        start = len(seals)
        seals.append(sealed.get(timeout=10))
        if profile != "steady" and len(seals) == 8:
            seals.append(sealed.get(timeout=10))
        if profile in ("batched", "incremental"):
            while len(seals) - start < 4 and len(seals) not in (2, 5, 7, 9, 13, 14):
                try:
                    seals.append(sealed.get_nowait())
                except Empty:
                    break
        yield range(start + 1, len(seals) + 1)


def trial(root, binary, files, profile):
    consumer = Consumer(root, binary, incremental=profile == "incremental")
    spool = root / "spool"
    spool.mkdir()
    stressed = profile != "steady"
    interval = 20 if stressed else 250
    sealed = Queue(maxsize=len(files))
    seals, visible = [], []
    early = view = None
    action = {}
    with ThreadPoolExecutor(max_workers=1) as pool:
        producer = pool.submit(record, files, spool, interval, sealed)
        for batch in batches(sealed, seals, len(files), profile):
            n = batch[-1]
            if stressed:
                time.sleep(0.030 * len(batch))
            pending = root / "chain.partial"
            pending.write_text(json.dumps(declaration("modbus", files[:n])))
            pending.replace(consumer.declaration)
            for i in reversed(batch):
                name = f"{i}.pcap"
                os.link(spool / name, consumer.sources / name)
                if stressed and i == 9:
                    if consumer.search("ingest", consumer.sources) != view:
                        raise ValueError("cursor crossed missing member 8")
                    action["held_until_delivery"] = 8
            command = "ingest"
            if stressed and n == 14:
                cursor = consumer.index("chain")
                if cursor["head"]["member"] != n or consumer.search("query") != view:
                    raise ValueError("lost evidence or published without a sync")
                time.sleep(0.200)
                restart = time.monotonic_ns()
                command = "sync"
            view, end, expected = consumer.publish(command, n)
            visible.extend([end] * len(batch))
            if n == 2:
                early = view
            if stressed and n == 5:
                if consumer.search("ingest", consumer.sources) != view:
                    raise ValueError("duplicate delivery changed the view")
                action["duplicate"] = n
            if command == "sync":
                action["restart_to_verified_ms"] = (end - restart) / 1e6
        producer.result()
    consumer.check_replay(early)
    if consumer.index("verify-chain")["verified_members"] != len(files):
        raise ValueError("chain audit did not cover every member")
    result = hashlib.sha256(json.dumps(view["sessions"], sort_keys=True).encode()).hexdigest()
    return dict(
        **metrics(seals, visible, map(len, files)),
        **action,
        interval_ms=interval,
        publications=len(set(visible)),
        retained_bytes=census(root).bytes,
        final_sessions_sha256=result,
        packets=expected,
        sessions=len(view["sessions"]),
    )


def executable_digests(binary):
    binaries = {}
    for name in ("pcap-index", "pcap-search", "pcap-session"):
        with (binary / name).open("rb") as exe:
            binaries[name] = hashlib.file_digest(exe, "sha256").hexdigest()
    return binaries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--bin", type=Path, default=Path("target/release"))
    parser.add_argument("--external-bytes", type=int, required=True)
    args = parser.parse_args()
    demo.preflight(args.bin, args.scratch, args.external_bytes, reserve=1 << 30)
    binaries = executable_digests(args.bin)
    files = captures()
    results = {}
    for profile in ("steady", "stressed", "batched", "incremental"):
        with tempfile.TemporaryDirectory(dir=args.scratch) as root:
            results[profile] = trial(Path(root), args.bin, files, profile)
    if executable_digests(args.bin) != binaries:
        raise ValueError("executables changed during the run")
    if len({r["final_sessions_sha256"] for r in results.values()}) != 1:
        raise ValueError("delivery schedule changed final sessions")
    print(
        json.dumps(
            dict(
                binaries=binaries,
                machine=platform.machine(),
                kernel=platform.release(),
                members=len(files),
                source_bytes=sum(map(len, files)),
                sources=[hashlib.sha256(f).hexdigest() for f in files],
                **results,
            )
        )
    )


if __name__ == "__main__":
    main()
