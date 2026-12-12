"""Opt-in native qualification on a sealed synthetic file, with no host cache flush."""

import argparse
import hashlib
import json
import math
import os
import platform
import resource
import statistics
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from scripts import demo
from scripts.bench_replay import _session
from scripts.fixture_builder import PROTOCOL_UDP, ethernet, ipv4, udp
from scripts.make_rotated_fixtures import sealed_declaration

MIB = 1 << 20
SIZES = (1_000_000, 10_000_000)
RESERVE = 6 << 30
DOCUMENT = 32 * MIB
ADDRESS_SPACE = 512 * MIB
PROFILE = [
    "--source-bytes",
    str(800 * MIB),
    "--max-sessions",
    "4096",
    "--sort-memory",
    str(4 * MIB),
    "--work-bytes",
    str(2048 * MIB),
    "--projection-bytes",
    str(DOCUMENT),
    "--documents",
    "8192",
    "--fragment-bytes",
    "65536",
    "--metadata-records",
    "1024",
    "--tcp-provisional-fins",
    "8",
]


def generate(root, packets):
    """One nine-frame Modbus conversation among groups of 4096 UDP observations."""
    if not 10 <= packets <= max(SIZES):
        raise ValueError("packet budget")
    path = root / "1.pcap"
    server = bytes((192, 0, 2, 2))
    with path.open("xb") as output:
        output.write(_session(1))
        for start in range(9, packets, 4096):
            src = (0x0A000001 + start // 4096).to_bytes(4, "big")
            payload = udp(bytes(18), src, server, 41000, 502)
            frame = ethernet(ipv4(payload, PROTOCOL_UDP, src, server))
            for i in range(start, min(start + 4096, packets)):
                sec, us = divmod(i * 50, 1_000_000)
                output.write(struct.pack("<IIII", 1700000000 + sec, us, len(frame), len(frame)))
                output.write(frame)
    with path.open("rb") as source:
        checksum = hashlib.file_digest(source, "sha256").digest()
    declaration = sealed_declaration("scale", [checksum])
    (root / "chain.json").write_text(json.dumps(declaration))
    return checksum.hex(), path.stat().st_size


def io_counts():
    fields = dict(line.split() for line in Path("/proc/self/io").read_bytes().splitlines())
    return int(fields[b"rchar:"]), int(fields[b"syscr:"])


def run(root, command, *, lines=False):
    clock = root / "timing"
    output = root / "stdout"
    before_bytes, before_calls = io_counts()
    cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
    begin = time.monotonic_ns()
    with output.open("wb") as sink:
        # GNU timeout enforces the deadline. A second Python timeout polls
        # for exit in steps up to 50 ms, distorting short search times.
        subprocess.run(
            [
                "/usr/bin/time",
                "-f",
                "%M",
                "-o",
                clock,
                "timeout",
                "--kill-after=3",
                "235",
                "prlimit",
                f"--as={ADDRESS_SPACE}",
                "--fsize=1073741824",
                "--",
                *command,
            ],
            check=True,
            stdout=sink,
        )
    elapsed = time.monotonic_ns() - begin
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    after_bytes, after_calls = io_counts()
    if output.stat().st_size > DOCUMENT:
        raise ValueError("output budget")
    raw = output.read_bytes()
    document = [json.loads(line) for line in raw.splitlines()] if lines else json.loads(raw)
    return document, dict(
        elapsed_ns=elapsed,
        user_seconds=used.ru_utime - cpu.ru_utime,
        system_seconds=used.ru_stime - cpu.ru_stime,
        peak_rss_kib=int(clock.read_text()),
        logical_bytes=after_bytes - before_bytes,
        read_calls=after_calls - before_calls,
        output_sha256=hashlib.sha256(raw).hexdigest(),
    )


def check_replay(replay):
    analysis = replay["analysis"]
    (pair,) = analysis["transaction_candidates"]
    mapping = pair.get("read_mapping", {})
    if (
        len(analysis["packets"]) != 9
        or analysis["correlation_error"] is not None
        or pair["protocol"] != "modbus"
        or mapping.get("status") != "candidate"
        or mapping.get("starting_address_zero_based") != 0
        or mapping.get("quantity") != 10
        or [mapping.get("request")] != pair["requests"]
        or [mapping.get("response")] != pair["responses"]
    ):
        raise ValueError("replay lost the selected Modbus exchange")


def trial(source, root, binary, packets):
    def search(command, *args):
        return run(
            root,
            [
                binary / "pcap-search",
                command,
                source / "chain.json",
                root / "ledger",
                root / "catalog",
                *args,
                *PROFILE,
            ],
        )

    view, build = search("ingest", source)
    sessions = view["sessions"]
    if (
        len(sessions) != 1 + math.ceil((packets - 9) / 4096)
        or sum(int(s["frame_count"]) for s in sessions) != packets
    ):
        raise ValueError("session count or frame partition")
    pin = ["--pin", str(view["visibility_sequence"]), view["projection_manifest_sha256"]]
    samples = {}
    for phase in ("first", "repeat"):
        query, samples[phase + "_search"] = search("query", "--transport", "tcp", *pin)
        (match,) = query["sessions"]
        if int(match["frame_count"]) != 9 or match not in sessions:
            raise ValueError("wrong replay session")
        dest = root / phase
        dest.mkdir()
        _, samples[phase + "_export"] = search("export-session", match["identity"], dest, *pin)
        replay, samples[phase + "_replay"] = run(
            root,
            [
                binary / "pcap-session",
                "replay-session",
                dest,
                "--snapshot",
                pin[2],
                "--max-packets",
                "16",
                "--max-bytes",
                str(MIB),
                "--document-bytes",
                str(DOCUMENT),
            ],
        )
        check_replay(replay)
    for step in ("search", "export", "replay"):
        if samples["first_" + step]["output_sha256"] != samples["repeat_" + step]["output_sha256"]:
            raise ValueError("inconsistent repeated " + step)
    retained = sum(p.stat().st_size for p in root.rglob("*") if p.is_file())
    build["packets_per_second"] = packets * 1e9 / build["elapsed_ns"]
    return dict(ingest=build, **samples, retained_bytes=retained, sessions=len(sessions))


def summarize(trials):
    result = {}
    for name, sample in trials[0].items():
        if not isinstance(sample, dict):
            continue
        values = [row[name] for row in trials]
        if len({r["output_sha256"] for r in values}) != 1:
            raise ValueError("different outputs between fresh runs of " + name)
        ns = sorted(r["elapsed_ns"] for r in values)
        result[name] = dict(
            p50_ns=statistics.median(ns),
            p95_ns=ns[math.ceil(0.95 * len(ns)) - 1],
            max_rss_kib=max(r["peak_rss_kib"] for r in values),
        )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--bin", type=Path, default=Path("target/release"))
    parser.add_argument("--packets", type=int, choices=SIZES, nargs="+", default=SIZES)
    parser.add_argument("--external-bytes", type=int, required=True)
    args = parser.parse_args()
    if len(set(args.packets)) != len(args.packets):
        parser.error("duplicate size")
    executables = {}
    for name in ("pcap-search", "pcap-session"):
        with (args.bin / name).open("rb") as exe:
            executables[name] = hashlib.file_digest(exe, "sha256").hexdigest()
    for count in args.packets:
        demo.preflight(args.bin, args.scratch, args.external_bytes, reserve=RESERVE)
        with tempfile.TemporaryDirectory(dir=args.scratch) as folder:
            source = Path(folder)
            sha, size = generate(source, count)
            trials = []
            for _ in range(3):
                with tempfile.TemporaryDirectory(dir=source) as root:
                    trials.append(trial(source, Path(root), args.bin, count))
            print(
                json.dumps(
                    dict(
                        executables=executables,
                        machine=platform.machine(),
                        kernel=platform.release(),
                        cpus=os.cpu_count(),
                        packets=count,
                        source_bytes=size,
                        source_sha256=sha,
                        address_space_bytes=ADDRESS_SPACE,
                        profile=PROFILE,
                        trials=trials,
                        summary=summarize(trials),
                    )
                ),
                flush=True,
            )


if __name__ == "__main__":
    main()
