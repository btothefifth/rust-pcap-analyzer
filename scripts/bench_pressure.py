"""Profile index heap churn and peak RSS independently on bounded UDP workloads (Linux/glibc)."""

import argparse
import hashlib
import json
import re
import statistics
import subprocess
import tempfile
from pathlib import Path

from scripts import demo
from scripts.fixture_builder import PROTOCOL_UDP, ethernet, ipv4, pcap, udp

MIB = 1 << 20
MIN_DATAGRAMS = 8192
SLOTS = 4096
CASES = (
    (1, 0),
    (256, 0),
    (4096, 0),
    (8192, 0),
    (16384, 0),
    (24576, 0),
    (1, 1),
    (1, 512),
    (4096, 512),
)
PROFILE = [
    "--object-key",
    "pressure",
    "--object-version",
    "v1",
    "--measure-work",
    "--source-bytes",
    str(2 * MIB),
    "--max-sessions",
    str(SLOTS),
    "--ledger-full",
    "cut",
    "--work-bytes",
    str(64 * MIB),
    "--sort-memory",
    str(2 * MIB),
    "--tunnel-contexts",
    "1",
    "--fragment-bytes",
    "65536",
    "--metadata-records",
    "128",
    "--tcp-provisional-fins",
    "8",
]


def frames(sessions, window, datagrams):
    """Send each group of fragment heads before its tails, preserving datagram order."""
    server = bytes((192, 0, 2, 2))
    tails = []
    for i in range(datagrams):
        src = (0x0A000001 + i % sessions).to_bytes(4, "big")
        payload = udp(bytes(24), src, server, 41000, 5300)
        if not window:
            yield ethernet(ipv4(payload, PROTOCOL_UDP, src, server, identification=i))
            continue
        yield ethernet(
            ipv4(payload[:16], PROTOCOL_UDP, src, server, identification=i, fragment=0x2000)
        )
        tails.append(
            ethernet(ipv4(payload[16:], PROTOCOL_UDP, src, server, identification=i, fragment=2))
        )
        if len(tails) == window:
            yield from tails
            tails.clear()
    yield from tails


def trial(exe, capture, sessions, packets, heap):
    with tempfile.TemporaryDirectory(dir=capture.parent) as tmp:
        index = Path(tmp) / "index"
        rss = Path(tmp) / "rss"
        command = [
            "timeout",
            "--kill-after=3",
            "30",
            "prlimit",
            f"--as={512 * MIB}",
            f"--fsize={64 * MIB}",
            "--",
        ]
        if heap:
            command += ["env", "LC_ALL=C", "LD_PRELOAD=libmemusage.so"]
        else:
            command += ["/usr/bin/time", "-o", rss, "-f", "%M"]
        proc = subprocess.run(
            [*command, exe, "build", capture, index, *PROFILE],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            check=True,
        )
        (run,) = (index / "runs").iterdir()
        raw = (run / "receipt.json").read_bytes()
        receipt = json.loads(raw)
        if (
            int(receipt["source"]["packets"]) != packets
            or int(receipt["frames"]["assigned"]) != packets
            or int(receipt["sessions"]["records"]) != sessions
            or int(receipt["sessions"]["ledger_cuts"]) != max(0, sessions - SLOTS)
        ):
            raise ValueError("incorrect frame partition or session count")
        digest = hashlib.sha256(raw).hexdigest()
        if not heap:
            return digest, int(rss.read_text())
        usage = re.search(rb"heap total: (\d+), heap peak: (\d+)", proc.stderr)
        if not usage:
            raise RuntimeError("glibc libmemusage summary unavailable")
        stats = json.loads(next(line for line in proc.stderr.splitlines() if line.startswith(b"{")))
        return digest, dict(
            heap_total=int(usage[1]),
            heap_peak=int(usage[2]),
            peak_work_bytes=int(stats["peak_work_bytes"]),
        )


def measure(exe, root, sessions, window):
    capture = root / "source.pcap"
    datagrams = max(MIN_DATAGRAMS, sessions)
    capture.write_bytes(pcap(frames(sessions, window, datagrams), lambda i: (1700000000, i)))
    packets = (2 if window else 1) * datagrams
    digest, heap = trial(exe, capture, sessions, packets, True)
    peaks = []
    for _ in range(3):
        actual, peak = trial(exe, capture, sessions, packets, False)
        if actual != digest:
            raise ValueError("index receipts differ across trials")
        peaks.append(peak)
    return dict(
        sessions=sessions,
        fragment_window=window,
        packets=packets,
        source_bytes=capture.stat().st_size,
        receipt_sha256=digest,
        **heap,
        rss_kib=peaks,
        median_peak_rss_kib=statistics.median(peaks),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("target/release"))
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--external-bytes", type=int, required=True)
    args = parser.parse_args()
    exe = args.bin / "pcap-index"
    demo.preflight(args.bin, args.scratch, args.external_bytes, reserve=128 * MIB)
    with exe.open("rb") as handle:
        sha = hashlib.file_digest(handle, "sha256").hexdigest()
    for sessions, window in CASES:
        with tempfile.TemporaryDirectory(dir=args.scratch) as tmp:
            result = measure(exe, Path(tmp), sessions, window)
            print(json.dumps(dict(index_sha256=sha, profile=PROFILE, **result)), flush=True)


if __name__ == "__main__":
    main()
