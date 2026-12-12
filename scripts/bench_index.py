"""Measure the native index and the export and analysis of one selected session."""

import json
import shutil
import struct
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.fixture_builder import PROTOCOL_UDP, ethernet, ipv4, udp

MIB = 1 << 20
SORT_BYTES = 384 << 10
WORK_BYTES = 512 * MIB
MAX_INPUT = 128 * MIB
RSS_KIB = {"pcap-index": 10240, "pcap-session": 26624}
SHAPES = ("small", "large", "long")


def generate(path, mib, shape):
    """Three known session lengths followed by variable packet density and sort pressure."""
    if shape not in SHAPES or not 1 <= mib <= 1024:
        raise ValueError("invalid shape or size")
    if shutil.disk_usage(path.parent).free < 2 * mib * MIB:
        raise OSError("not enough scratch space")
    server = bytes((192, 0, 2, 2))
    payload = bytes(1400 if shape == "large" else 18)
    skipped = ethernet(bytes(46), 0x88B5)
    sessions = packets = unassigned = 0
    with path.open("xb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        while f.tell() < mib * MIB:
            client = (0x0A000001 + sessions).to_bytes(4, "big")
            frame = ethernet(
                ipv4(udp(payload, client, server, 41000, 502), PROTOCOL_UDP, client, server)
            )
            sessions += 1
            count = (8, 32, 128)[sessions - 1] if sessions <= 3 else 256
            if shape == "long":
                count = (mib * MIB - 24 + len(frame) + 15) // (16 + len(frame))
            for i in range(count):
                data = frame
                if shape != "long" and sessions > 3 and i % 8 == 7:
                    data = skipped
                    unassigned += 1
                sec, usec = divmod(packets * 50, 1000000)
                f.write(struct.pack("<IIII", 1700000000 + sec, usec, len(data), len(data)))
                f.write(data)
                packets += 1
    return dict(
        capture=str(path),
        shape=shape,
        bytes=path.stat().st_size,
        packets=packets,
        sessions=sessions,
        unassigned=unassigned,
    )


def _timed(command, directory):
    report = directory / "time.txt"
    started = time.monotonic()
    proc = subprocess.run(
        ["/usr/bin/time", "-o", report, "-f", "%M", *command],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=120,
        check=True,
    )
    return time.monotonic() - started, int(report.read_text()), proc.stderr


def _check_counts(receipt, expected, published, steady):
    source = receipt["source"]
    frames = receipt["frames"]
    packets = expected["packets"]
    unassigned = expected["unassigned"]
    assigned = packets - unassigned
    seen = (
        int(source["bytes"]),
        int(source["packets"]),
        int(source["records"]),
        int(frames["assigned"]),
        int(frames["unassigned"]),
        int(receipt["sessions"]["records"]),
        int(receipt["sessions"]["ledger_cuts"]),
    )
    if seen != (
        expected["bytes"],
        packets,
        packets + 1,
        assigned,
        unassigned,
        expected["sessions"],
        max(0, expected["sessions"] - 256) if steady else 0,
    ):
        raise ValueError(f"index counts {seen} disagree with generator {expected}")
    per_row = 1536 if expected["shape"] == "mixed" else 1152
    maximum = (
        256
        + 71
        + packets * 64
        + assigned * 8
        + per_row * expected["sessions"]
        + 512 * unassigned
        + 4096
    )
    if published > maximum:
        raise ValueError(f"index wrote {published} bytes, maximum {maximum}")
    return maximum


def _indexed(binaries, capture, root, expected, steady):
    size = capture.stat().st_size
    if size > MAX_INPUT or shutil.disk_usage(root).free < WORK_BYTES + 128 * MIB:
        raise ValueError("index benchmark needs input <= 128 MiB and 640 MiB of free scratch")
    index = root / "index"
    elapsed, peak, stderr = _timed(
        [
            binaries / "pcap-index",
            "build",
            capture,
            index,
            "--measure-work",
            "--object-key",
            "bench",
            "--object-version",
            "v1",
            "--source-bytes",
            str(MAX_INPUT),
            "--max-sessions",
            "256" if steady else "4096",
            "--ledger-full",
            "cut" if steady else "fail",
            "--work-bytes",
            str(WORK_BYTES),
            "--sort-memory",
            str(2 * MIB if steady else SORT_BYTES),
            "--metadata-records",
            "1024",
            "--fragment-bytes",
            "65536",
            "--tcp-provisional-fins",
            "8",
        ],
        root,
    )
    (run,) = (index / "runs").iterdir()
    receipt = json.loads((run / "receipt.json").read_bytes())
    work = json.loads(stderr)
    spills = {k: int(v) for k, v in work["spill_bytes"].items()}
    published = sum(p.stat().st_size for p in run.iterdir())
    packets = int(receipt["source"]["packets"])
    item = dict(
        command="pcap-index",
        source=capture.name,
        exit=0,
        seconds=elapsed,
        peak_rss_kib=peak,
        source_bytes=size,
        output_bytes=published,
        packets=packets,
        mib_per_second=size / MIB / elapsed,
        packets_per_second=packets / elapsed,
        bytes_per_packet=published / packets if packets else None,
        bytes_per_input_byte=published / size,
        ledger_cuts=int(receipt["sessions"]["ledger_cuts"]),
        peak_work_bytes=int(work["peak_work_bytes"]),
        spill_written=spills,
        spill_read_bytes=sum(spills.values()),
    )
    if expected is not None:
        item["maximum_bytes"] = _check_counts(receipt, expected, published, steady)
        if expected["shape"] == "long":
            with (run / "session-frames.bin").open("rb") as frames:
                for frame in range(1, packets + 1):
                    if frames.read(8) != struct.pack("<Q", frame):
                        raise ValueError("long session lost frame order")
                if frames.read(1):
                    raise ValueError("long session contains extra frames")
    return run, item


def _replay(binaries, capture, run, root, session):
    limits = [
        "--max-packets",
        "16384",
        "--document-bytes",
        str(32 * MIB),
        "--max-bytes",
        str(16 * MIB),
    ]
    exe = binaries / "pcap-session"
    with TemporaryDirectory(dir=root) as path:
        out = Path(path)
        export, a, _ = _timed(
            [
                exe,
                "export-session",
                run,
                capture,
                out,
                session["identity"],
                "--max-ranges",
                "16384",
                *limits,
            ],
            root,
        )
        analysis, b, _ = _timed([exe, "replay-session", out, *limits], root)
        size = (out / "session.pcapng").stat().st_size
        return dict(
            command="pcap-session",
            source=capture.name,
            exit=0,
            seconds=export + analysis,
            session=session["identity"],
            packets=int(session["frames"]["count"]),
            peak_rss_kib=max(a, b),
            source_bytes=size,
            export_seconds=export,
            analysis_seconds=analysis,
            output_bytes=sum(p.stat().st_size for p in out.iterdir()),
        )


def measure(binaries, capture, scratch, only=None, expected=None, *, steady=False):
    with TemporaryDirectory(dir=scratch) as folder:
        root = Path(folder)
        run, index = _indexed(binaries, capture, root, expected, steady)
        results = [index] if not only or "pcap-index" in only else []
        if not only or "pcap-session" in only:
            wanted = 3 if expected and expected["shape"] in ("small", "large") else 1
            with (run / "sessions.ndjson").open() as lines:
                for line in lines:
                    session = json.loads(line)
                    if int(session["frames"]["count"]) <= 16384:
                        results.append(_replay(binaries, capture, run, root, session))
                        wanted -= 1
                        if not wanted:
                            break
                else:
                    raise ValueError("missing bounded session for replay")
        return results


def scale(binaries, scratch):
    """Repeat the fixed-capacity experiment independently of the small acceptance gate."""
    # Keep 16 MiB as a ramp-up control. At 96 MiB the row sort also
    # encounters an intermediate merge under the same limits.
    for shape, sizes in (("small", (16, 32, 64, 96)), ("long", (1, 2, 4, 8))):
        for size in sizes:
            with TemporaryDirectory(dir=scratch) as directory:
                path = Path(directory) / f"{shape}-{size}.pcap"
                stats = generate(path, size, shape)
                steady = shape == "small"
                for i in range(7 if steady else 2):
                    (item,) = measure(binaries, path, scratch, ["pcap-index"], stats, steady=steady)
                    if steady and not all(
                        item["spill_written"].get(k) for k in ("rows", "sessions", "unassigned")
                    ):
                        raise ValueError("sort did not saturate")
                    yield dict(item, iteration=i + 1)
