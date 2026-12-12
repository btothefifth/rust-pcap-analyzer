"""Throughput and peak-memory figures for the analyzers, and a bounded memory check.

`generate` writes a synthetic capture of many interleaved TCP sessions: Modbus/TCP,
DNP3, IEC 60870-5-104 and BGP request/response traffic, each session with a handshake
and a close, plus DNS over UDP. The traffic is valid but not a production mix, so the
figures describe this tool on this machine, not a deployment.

`run` times each analyzer on a capture (and on MRT files, if given) under GNU time and
prints one JSON line per command: wall seconds, MiB/s and peak resident memory.

`check` is the gate step: it generates a small capture, runs every capture analyzer and
checks successful exit, peak memory and output size. Index runs check generator counts
and a format-specific size ceiling. Replay times include export and analysis.
The ceilings are about twice what these commands use on that one capture size, so
they catch a large memory regression at that size, not noise. Growth with the input
shows only in `run` figures across sizes (docs/STATUS.md).

    python3 -m scripts.bench generate OUT.pcap --mib 16 --shape small
    python3 -m scripts.bench run --bin target/release --scratch DIR CAPTURE [--mrt FILE]...
    python3 -m scripts.bench check --bin target/release --scratch DIR
"""

from __future__ import annotations

import argparse
import json
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

from scripts import bench_index
from scripts.fixture_builder import (
    PROTOCOL_TCP,
    PROTOCOL_UDP,
    bgp_message,
    dnp3_frame,
    ethernet,
    ipv4,
    modbus_adu,
    tcp,
    udp,
)

GNU_TIME = "/usr/bin/time"
SYN, FIN, PSH_ACK, ACK, SYN_ACK = 0x02, 0x11, 0x18, 0x10, 0x12
SERVER = bytes([10, 0, 0, 1])
# Concurrently open TCP sessions; a closed session's slot goes to a new one. With the
# DNS clients this stays under the stream engine's default 256 active flow keys.
OPEN_SESSIONS = 192
DNS_CLIENTS = 16
EXCHANGES_PER_SESSION = 64
# Bounds for every analyzer run. They are generous for a benchmark and still bounded.
LIMIT = 1 << 34
# The MRT stream store, which the chronology reads after it is imported.
MRT_KEEP = ("import-mrt-stream",)
# Peak resident KiB allowed for each capture analyzer on the `check` capture.
CHECK_MIB = 4
CHECK_CEILING_KIB = {
    "pcap-evidence": 400_000,
    "pcap-stream": 64_000,
    "pcap-product": 64_000,
    "pcap-depth": 72_000,
}


def bgp_update(session: int, exchange: int) -> bytes:
    attributes = bytes([0x40, 1, 1, 0])  # ORIGIN IGP
    path = struct.pack("!BBHH", 2, 2, 64512 + session % 1000, 65000 + exchange % 500)
    attributes += bytes([0x40, 2, len(path)]) + path
    attributes += bytes([0x40, 3, 4]) + bytes([192, 0, 2, 1 + session % 250])
    # One prefix per UPDATE: a session's 64 routes stay under the captured BGP state
    # ceiling, which a few hundred routes exceed (docs/STATUS.md).
    prefixes = bytes([24, 100 + session % 100, exchange % 256, session // 100 % 256])
    return bgp_message(
        2, struct.pack("!H", 0) + struct.pack("!H", len(attributes)) + attributes + prefixes
    )


def exchange(protocol: str, session: int, index: int) -> tuple[bytes, bytes]:
    """One request and its response, as the client and server send them."""
    if protocol == "modbus":
        request = modbus_adu(bytes([3, 0, index % 100, 0, 10]), transaction=index, unit=1)
        response = modbus_adu(bytes([3, 20]) + bytes(range(20)), transaction=index, unit=1)
        return request, response
    if protocol == "dnp3":
        sequence = index % 16
        read = bytes([0xC0 | sequence % 64, 0xC0 | sequence, 1, 60, 2, 6])
        answer = bytes([0xC0 | sequence % 64, 0xC0 | sequence, 0x81, 0, 0])
        return dnp3_frame(read, 3, 4, 0xC4), dnp3_frame(answer, 4, 3, 0x44)
    if protocol == "iec104":
        sent = index % 0x8000
        value = struct.pack("<f", float(index))
        asdu = bytes([13, 1, 3, 0]) + struct.pack("<H", 1) + struct.pack("<I", index)[:3]
        asdu += value + b"\x00"
        apci = struct.pack("<HH", sent << 1, 0)
        measurement = bytes([0x68, 4 + len(asdu)]) + apci + asdu
        acknowledgement = bytes([0x68, 4, 1, 0]) + struct.pack("<H", sent << 1)
        return acknowledgement, measurement
    # BGP: the client sends updates, the server keeps the session alive.
    return bgp_update(session, index), bgp_message(4, b"")


def opening(protocol: str, session: int) -> list[tuple[bool, bytes]]:
    """Messages before the first exchange, as (sent by the client, payload)."""
    if protocol == "iec104":
        return [(True, bytes([0x68, 4, 7, 0, 0, 0])), (False, bytes([0x68, 4, 0x0B, 0, 0, 0]))]
    if protocol == "bgp":

        def open_message(asn: int, identifier: int) -> bytes:
            return bgp_message(1, struct.pack("!BHHIB", 4, asn, 90, identifier, 0))

        return [
            (True, open_message(64512 + session % 1000, 0x0A000000 + session)),
            (False, open_message(65000, 0x0A000001)),
            (True, bgp_message(4, b"")),
            (False, bgp_message(4, b"")),
        ]
    return []


PORTS = {"modbus": 502, "dnp3": 20000, "iec104": 2404, "bgp": 179}
PROTOCOLS = tuple(PORTS)


class Session:
    def __init__(self, number: int) -> None:
        self.protocol = PROTOCOLS[number % len(PROTOCOLS)]
        self.client = bytes([10, 1 + (number >> 16) % 200, (number >> 8) % 256, number % 256])
        self.client_port = 1024 + number % 60000
        self.port = PORTS[self.protocol]
        self.sequence = [1000 + number, 900_000 + number]  # client, server
        self.number = number
        self.steps = self.plan()

    def plan(self):
        yield [(True, b"", SYN), (False, b"", SYN_ACK), (True, b"", ACK)]
        for from_client, payload in opening(self.protocol, self.number):
            yield [(from_client, payload, PSH_ACK), (not from_client, b"", ACK)]
        for index in range(EXCHANGES_PER_SESSION):
            request, response = exchange(self.protocol, self.number, index)
            yield [(True, request, PSH_ACK), (False, response, PSH_ACK), (True, b"", ACK)]
        yield [(True, b"", FIN), (False, b"", FIN), (True, b"", ACK)]

    def segment(self, from_client: bool, payload: bytes, flags: int) -> bytes:
        side = 0 if from_client else 1
        source, destination = (self.client, SERVER) if from_client else (SERVER, self.client)
        ports = (self.client_port, self.port) if from_client else (self.port, self.client_port)
        acknowledgement = self.sequence[1 - side] if flags != SYN else 0
        segment = tcp(
            payload,
            source,
            destination,
            *ports,
            self.sequence[side],
            acknowledgement,
            flags,
            window=65535,
        )
        self.sequence[side] += len(payload) + (1 if flags & (SYN | 0x01) else 0)
        return ethernet(ipv4(segment, PROTOCOL_TCP, source, destination))


def dns(number: int) -> bytes:
    query = struct.pack("!6H", number % 65536, 0x100, 1, 0, 0, 0)
    query += b"\x07example\x04test\x00\x00\x01\x00\x01"
    client = number % DNS_CLIENTS
    source = bytes([10, 2, 0, client])
    datagram = udp(query, source, SERVER, 10000 + client, 53)
    return ethernet(ipv4(datagram, PROTOCOL_UDP, source, SERVER))


def generate(path: Path, mib: int, shape: str = "mixed") -> dict:
    """Write about `mib` MiB of interleaved sessions to a new file at `path`."""
    if not 1 <= mib <= 1024:
        raise ValueError("fixture size must be 1 to 1024 MiB")
    if shape != "mixed":
        return bench_index.generate(path, mib, shape)
    target = mib << 20
    if shutil.disk_usage(path.parent).free < 2 * target:
        raise OSError("not enough free space for the requested capture")
    sessions = [Session(number) for number in range(OPEN_SESSIONS)]
    started = len(sessions)
    packets = written = 0
    with path.open("xb", buffering=1 << 20) as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        written = 24
        while written < target:
            for slot, session in enumerate(sessions):
                step = next(session.steps, None)
                if step is None:
                    sessions[slot] = session = Session(started)
                    started += 1
                    step = next(session.steps)
                frames = [session.segment(*part) for part in step]
                if packets % 16 == 0:
                    frames.append(dns(packets))
                for frame in frames:
                    seconds, micros = divmod(packets * 50, 1_000_000)
                    header = struct.pack(
                        "<IIII", 1_700_000_000 + seconds, micros, len(frame), len(frame)
                    )
                    out.write(header + frame)
                    written += 16 + len(frame)
                    packets += 1
    return {
        "capture": str(path),
        "bytes": written,
        "packets": packets,
        "sessions": started + 1,
        "unassigned": 0,
        "shape": shape,
    }


def measure(name: str, command: list[str], source: Path, scratch: Path, keep: bool) -> dict:
    """Run one command under GNU time. Its stdout is counted and dropped. The directory
    `scratch/name`, where a command that writes a workspace puts it, is counted and,
    unless `keep` (a later command reads it), removed. A command that fails has no
    throughput figure."""
    workspace, errors = scratch / name, scratch / f"{name}.stderr"
    started = time.monotonic()
    with (
        errors.open("wb") as error_log,
        subprocess.Popen(
            [GNU_TIME, "-f", "peak_rss_kib %M", *command], stdout=subprocess.PIPE, stderr=error_log
        ) as process,
    ):
        output_bytes = 0
        while chunk := process.stdout.read(1 << 20):
            output_bytes += len(chunk)
    seconds = time.monotonic() - started
    if workspace.is_dir():
        output_bytes += sum(f.stat().st_size for f in workspace.rglob("*") if f.is_file())
        if not keep:
            shutil.rmtree(workspace)
    peak = errors.read_text(errors="replace").rsplit("peak_rss_kib ", 1)[-1].split()[0]
    return {
        "command": name,
        "source": source.name,
        "exit": process.returncode,
        "seconds": round(seconds, 3),
        "mib_per_second": (
            round(source.stat().st_size / (1 << 20) / seconds, 2)
            if process.returncode == 0
            else None
        ),
        "peak_rss_kib": int(peak),
        "source_bytes": source.stat().st_size,
        "output_bytes": output_bytes,
    }


def capture_commands(binaries: Path, capture: Path, scratch: Path) -> dict[str, list[str]]:
    """Each capture analyzer, writing to stdout or to the workspace `scratch/<name>`."""
    limit = str(LIMIT)
    return {
        "pcap-evidence": [
            str(binaries / "pcap-evidence"),
            "analyze",
            str(capture),
            "--max-input-mib",
            str(LIMIT >> 20),
        ],
        "pcap-stream": [
            str(binaries / "pcap-stream"),
            "analyze",
            str(capture),
            "--source-bytes",
            limit,
        ],
        "pcap-product": [
            str(binaries / "pcap-product"),
            "analyze",
            str(capture),
            "--max-source-bytes",
            limit,
            "--max-output-bytes",
            limit,
        ],
        "pcap-depth": [
            str(binaries / "pcap-depth"),
            "analyze",
            str(capture),
            "--workspace",
            str(scratch / "pcap-depth"),
            "--max-source-bytes",
            limit,
            "--max-output-bytes",
            limit,
            "--max-bgp-journal-bytes",
            limit,
        ],
    }


def mrt_commands(binaries: Path, mrt: Path, scratch: Path) -> dict[str, list[str]]:
    """Import an MRT file as a stream store and as a journal, and read the stream store's
    chronology. The stream store is kept for the chronology (`MRT_KEEP`)."""
    depth = str(binaries / "pcap-depth")
    # The stream commands' ceilings (crates/bgp/src/cli/stream.rs); 16 MiB records fit
    # a real UPDATE's repeated per-route evidence.
    limits = ["--max-source-bytes", str(8 << 30), "--max-store-bytes", str(16 << 30),
              "--max-record-bytes", str(16 << 20), "--max-records", str(10_000_000),
              "--max-work", str(1 << 40)]  # fmt: skip
    store = scratch / "import-mrt-stream"
    return {
        "import-mrt-stream": [
            depth,
            "bgp",
            "import-mrt-stream",
            str(mrt),
            "--workspace",
            str(store),
            "--source-id",
            "bench",
            "--checkpoint",
            "bench",
            *limits,
        ],
        "chronology": [
            depth,
            "bgp",
            "chronology",
            str(store / "bgp.mrt-stream"),
            "--workspace",
            str(scratch / "chronology"),
            *limits,
            "--max-output-bytes",
            str(4 << 30),
        ],
        "import-mrt": [
            depth,
            "bgp",
            "import-mrt",
            str(mrt),
            "--workspace",
            str(scratch / "import-mrt"),
            "--source-id",
            "bench",
            "--checkpoint",
            "bench",
            "--max-mrt-bytes",
            str(64 << 20),
            "--max-journal-bytes",
            str(LIMIT),
        ],
    }


def run_all(
    commands: dict[str, list[str]], source: Path, scratch: Path, keep: tuple[str, ...] = ()
) -> list[dict]:
    results = []
    for name, command in commands.items():
        result = measure(name, command, source, scratch, name in keep)
        print(json.dumps(result), flush=True)
        results.append(result)
    return results


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="action", required=True)
    g = sub.add_parser("generate")
    g.add_argument("capture", type=Path)
    g.add_argument("--mib", type=int, required=True)
    g.add_argument("--shape", choices=("mixed", *bench_index.SHAPES), default="mixed")
    for name in ("run", "check", "index-scale"):
        p = sub.add_parser(name)
        p.add_argument("--bin", type=Path, required=True)
        p.add_argument("--scratch", type=Path, required=True)
    r = sub.choices["run"]
    r.add_argument("capture", type=Path, nargs="?")
    r.add_argument("--mrt", type=Path, action="append", default=[])
    r.add_argument("--only", action="append", help="run only these commands (repeatable)")
    arguments = parser.parse_args(argv)

    if arguments.action == "generate":
        print(json.dumps(generate(arguments.capture, arguments.mib, arguments.shape)))
        return 0
    if not Path(GNU_TIME).is_file():
        print(f"bench: {GNU_TIME} is required", file=sys.stderr)
        return 2
    arguments.scratch.mkdir(parents=True, exist_ok=False)
    if arguments.action == "index-scale":
        for result in bench_index.scale(arguments.bin, arguments.scratch):
            print(json.dumps(result), flush=True)
        return 0
    if arguments.action == "check":
        capture = arguments.scratch / "check.pcap"
        mixed = generate(capture, CHECK_MIB)
        results = run_all(
            capture_commands(arguments.bin, capture, arguments.scratch), capture, arguments.scratch
        )
        # Every analyzer writes more than it reads on this traffic (docs/STATUS.md shows
        # 45x to 91x), so output smaller than the capture means work was skipped.
        failed = [
            r["command"]
            for r in results
            if r["exit"] != 0
            or r["peak_rss_kib"] > CHECK_CEILING_KIB[r["command"]]
            or r["output_bytes"] < r["source_bytes"]
        ]
        for shape in ("mixed", "small", "large"):
            source = capture if shape == "mixed" else arguments.scratch / f"{shape}.pcap"
            expected = mixed if shape == "mixed" else generate(source, 1, shape)
            try:
                for result in bench_index.measure(
                    arguments.bin, source, arguments.scratch, expected=expected
                ):
                    print(json.dumps(result), flush=True)
                    if result["peak_rss_kib"] > bench_index.RSS_KIB[result["command"]]:
                        failed.append(result["command"])
            finally:
                source.unlink()
        if failed:
            print(
                f"bench: over the exit, memory or work bound: {', '.join(failed)}", file=sys.stderr
            )
        return 1 if failed else 0

    def chosen(commands: dict[str, list[str]]) -> dict[str, list[str]]:
        return {k: v for k, v in commands.items() if not arguments.only or k in arguments.only}

    if not arguments.capture and not arguments.mrt:
        parser.error("supply a capture or --mrt")
    supported = set()
    if arguments.capture:
        supported.update(capture_commands(arguments.bin, arguments.capture, arguments.scratch))
        supported.update(bench_index.RSS_KIB)
    if arguments.mrt:
        supported.update(mrt_commands(arguments.bin, arguments.mrt[0], arguments.scratch))
    if set(arguments.only or []) - supported:
        parser.error("unknown command or missing input for --only")
    results = []
    if arguments.capture:
        commands = capture_commands(arguments.bin, arguments.capture, arguments.scratch)
        results += run_all(chosen(commands), arguments.capture, arguments.scratch)
        if not arguments.only or set(arguments.only).intersection(bench_index.RSS_KIB):
            for item in bench_index.measure(
                arguments.bin, arguments.capture, arguments.scratch, arguments.only
            ):
                print(json.dumps(item), flush=True)
    for index, mrt in enumerate(arguments.mrt):
        directory = arguments.scratch / f"mrt{index}"
        directory.mkdir()
        commands = chosen(mrt_commands(arguments.bin, mrt, directory))
        results += run_all(commands, mrt, directory, keep=MRT_KEEP)
    return 1 if any(r["exit"] not in (0, 4) for r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
