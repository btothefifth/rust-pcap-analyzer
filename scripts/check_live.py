"""Opt-in local loopback check of the live provider, event timing and exact offline replay."""

import argparse
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager, suppress
from pathlib import Path

from scripts.demo import require
from scripts.fixture_builder import modbus_adu
from tools.product.live import verify

QUERY = bytes.fromhex("5123 0100 0001 0000 0000 0000 046c697665 0474657374 00 0001 0001")
SOURCE_BYTES = 65536
OUTPUT_BYTES = 1048576


def limits(packets):
    return [
        "--max-source-bytes",
        str(SOURCE_BYTES),
        "--max-output-bytes",
        str(OUTPUT_BYTES),
        "--max-packets",
        str(packets),
    ]


@contextmanager
def provider(command, stdout=subprocess.PIPE):
    with subprocess.Popen(
        command, stdout=stdout, stderr=subprocess.PIPE, start_new_session=True
    ) as proc:
        try:
            yield proc
        except BaseException:
            with suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            raise


@contextmanager
def following(proc, path, *, wrapped):
    deadline = time.monotonic() + 3

    def check_running(until):
        if proc.poll() is not None:
            raise RuntimeError(f"live capture stopped early: {proc.stderr.read().decode()}")
        if time.monotonic() >= until:
            raise TimeoutError("no live event before provider deadline")
        time.sleep(0.01)

    while True:
        try:
            stream = path.open("rb")
            break
        except FileNotFoundError:
            check_running(deadline)
    with stream:

        def wait_for(predicate, seconds, count=1):
            until = time.monotonic() + seconds
            line = bytearray()
            while count:
                line.extend(stream.readline())
                if not line.endswith(b"\n"):
                    check_running(until)
                    continue
                row = json.loads(line)
                if predicate(row["event"] if wrapped else row):
                    count -= 1
                line.clear()

        yield wait_for


@contextmanager
def live_events(proc, directory):
    with following(proc, directory / "events.ndjson.partial", wrapped=True) as wait_for:
        wait_for(lambda e: e["kind"] == "capture.metadata", 3, 2)
        yield wait_for


@contextmanager
def watched(directory, log, packets, timeout=9):
    command = [
        sys.executable,
        "-B",
        "-m",
        "tools.product.live",
        "watch",
        directory,
        "--max-view-bytes",
        str(OUTPUT_BYTES),
        "--timeout-seconds",
        str(timeout),
        *limits(packets),
    ]
    with (
        log.open("xb") as output,
        provider(command, output) as proc,
        following(proc, log, wrapped=False) as wait_for,
    ):
        yield proc, wait_for


def check(binary, directory):
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rx,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx,
    ):
        rx.bind(("127.0.0.1", 0))
        tx.connect(rx.getsockname())
        capture_filter = (
            "ip and src host 127.0.0.1 and dst host 127.0.0.1 "
            f"and udp src port {tx.getsockname()[1]} and udp dst port {rx.getsockname()[1]}"
        )
        command = [
            binary,
            "live",
            directory,
            "--allow-live-capture",
            "--interface",
            "lo",
            "--filter",
            capture_filter,
            "--duration",
            "6",
            *limits(3),
        ]
        log = directory.parent / "watched.ndjson"
        with (
            provider(command) as proc,
            live_events(proc, directory) as wait_for,
            watched(directory, log, 3) as (monitor, observe),
        ):
            marker = directory / "receipt.json"
            sent = time.monotonic()
            tx.send(QUERY)
            wait_for(lambda e: e["kind"] == "protocol.message" and e["protocol"] == "dns", 2)
            latency = time.monotonic() - sent
            observe(
                lambda r: (
                    r["provisional"]
                    and r["event_kind"] == "protocol.message"
                    and r["protocol"] == "dns"
                ),
                2,
            )
            projected = time.monotonic() - sent
            require(proc.poll() is None and not marker.exists(), "live", "premature commit")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as excluded:
                excluded.sendto(b"outside-filter", rx.getsockname())
            tx.send(QUERY)
            tx.send(QUERY)
            result, err = proc.communicate(timeout=9)
            _, diagnostic = monitor.communicate(timeout=5)
            require(monitor.returncode == 0, "watch", diagnostic.decode())
        require(proc.returncode == 0, "live", err.decode())
        require(marker.read_bytes() == result, "live", "receipt bytes")
        receipt = json.loads(result)
    require(
        verify(
            directory, max_source_bytes=SOURCE_BYTES, max_output_bytes=OUTPUT_BYTES, max_packets=3
        )
        == receipt,
        "live",
        "invalid recording",
    )
    source = directory / "capture.pcapng"
    data = source.read_bytes()
    require(data.count(QUERY) == 3 and b"outside-filter" not in data, "live", "capture filter")
    require(receipt["source_sha256"] == hashlib.sha256(data).hexdigest(), "live", "source digest")
    replay = subprocess.check_output([binary, "analyze", source, *limits(3)], timeout=10)
    require(replay == (directory / "events.ndjson").read_bytes(), "live", "different replay")
    rows = [json.loads(line) for line in replay.splitlines()]
    require(len(rows) == int(receipt["events"]) and int(receipt["packets"]) == 3, "live", "counts")
    require(rows[-1]["event_sha256"] == receipt["last_event_sha256"], "live", "final event")
    require(
        sum(
            r["event"]["kind"] == "protocol.message" and r["event"]["protocol"] == "dns"
            for r in rows
        )
        == 3,
        "live",
        "DNS observations",
    )
    *observations, terminal = [json.loads(line) for line in log.read_bytes().splitlines()]
    require(
        terminal["kind"] == "watch.verified"
        and terminal["last_event_sha256"] == receipt["last_event_sha256"]
        and len(observations) == int(receipt["events"])
        and all(r["provisional"] for r in observations),
        "watch",
        "terminal and provisional count",
    )
    require(
        terminal["statistics"] == receipt["statistics"], "watch", "verified provider statistics"
    )
    require(
        terminal["events_sha256"] == hashlib.sha256(replay).hexdigest(),
        "watch",
        "verified event stream digest",
    )
    for summary, row in zip(observations, rows, strict=True):
        require(
            summary["sequence"] == row["event"]["sequence"]
            and summary["event_kind"] == row["event"]["kind"]
            and summary["event_sha256"] == row["event_sha256"],
            "watch",
            "mapped event",
        )
    return {
        "receipt": receipt,
        "first_dns_seconds": latency,
        "both_views_visible_seconds": projected,
        "verified_view": True,
        "identical_replay": True,
    }


def check_tcp(binary, directory):
    request = modbus_adu(bytes.fromhex("03 abcd 0002"))
    response = modbus_adu(bytes.fromhex("03 04 1234 5678"))
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as clock,
    ):
        clock.bind(("127.0.0.1", 0))
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(3)
        port = str(server.getsockname()[1])
        tcp_limits = [*limits(24), "--modbus-port", port, "--idle-frames", "2"]
        capture_filter = (
            "ip and src host 127.0.0.1 and dst host 127.0.0.1 "
            f"and (tcp port {port} or udp dst port {clock.getsockname()[1]})"
        )
        cmd = [
            binary,
            "live",
            directory,
            "--allow-live-capture",
            "--flush-records",
            "--interface",
            "lo",
            "--duration",
            "5",
            "--filter",
            capture_filter,
            *tcp_limits,
        ]
        with provider(cmd) as proc, live_events(proc, directory) as wait_for:
            with (
                socket.create_connection(server.getsockname(), timeout=2) as client,
                server.accept()[0] as peer,
            ):
                peer.settimeout(2)
                client.sendall(request)
                require(
                    peer.recv(len(request), socket.MSG_WAITALL) == request,
                    "live",
                    "TCP request",
                )
                peer.sendall(response)
                require(
                    client.recv(len(response), socket.MSG_WAITALL) == response,
                    "live",
                    "TCP response",
                )
                peer.shutdown(socket.SHUT_WR)
                require(client.recv(1) == b"", "live", "server half-close")
                client.shutdown(socket.SHUT_WR)
                require(peer.recv(1) == b"", "live", "client half-close")
            wait_for(lambda e: e["kind"] == "packet.observed", 2, 7)
            preview = [
                json.loads(line)
                for line in subprocess.check_output(
                    [binary, "preview", directory, *tcp_limits], timeout=2
                ).splitlines()
            ]
            require(
                preview[-1]["kind"] == "preview.end"
                and all(row["provisional"] for row in preview)
                and any("read_mapping" in row["data"]["data"] for row in preview[:-1])
                and proc.poll() is None
                and not (directory / "receipt.json").exists(),
                "live",
                "quiet TCP preview missing before the window cut",
            )
            for _ in range(3):
                clock.sendto(QUERY, clock.getsockname())
            wait_for(lambda e: "read_mapping" in e["data"], 3)
            require(
                proc.poll() is None and not (directory / "receipt.json").exists(),
                "live",
                "TCP mapping only visible after capture",
            )
            result, err = proc.communicate(timeout=8)
        require(proc.returncode == 0, "live", err.decode())
    receipt = json.loads(result)
    require(
        verify(
            directory, max_source_bytes=SOURCE_BYTES, max_output_bytes=OUTPUT_BYTES, max_packets=24
        )
        == receipt,
        "live",
        "invalid recording",
    )
    source = directory / "capture.pcapng"
    prefix = preview[-1]["data"]
    require(
        hashlib.sha256(source.read_bytes()[: int(prefix["source_bytes"])]).hexdigest()
        == prefix["source_sha256"],
        "live",
        "preview prefix differs",
    )
    replay = subprocess.check_output([binary, "analyze", source, *tcp_limits], timeout=10)
    require(replay == (directory / "events.ndjson").read_bytes(), "live", "TCP replay differs")
    rows = [json.loads(line)["event"] for line in replay.splitlines()]
    reads = [r["data"]["read_mapping"] for r in rows if "read_mapping" in r["data"]]
    require(
        len(reads) == 1
        and reads[0]["starting_address_zero_based"] == 0xABCD
        and reads[0]["quantity"] == 2,
        "live",
        "Modbus transaction",
    )
    index = [
        binary.with_name("pcap-index"),
        "build",
        source,
        directory.parent / "index",
        "--object-key",
        "loopback",
        "--object-version",
        "1",
        "--source-bytes",
        str(SOURCE_BYTES),
        "--max-sessions",
        "32",
        "--sort-memory",
        "1048576",
        "--work-bytes",
        "4194304",
    ]
    run = subprocess.check_output(index, timeout=10)
    require(run == subprocess.check_output(index, timeout=10), "live", "reopened index differs")
    indexed = json.loads(run)["source"]
    require(
        indexed["sha256"] == receipt["source_sha256"] and indexed["packets"] == receipt["packets"],
        "live",
        "index source",
    )
    return {
        "receipt": receipt,
        "read_mapping": reads[0],
        "mapped_before_completion": True,
        "quiet_preview": prefix,
        "identical_replay": True,
        "index_verified": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-live-capture", action="store_true", required=True)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.scratch) as work:
        binary = args.bin / "pcap-product"
        print(
            json.dumps(
                {
                    "udp": check(binary, Path(work) / "udp"),
                    "tcp": check_tcp(binary, Path(work) / "tcp"),
                }
            )
        )
