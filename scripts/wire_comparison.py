"""Run two independent readers on the same small, generated capture."""

import hashlib
import io
import struct
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from scripts.demo import require
from scripts.product_fixtures import pcap
from tools.evidence.index import ChainReader


def analyze(binary, root, packets, profile=None, *, link=1):
    source = root / "comparison.pcap"
    raw = pcap(packets, link)
    source.write_bytes(raw)
    result = subprocess.check_output(
        [
            binary,
            "analyze",
            source,
            "--max-source-bytes",
            "65536",
            "--max-output-bytes",
            "1048576",
            "--max-packets",
            "16",
            "--strict-checksums",
            *(["--profile", profile] if profile else []),
        ],
        timeout=10,
    )
    events = [event for _, event in ChainReader(io.BytesIO(result))]
    terminal = events[-1]["data"]
    check("source", "sha256", hashlib.sha256(raw).hexdigest(), terminal["source_sha256"])
    check("source", "packets", len(packets), int(terminal["packets"]))
    return events


def reference(tshark, capture, names, dispatch=None):
    output = subprocess.check_output(
        [
            tshark,
            "-n",
            "-r",
            "-",
            "-c",
            "16",
            *[part for rule in dispatch or [] for part in ("-d", rule)],
            "-T",
            "fields",
            *[part for name in names for part in ("-e", name)],
        ],
        input=capture,
        timeout=15,
    ).decode()
    return [dict(zip(names, line.split("\t"), strict=True)) for line in output.splitlines()]


def check(frame, name, value, observed):
    require(
        value == observed, "comparison", f"{frame} {name}: native {value!r}, tshark {observed!r}"
    )


@dataclass(frozen=True)
class Profile:
    packets: Callable
    project: Callable
    frames: Sequence[int]
    count: int
    dispatch: tuple[str, ...] = ()
    link: int = 1

    def project_events(self, events, name):
        rows = {}
        for event in events:
            if (
                event["kind"] not in ("network.observed", "protocol.message")
                or event["protocol"] != name
            ):
                continue
            values = self.project(event["data"])
            if values is None:
                continue
            spans = event["evidence"]["spans"]
            require(len(spans) == 1, name, "message spans")
            frame = int(spans[0]["frame"])
            require(frame not in rows, name, "duplicate frame")
            rows[frame] = values
        check(name, "frames", sorted(rows), list(self.frames))
        check(name, "field count", sum(map(len, rows.values())), self.count)
        return rows

    def compare(self, binary, tshark, root, name):
        packets = self.packets()
        rows = self.project_events(
            analyze(binary, root, packets, profile="ics-full", link=self.link), name
        )
        names = sorted({k for row in rows.values() for k in row})
        oracle = reference(tshark, pcap(packets, self.link), names, self.dispatch)
        check(name, "packet count", len(packets), len(oracle))
        for frame, row in rows.items():
            for key, v in row.items():
                compare_field(frame, key, v, oracle[frame - 1][key])
        return {
            "packets": len(packets),
            "messages": len(rows),
            "fields_matched": self.count,
            "capture_sha256": hashlib.sha256(pcap(packets, self.link)).hexdigest(),
            "dispatch": self.dispatch,
        }


def compare_field(frame, key, value, observed):
    require(observed != "", "comparison", f"{frame} {key}: missing reference value")
    if isinstance(value, tuple):
        # One field per frame, even when the product exposes two derived values.
        raw = observed.encode()
        digest = hashlib.sha256(raw).hexdigest()
        observed = (len(raw), digest) if len(value) == 2 else (digest,)
    elif isinstance(value, int):
        observed = int(observed, 0)
    elif isinstance(value, list):
        require(all(observed.split(",")), "comparison", f"{frame} {key}: missing occurrence")
        if value and isinstance(value[0], float):
            # Compare the same binary32 after decimal presentation by both readers.
            observed = [struct.pack("!f", float(x)) for x in observed.split(",")]
            value = [struct.pack("!f", x) for x in value]
        else:
            observed = [int(x, 0) for x in observed.split(",")]
    check(frame, key, value, observed)
