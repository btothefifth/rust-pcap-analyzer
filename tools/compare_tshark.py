#!/usr/bin/env python3
"""Compare this tool's decodes of real captures with tshark's.

The captures are the caller's (nothing here downloads or keeps them). For each
capture the snapshot report (`pcap-evidence analyze`) and the depth events
(`pcap-depth analyze`) are compared with tshark's field export on:

- frames: count, captured and original length, exact timestamp;
- addressing: whether each packet has the endpoints of a TCP segment or UDP
  datagram (the innermost, in a tunnel), and their addresses, ports and
  transport;
- Modbus/TCP and DNP3: each decoded message's function and identifiers, keyed
  by the frame that completes it (a Modbus exception response's function
  without its 0x80 bit, as tshark reports it);
- BGP and IEC 104: the message types (APCI formats) decoded in each frame;
- BGP endpoints: a message in a flow whose start was observed has endpoints.

A difference is a lead, not a verdict: tshark guesses where this tool reports
ambiguity, and each difference is adjudicated against the bytes before it
becomes a test. tshark dissects Modbus/TCP only on a stream whose server port
is 502, while this tool takes the role from the configured port alone, so a
connection opened from port 502 is decoded here and not there. tshark also
decodes tunnels this tool does not (Teredo, read here as plain UDP, and
IP-in-IP), so their addressing differs. tshark also lists the ports of a UDP
header whose length field this tool rejects, and omits an IP address that a
malformed source-route option hides; both show as addressing differences.
Run from the repository root:

    python3 -m tools.compare_tshark --bin target/release --scratch DIR CAPTURE...
"""

from __future__ import annotations

import argparse
import collections
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

LIMITS = ["--max-source-bytes", str(64 << 20), "--max-output-bytes", str(256 << 20)]
TSHARK_FIELDS = [
    "frame.number",
    "frame.cap_len",
    "frame.len",
    "frame.time_epoch",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "mbtcp.trans_id",
    "mbtcp.unit_id",
    "modbus.func_code",
    "dnp3.al.func",
    "dnp3.src",
    "dnp3.dst",
    "bgp.type",
    "iec60870_104.type",
]
# Layers after which tshark dissects a quoted or sampled packet, not this one.
QUOTING_LAYERS = ("icmp", "icmpv6", "sflow")
IEC104_FORMAT = {"0x00000000": "I", "0x00000001": "S", "0x00000003": "U"}


def tshark(capture: Path) -> dict[int, dict[str, list[str]]]:
    command = ["tshark", "-r", str(capture), "-T", "fields", "-E", "separator=\t"]
    command += ["-E", "aggregator=,", "-E", "occurrence=a"]
    for field in TSHARK_FIELDS:
        command += ["-e", field]
    text = subprocess.run(command, capture_output=True, text=True, check=True).stdout
    frames = {}
    for line in text.splitlines():
        values = line.split("\t")
        row = {
            field: [item for item in value.split(",") if item]
            for field, value in zip(TSHARK_FIELDS, values, strict=True)
        }
        frames[int(row["frame.number"][0])] = row
    return frames


def run(command: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(command, capture_output=True, text=True, check=False)


def snapshot(bin_dir: Path, capture: Path) -> dict:
    result = run([str(bin_dir / "pcap-evidence"), "analyze", str(capture)])
    if result.returncode not in (0, 4) or not result.stdout:
        raise RuntimeError(f"pcap-evidence analyze: {result.returncode} {result.stderr[:300]}")
    return json.loads(result.stdout)


def depth(bin_dir: Path, capture: Path, workspace: Path) -> list[dict]:
    result = run(
        [str(bin_dir / "pcap-depth"), "analyze", str(capture), "--workspace", str(workspace)]
        + LIMITS
    )
    if result.returncode not in (0, 4):
        raise RuntimeError(f"pcap-depth analyze: {result.returncode} {result.stderr[:300]}")
    events = workspace / "events.ndjson"
    if not events.is_file():
        raise RuntimeError(f"pcap-depth analyze: exit {result.returncode} published no events")
    return [json.loads(line)["event"] for line in events.read_text().splitlines()]


def addressing(packet: dict) -> tuple | None:
    """This tool's endpoints and TCP/UDP transport, or None without endpoints."""
    source, destination = packet.get("source"), packet.get("destination")
    if not (source and destination):
        return None
    transport = packet.get("transport")
    return (
        source["address"],
        destination["address"],
        source.get("port"),
        destination.get("port"),
        transport if transport in ("tcp", "udp") else None,
    )


def their_addressing(row: dict[str, list[str]]) -> tuple | None:
    """tshark's endpoints of the innermost TCP segment or UDP datagram, or None.

    This tool gives a packet endpoints only for a TCP segment or UDP datagram, and
    for a tunnel only for the innermost one. The layer order (`frame.protocols`,
    for example `eth:ethertype:ip:gre:ipv6:tcp`) picks that IP layer and the TCP or
    UDP layer after it, and each field is read at the occurrence of its own layer,
    so addresses and ports always come from one packet layer. Layers after an
    ICMP or sFlow layer are a packet it quotes or samples, not this packet; an
    inner frame after the last IP layer that is Ethernet or ARP (VXLAN or Geneve
    carrying ARP) has no endpoints.
    """
    layers = [layer for layer in ":".join(row["frame.protocols"]).split(":") if layer]
    for quoting in QUOTING_LAYERS:
        if quoting in layers:
            layers = layers[: layers.index(quoting)]
    network = [index for index, layer in enumerate(layers) if layer in ("eth", "arp", "ip", "ipv6")]
    if not network or layers[network[-1]] in ("eth", "arp"):
        return None
    family_at = network[-1]
    transport_at = next(
        (index for index in range(family_at + 1, len(layers)) if layers[index] in ("tcp", "udp")),
        None,
    )
    if transport_at is None:
        return None

    def occurrence(field: str, at: int) -> str | None:
        values = row[field]
        nth = layers[:at].count(layers[at])
        return values[nth] if nth < len(values) else None

    family, transport = layers[family_at], layers[transport_at]
    values = (
        occurrence(f"{family}.src", family_at),
        occurrence(f"{family}.dst", family_at),
        occurrence(f"{transport}.srcport", transport_at),
        occurrence(f"{transport}.dstport", transport_at),
    )
    if None in values:
        return None
    source, destination, source_port, destination_port = values
    return (source, destination, int(source_port), int(destination_port), transport)


def last_frame(packets: list[dict]) -> int:
    return max(int(packet["frame"]) for packet in packets)


def epoch_ns(text: str) -> int:
    """tshark's `frame.time_epoch` (for example `-1.250000000`) in nanoseconds."""
    negative = text.startswith("-")
    seconds, _, fraction = text.lstrip("-").partition(".")
    value = int(seconds) * 10**9 + int(fraction.ljust(9, "0")[:9])
    return -value if negative else value


def compare(capture: Path, bin_dir: Path, scratch: Path) -> dict:
    theirs = tshark(capture)
    ours = snapshot(bin_dir, capture)
    # A fresh directory of this run's own: nothing already in the scratch
    # directory is reused or removed.
    owned = Path(tempfile.mkdtemp(dir=scratch, prefix="capture-"))
    try:
        events = depth(bin_dir, capture, owned / "depth")
    finally:
        shutil.rmtree(owned)
    differences: dict[str, list] = collections.defaultdict(list)

    packets = {int(p["id"]["frame"]): p for p in ours["packets"]}
    if set(packets) != set(theirs):
        differences["frames"].append(
            {
                "ours": len(packets),
                "tshark": len(theirs),
                "missing": sorted(set(theirs) - set(packets))[:20],
            }
        )
    for frame, packet in packets.items():
        row = theirs.get(frame)
        if row is None:
            continue
        meta = packet["metadata"]
        their_ns = epoch_ns(row["frame.time_epoch"][0])
        mine = (meta["captured_len"], meta["original_len"], int(meta["timestamp"]["unix_ns"]))
        other = (int(row["frame.cap_len"][0]), int(row["frame.len"][0]), their_ns)
        if mine != other:
            differences["frame_metadata"].append({"frame": frame, "ours": mine, "tshark": other})
        mine, other = addressing(packet), their_addressing(row)
        if mine != other:
            differences["addressing"].append({"frame": frame, "ours": mine, "tshark": other})

    modbus = collections.Counter()
    dnp3 = collections.Counter()
    for application in ours["applications"]:
        for message in application["data"].get("messages", []):
            if application["protocol"] == "modbus":
                key = (
                    last_frame(message["raw"]["packets"]),
                    message["transaction"],
                    message["unit"],
                    message["function"] & 0x7F,
                )
                modbus[key] += 1
            elif application["protocol"] == "dnp3":
                key = (
                    last_frame(message["packets"]),
                    message["function"],
                    message["source"],
                    message["destination"],
                )
                dnp3[key] += 1
    their_modbus = collections.Counter()
    their_dnp3 = collections.Counter()
    for frame, row in theirs.items():
        for transaction, unit, function in zip(
            row["mbtcp.trans_id"], row["mbtcp.unit_id"], row["modbus.func_code"], strict=False
        ):
            their_modbus[(frame, int(transaction), int(unit), int(function))] += 1
        for function, source, destination in zip(
            row["dnp3.al.func"], row["dnp3.src"], row["dnp3.dst"], strict=False
        ):
            their_dnp3[(frame, int(function), int(source), int(destination))] += 1
    for name, mine, other in (("modbus", modbus, their_modbus), ("dnp3", dnp3, their_dnp3)):
        if mine != other:
            differences[name].append(
                {
                    "only_ours": sorted((mine - other).elements())[:20],
                    "only_tshark": sorted((other - mine).elements())[:20],
                }
            )

    bgp = collections.Counter()
    iec104 = collections.Counter()
    starts = set()
    for event in events:
        if event["kind"] == "flow.start":
            starts.add(event["session"])
        if event["kind"] != "protocol.message":
            continue
        data = event["data"]
        frame = last_frame(event["evidence"]["packets"])
        if data.get("protocol") == "bgp":
            bgp[(frame, int(data["fields"]["message_type"]))] += 1
            meta = data.get("depth_bgp_capture_metadata", {})
            if event["session"] in starts and not meta.get("endpoints_available"):
                differences["bgp_endpoints"].append(
                    {
                        "frame": frame,
                        "session": event["session"],
                        "reason": meta.get("endpoint_unavailable_reason"),
                    }
                )
        elif data.get("protocol") == "iec104":
            iec104[(frame, data["fields"]["format"])] += 1
    their_bgp = collections.Counter()
    their_iec104 = collections.Counter()
    for frame, row in theirs.items():
        for kind in row["bgp.type"]:
            their_bgp[(frame, int(kind))] += 1
        for kind in row["iec60870_104.type"]:
            their_iec104[(frame, IEC104_FORMAT.get(kind, kind))] += 1
    for name, mine, other in (("bgp", bgp, their_bgp), ("iec104", iec104, their_iec104)):
        if mine != other:
            differences[name].append(
                {
                    "only_ours": sorted((mine - other).elements())[:20],
                    "only_tshark": sorted((other - mine).elements())[:20],
                }
            )
    return {
        "capture": capture.name,
        "frames": len(theirs),
        "compared": {
            "modbus": sum(their_modbus.values()),
            "dnp3": sum(their_dnp3.values()),
            "bgp": sum(their_bgp.values()),
            "iec104": sum(their_iec104.values()),
        },
        "differences": dict(differences),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("captures", type=Path, nargs="+")
    args = parser.parse_args()
    if shutil.which("tshark") is None:
        print("compare_tshark: tshark is not installed", file=sys.stderr)
        return 2
    args.scratch.mkdir(parents=True, exist_ok=True)
    reports = [compare(capture, args.bin, args.scratch) for capture in args.captures]
    print(json.dumps(reports, indent=1))
    return 1 if any(report["differences"] for report in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
