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
- BGP and IEC 104: the message types (APCI formats) decoded in each frame,
  plus IEC 104 ASDU `(type_id, cause, common_address)` and IOA addresses;
- BGP endpoints: a message in a flow whose start was observed has endpoints;
- S7: `(rosctr, pdu_reference, function)` from RFC 1006 TPKT/COTP/S7;
- EtherNet/IP + CIP: ENIP `(command, session_handle, status)` and CIP service
  codes (including connected data, Multiple Service Packet, and Unconnected Send);
- OPC UA: `(message_type, chunk_type, channel_id)` (pass `--tshark-decode-as`
  when a capture uses a non-4840 port);
- MMS: confirmed PDU `invoke_id` (both bare BER and RFC 1006 ISO Session/Pres);
- GOOSE: `(app_id, st_num, sq_num, gocb_ref, conf_rev)`.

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
    "frame.cb_pen",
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
    "iec60870_asdu.typeid",
    "iec60870_asdu.causetx",
    "iec60870_asdu.addr",
    "iec60870_asdu.ioa",
    "s7comm.header.rosctr",
    "s7comm.header.pduref",
    "s7comm.param.func",
    "enip.command",
    "enip.session",
    "enip.status",
    "cip.service",
    "opcua.transport.type",
    "opcua.transport.chunk",
    "opcua.transport.scid",
    "mms.invokeID",
    "goose.appid",
    "goose.stNum",
    "goose.sqNum",
    "goose.gocbRef",
    "goose.confRev",
]
# Layers after which tshark dissects a quoted or sampled packet, not this one.
QUOTING_LAYERS = ("icmp", "icmpv6", "sflow")
IEC104_FORMAT = {"0x00000000": "I", "0x00000001": "S", "0x00000003": "U"}


def tshark(capture: Path, decode_as: tuple[str, ...] = ()) -> dict[int, dict[str, list[str]]]:
    command = ["tshark", "-r", "-"]
    for spec in decode_as:
        command += ["-d", spec]
    command += ["-T", "fields", "-E", "separator=\t", "-E", "aggregator=,", "-E", "occurrence=a"]
    for field in TSHARK_FIELDS:
        command += ["-e", field]
    with capture.open("rb") as handle:
        text = subprocess.run(
            command, stdin=handle, capture_output=True, text=True, check=True
        ).stdout
    return parse_fields(text)


def parse_fields(text: str) -> dict[int, dict[str, list[str]]]:
    """Rows of `tshark -T fields` output over `TSHARK_FIELDS`, by packet number.

    tshark lists a pcapng Custom Block as a frame (it sets `frame.cb_pen`), while
    this tool numbers packet records only: skip those rows and number the rest."""
    frames = {}
    for line in text.splitlines():
        values = line.split("\t")
        row = {
            field: [item for item in value.split(",") if item]
            for field, value in zip(TSHARK_FIELDS, values, strict=True)
        }
        if not row["frame.cb_pen"]:
            frames[len(frames) + 1] = row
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


def depth_field_map(report: dict | None) -> dict:
    if not isinstance(report, dict) or "fields" not in report:
        return {}
    return {field["name"]: field["value"] for field in report["fields"]}


def walk_cip_services(obj: object, frame: int, out: collections.Counter) -> None:
    """Collect every CIP service code (with 0x80 response bit) in a depth CPF item."""
    if not isinstance(obj, dict):
        return
    if "service" in obj and "response" in obj:
        service = int(obj["service"]) | (0x80 if obj["response"] else 0)
        out[(frame, service)] += 1
        for child in obj.get("services", []):
            walk_cip_services(child, frame, out)
        unconnected = obj.get("unconnected_send")
        if isinstance(unconnected, dict):
            walk_cip_services(unconnected.get("embedded_message"), frame, out)
    if "message" in obj:
        walk_cip_services(obj["message"], frame, out)


def their_s7(row: dict[str, list[str]]) -> tuple[list[tuple[int, int]], list[int]]:
    """tshark's S7 (ROSCTR, PDU reference) headers and parameter functions of one frame.

    Each field is one flat list for the whole frame, and a PDU without a function
    (a plain ACK) adds no entry, so the lists cannot be joined by position: they
    are compared as separate multisets.
    """
    headers = [
        (int(ros, 0), int(ref, 0))
        for ros, ref in zip(row["s7comm.header.rosctr"], row["s7comm.header.pduref"], strict=False)
    ]
    return headers, [int(fn, 0) for fn in row["s7comm.param.func"]]


def their_opcua_chunks(row: dict[str, list[str]]) -> list[tuple[str, str, int | None]]:
    """Extract (message_type, chunk_type, channel_id) tuples from a tshark frame row.

    Wireshark emits `opcua.transport.type`/`chunk`/`scid` twice for a single Abort
    (`A`) chunk when it dissects both the transport header and the abort summary;
    collapse adjacent identical Abort entries back to one chunk.
    """
    types = [t.strip() for t in row["opcua.transport.type"] if t.strip()]
    chunks = [c.strip() for c in row["opcua.transport.chunk"] if c.strip()]
    scids = [int(s, 0) for s in row["opcua.transport.scid"] if s.strip()]
    sc_index = 0
    out: list[tuple[str, str, int | None]] = []
    for mtype, chunk in zip(types, chunks, strict=False):
        scid = None
        if mtype in ("OPN", "MSG", "CLO") and sc_index < len(scids):
            scid = scids[sc_index]
            sc_index += 1
        item = (mtype, chunk, scid)
        if chunk == "A" and out and out[-1] == item:
            continue
        out.append(item)
    return out


def compare(capture: Path, bin_dir: Path, scratch: Path, decode_as: tuple[str, ...] = ()) -> dict:
    theirs = tshark(capture, decode_as=decode_as)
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
        # A packet record without a timestamp has none on either side.
        their_time = row["frame.time_epoch"]
        their_ns = epoch_ns(their_time[0]) if their_time else None
        unix_ns = meta["timestamp"]["unix_ns"]
        mine = (
            meta["captured_len"],
            meta["original_len"],
            None if unix_ns is None else int(unix_ns),
        )
        other = (int(row["frame.cap_len"][0]), int(row["frame.len"][0]), their_ns)
        if mine != other:
            differences["frame_metadata"].append({"frame": frame, "ours": mine, "tshark": other})
        mine, other = addressing(packet), their_addressing(row)
        if mine != other:
            differences["addressing"].append({"frame": frame, "ours": mine, "tshark": other})

    modbus = collections.Counter()
    dnp3 = collections.Counter()
    snapshot_iec104 = collections.Counter()
    snapshot_iec104_asdu = collections.Counter()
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
            elif application["protocol"] == "iec104":
                fr = last_frame(message["raw"]["packets"])
                snapshot_iec104[(fr, message["format"])] += 1
                if message.get("type_id") is not None:
                    snapshot_iec104_asdu[
                        (fr, message["type_id"], message["cause"], message["common_address"])
                    ] += 1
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
    iec104_asdu = collections.Counter()
    iec104_ioa = collections.Counter()
    s7 = collections.Counter()
    s7_function = collections.Counter()
    enip = collections.Counter()
    cip = collections.Counter()
    opcua = collections.Counter()
    mms = collections.Counter()
    goose = collections.Counter()
    starts = set()
    for event in events:
        if event["kind"] == "flow.start":
            starts.add(event["session"])
        if event["kind"] == "network.observed":
            data = event["data"]
            if data.get("protocol") == "goose":
                frame = last_frame(event["evidence"]["packets"])
                fm = depth_field_map(data.get("depth_observation"))
                if "app_id" in fm and "gocb_ref" in fm:
                    gocb_ref = bytes.fromhex(fm["gocb_ref"]).decode("utf-8", errors="replace")
                    goose[
                        (
                            frame,
                            int(fm["app_id"]),
                            int(fm["st_num"]),
                            int(fm["sq_num"]),
                            gocb_ref,
                            int(fm["conf_rev"]),
                        )
                    ] += 1
            continue
        if event["kind"] != "protocol.message":
            continue
        data = event["data"]
        frame = last_frame(event["evidence"]["packets"])
        proto = event.get("protocol") or data.get("protocol")
        obs = data.get("depth_observation")
        if proto == "bgp":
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
        elif proto == "iec104":
            fmt = data["fields"]["format"] if "fields" in data else data.get("format")
            if fmt is not None:
                iec104[(frame, fmt)] += 1
            fm = depth_field_map(obs)
            if "type_id" in fm:
                iec104_asdu[
                    (frame, int(fm["type_id"]), int(fm["cause"]), int(fm["common_address"]))
                ] += 1
                for fld in obs.get("fields", []):
                    if fld["name"].startswith("object[") and fld["name"].endswith(".address"):
                        iec104_ioa[(frame, int(fld["value"]))] += 1
        elif proto == "s7":
            if isinstance(obs, dict):
                for fld in obs.get("fields", []):
                    if fld["name"] == "s7" and isinstance(fld["value"], dict):
                        fm = depth_field_map(fld["value"])
                        if "rosctr" in fm:
                            s7[(frame, int(fm["rosctr"]), int(fm["pdu_reference"]))] += 1
                        if "function" in fm:
                            s7_function[(frame, int(fm["function"]))] += 1
                    elif fld["name"] == "iso_upper" and isinstance(fld["value"], dict):
                        for uf in fld["value"].get("fields", []):
                            if uf["name"] == "mms_candidate" and isinstance(uf["value"], dict):
                                fm = depth_field_map(uf["value"])
                                if "invoke_id" in fm:
                                    mms[(frame, int(fm["invoke_id"]))] += 1
        elif proto == "mms":
            fm = depth_field_map(obs)
            if "invoke_id" in fm:
                mms[(frame, int(fm["invoke_id"]))] += 1
        elif proto == "enip_cip":
            fields = data.get("fields", {})
            if "command" in fields:
                enip[
                    (
                        frame,
                        int(fields["command"]),
                        int(fields["session_handle"]),
                        int(fields["status"]),
                    )
                ] += 1
            if isinstance(obs, dict):
                for fld in obs.get("fields", []):
                    if fld["name"].startswith("cpf[") and isinstance(fld["value"], dict):
                        walk_cip_services(fld["value"].get("data"), frame, cip)
        elif proto == "opcua_tcp":
            fm = depth_field_map(obs)
            if "message_type" in fm and "chunk_type" in fm:
                mtype = bytes.fromhex(fm["message_type"]).decode("ascii", errors="replace")
                chunk = chr(int(fm["chunk_type"]))
                scid = int(fm["channel_id"]) if "channel_id" in fm else None
                opcua[(frame, mtype, chunk, scid)] += 1

    their_bgp = collections.Counter()
    their_iec104 = collections.Counter()
    their_iec104_asdu = collections.Counter()
    their_iec104_ioa = collections.Counter()
    their_s7_headers = collections.Counter()
    their_s7_function = collections.Counter()
    their_enip = collections.Counter()
    their_cip = collections.Counter()
    their_opcua = collections.Counter()
    their_mms = collections.Counter()
    their_goose = collections.Counter()
    for frame, row in theirs.items():
        for kind in row["bgp.type"]:
            their_bgp[(frame, int(kind))] += 1
        for kind in row["iec60870_104.type"]:
            their_iec104[(frame, IEC104_FORMAT.get(kind, kind))] += 1
        for tid, cot, ca in zip(
            row["iec60870_asdu.typeid"],
            row["iec60870_asdu.causetx"],
            row["iec60870_asdu.addr"],
            strict=False,
        ):
            their_iec104_asdu[(frame, int(tid), int(cot), int(ca))] += 1
        for ioa in row["iec60870_asdu.ioa"]:
            their_iec104_ioa[(frame, int(ioa))] += 1
        headers, functions = their_s7(row)
        for header in headers:
            their_s7_headers[(frame, *header)] += 1
        for function in functions:
            their_s7_function[(frame, function)] += 1
        for cmd, sess, status in zip(
            row["enip.command"], row["enip.session"], row["enip.status"], strict=False
        ):
            their_enip[(frame, int(cmd, 0), int(sess, 0), int(status, 0))] += 1
        for svc in row["cip.service"]:
            their_cip[(frame, int(svc, 0))] += 1
        for item in their_opcua_chunks(row):
            their_opcua[(frame, *item)] += 1
        for inv in row["mms.invokeID"]:
            their_mms[(frame, int(inv))] += 1
        for appid, st, sq, ref, rev in zip(
            row["goose.appid"],
            row["goose.stNum"],
            row["goose.sqNum"],
            row["goose.gocbRef"],
            row["goose.confRev"],
            strict=False,
        ):
            their_goose[(frame, int(appid, 0), int(st), int(sq), ref, int(rev))] += 1

    for name, mine, other in (
        ("bgp", bgp, their_bgp),
        ("iec104", iec104, their_iec104),
        ("iec104_snapshot", snapshot_iec104, their_iec104),
        ("iec104_asdu", iec104_asdu, their_iec104_asdu),
        ("iec104_snapshot_asdu", snapshot_iec104_asdu, their_iec104_asdu),
        ("iec104_ioa", iec104_ioa, their_iec104_ioa),
        ("s7", s7, their_s7_headers),
        ("s7_function", s7_function, their_s7_function),
        ("enip", enip, their_enip),
        ("cip", cip, their_cip),
        ("opcua", opcua, their_opcua),
        ("mms", mms, their_mms),
        ("goose", goose, their_goose),
    ):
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
            "iec104_asdu": sum(their_iec104_asdu.values()),
            "iec104_ioa": sum(their_iec104_ioa.values()),
            "s7": sum(their_s7_headers.values()),
            "s7_function": sum(their_s7_function.values()),
            "enip": sum(their_enip.values()),
            "cip": sum(their_cip.values()),
            "opcua": sum(their_opcua.values()),
            "mms": sum(their_mms.values()),
            "goose": sum(their_goose.values()),
        },
        "differences": dict(differences),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument(
        "--tshark-decode-as",
        action="append",
        default=[],
        help="Repeatable tshark -d selector, e.g. tcp.port==48020,opcua",
    )
    parser.add_argument("captures", type=Path, nargs="+")
    args = parser.parse_args()
    if shutil.which("tshark") is None:
        print("compare_tshark: tshark is not installed", file=sys.stderr)
        return 2
    args.scratch.mkdir(parents=True, exist_ok=True)
    decode_as = tuple(args.tshark_decode_as)
    reports = [
        compare(capture, args.bin, args.scratch, decode_as=decode_as) for capture in args.captures
    ]
    print(json.dumps(reports, indent=1))
    return 1 if any(report["differences"] for report in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
