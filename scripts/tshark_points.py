#!/usr/bin/env python3
"""Record what TShark reads in every kind of DNP3 and IEC 104 object.

TShark is another decoder of these protocols, which shares nothing with this one. The test of the
points compares its rows with this record, so that the test needs no TShark. After a change of the
captures in tools/tests/stations.py, make the record again:

    python3 -B -m scripts.tshark_points
"""

import json
import os
import random
import re
import subprocess
import tempfile
from hashlib import sha256
from pathlib import Path
from xml.etree import ElementTree

from tools.tests import ROOT, stations

RECORD = ROOT / "tools/tests/fixtures/tshark/points.json"
CAPTURES = dict(dnp3=stations.every_dnp3_kind, iec104=stations.every_iec104_kind)
_STATES = ("Intermediate", "Determined Off", "Determined On", "Indeterminate")
_VALUES = (
    *("dnp3.al.cnt", "dnp3.al.time_delay", "dnp3.al.bocs"),
    *(
        f"dnp3.al.{kind}.{form}"
        for kind in ("ana", "anaout")
        for form in ("int", "float", "double")
    ),
    *("iec60870_asdu.siq.spi", "iec60870_asdu.diq.dpi", "iec60870_asdu.vti.v"),
    *("iec60870_asdu.bitstring", "iec60870_asdu.normval", "iec60870_asdu.scalval"),
    *("iec60870_asdu.float", "iec60870_asdu.bcr.count", "iec60870_asdu.sco.on"),
    *("iec60870_asdu.dco.on", "iec60870_asdu.rco.up"),
)
_QUALITY = dict(ov="overflow", bl="blocked", sb="substituted", nt="not_topical", iv="invalid")


def capture(protocol):
    return CAPTURES[protocol](random.Random(1)).pcap()


def _dnp3(tree):
    """The points of one DNP3 message."""
    for header in tree.iter("field"):
        if header.get("name") != "dnp3.al.obj":
            continue
        group, variation = divmod(int(header.get("show"), 16), 256)
        beside = {field.get("name"): field.get("show") for field in header}
        for item in header:
            text = item.get("show") or ""
            point = re.match(r"Point Number (\d+)", text)
            if point is None:
                continue
            said = {field.get("name"): field.get("show") for field in item.iter("field")}
            value = next((said[name] for name in _VALUES if name in said), None)
            if value is None:
                value = beside.get("dnp3.al.time_delay")
            state = re.search(r"State: ([A-Z][a-z]+(?: O[a-z]+)?)", text)
            if state:
                value = str(_STATES.index(state[1]))
            elif value is None and (plain := re.search(r"Value: (\d+)", text)):
                value = plain[1]
            for field in item:
                if code := re.match(r"Control Code \[0x(..)\]", field.get("show") or ""):
                    value = str(int(code[1], 16))
            quality = re.search(r"\(Quality: ([^)]*)\)", text)
            if group in (110, 111):
                variation = len(item.get("value")) // 2  # The length of the text.
            yield dict(
                type=f"g{group}v{variation}",
                point=int(point[1]),
                value=value,
                quality=quality and quality[1].split(", "),
                status=said.get("dnp3.al.ctrlstatus"),
                time=said.get("dnp3.al.timestamp", beside.get("dnp3.al.timestamp")),
                after=said.get("dnp3.al.reltimestamp"),
            )


def _iec104(tree):
    """The objects of one IEC 104 message, except those that TShark shows as bytes."""
    head = {field.get("name"): field.get("show") for field in tree}
    for item in tree:
        said = {
            field.get("name").removeprefix("iec60870_asdu."): field.get("show")
            for field in item.iter("field")
            if field.get("name")
        }
        if item.get("name") or "ioa" not in said:
            continue
        value = next((said[n] for v in _VALUES if (n := v.partition(".")[2]) in said), None)
        marks = {name.partition(".")[2]: v for name, v in said.items() if name[:3] in _MARKED}
        quality = [word for mark, word in _QUALITY.items() if marks.get(mark) == "True"]
        long = "cp56time" in said
        clock = [said.get(f"cp{56 if long else 24}time.{k}") for k in ("ms", "min", "iv")]
        date = [said[f"cp56time.{k}"] for k in ("hour", "day", "month", "year")] if long else []
        yield dict(
            type=head["iec60870_asdu.typeid"],
            cause=int(head["iec60870_asdu.causetx"]),
            refused=head["iec60870_asdu.nega"] == "True",
            station=int(head["iec60870_asdu.addr"]),
            partner=int(head["iec60870_asdu.oa"]),
            point=int(said["ioa"]),
            value=value,
            quality=quality if marks else None,
            select=next((v == "True" for k, v in said.items() if k.endswith(".se")), None),
            time=[int(number) for number in clock[:2] + date] if clock[0] else None,
            invalid=clock[2] and clock[2] == "True",
        )


_MARKED = ("siq", "diq", "qds", "bcr")


def read(raw, protocol):
    """What TShark says of each point in the capture, with the number of its frame."""
    name, points = dict(dnp3=("dnp3", _dnp3), iec104=("iec60870_asdu", _iec104))[protocol]
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, "x.pcap")
        path.write_bytes(raw)
        told = subprocess.run(
            ["tshark", "-n", "-r", path, "-T", "pdml"],
            env=dict(os.environ, TZ="UTC"),
            capture_output=True,
            check=True,
        ).stdout
    found = []
    for packet in ElementTree.fromstring(told).iter("packet"):
        frame = next(f.get("show") for f in packet.iter("field") if f.get("name") == "num")
        for tree in packet.iter("proto"):
            if tree.get("name") == name:
                found += (dict(frame=int(frame), **point) for point in points(tree))
    return found


def main():
    version = subprocess.run(["tshark", "--version"], capture_output=True, check=True, text=True)
    lines = [json.dumps(version.stdout.split("\n")[0].split(" (")[0])]
    for protocol in CAPTURES:
        raw = capture(protocol)
        rows = ",\n".join(json.dumps(row) for row in read(raw, protocol))
        lines.append(f'"{sha256(raw).hexdigest()}"')
        lines.append(f"[\n{rows}\n]")
    names = ["reader", *(f"{p}{x}" for p in CAPTURES for x in ("_capture_sha256", ""))]
    told = ",\n".join(f'"{name}": {line}' for name, line in zip(names, lines, strict=True))
    RECORD.parent.mkdir(exist_ok=True)
    RECORD.write_text(f"{{\n{told}\n}}\n")


if __name__ == "__main__":
    main()
