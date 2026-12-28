#!/usr/bin/env python3
"""Record what TShark reads in every kind of DNP3 and IEC 104 object.

TShark is another decoder of these protocols, which shares nothing with this one. The test of the
points compares its rows with this record, so that the test needs no TShark. After a change of the
captures in tools/tests/stations.py, make the record again:

    python3 -B -m scripts.tshark_points
"""

import io
import json
import os
import random
import re
import struct
import subprocess
import tempfile
from datetime import UTC, datetime
from fractions import Fraction
from hashlib import sha256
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


# TShark's words for the marks of DNP3. It also says when a point is online.
MARKS = {
    "Offline": "offline",
    "Restart": "restart",
    "Comm Fail": "comm_lost",
    "Remote Force": "remote_forced",
    "Local Force": "local_forced",
    "Chatter Filter": "chatter_filter",
    "Roll-over": "rollover",
    "Discontinuity": "discontinuity",
    "Over-Range": "over_range",
    "Reference Check": "reference_error",
}


def same_number(row, told):
    """Whether TShark's text stands for the value. It writes 9 digits of a short float."""
    form, value = row["value_type"], row["value"]
    if value is None:
        return False
    if form in ("float32", "float64"):
        size = ">f" if form == "float32" else ">d"
        return struct.pack(size, float(value)) == struct.pack(size, float(told))
    if form == "normalized":
        return abs(Fraction(value) - Fraction(told)) < Fraction(1, 10**8)
    if form == "boolean":
        return value == {"True": "1", "False": "0"}.get(told, told)
    if told.startswith("0x"):
        # The bytes of a bit string, of which the first one has the lowest bits.
        return int(value) == int.from_bytes(bytes.fromhex(told[2:]), "little")
    if row["type"] in ("g34v1", "g34v2"):
        # This number has no sign, but TShark reads one.
        return int(value) == int(told) % 2 ** (16 * int(row["type"][-1]))
    return value == told


def milliseconds(text):
    moment = datetime.fromisoformat(text) - datetime(1970, 1, 1, tzinfo=UTC)
    return round(moment.total_seconds() * 1000)


def _dnp3_value(row, told):
    if row["type"] == "g80v1":
        return True  # TShark shows one bit of an octet for all eight.
    if told["value"] is None:
        return row["kind"] in ("time", "octets")
    if row["kind"] == "time":
        delay = dict(name="time_delay", value=int(told["value"]))
        return (row["value"], row["details"]) == (None, [delay])
    return same_number(row, told["value"])


def _dnp3_quality(row, told):
    quality = row["quality"]
    if row["kind"] == "analog_output":
        # TShark has no name for these two marks of an output.
        quality = [mark for mark in quality or () if mark not in ("over_range", "reference_error")]
    marks = told["quality"] and [MARKS.get(m, m) for m in told["quality"] if m != "Online"]
    return quality == marks


def _dnp3_time(row, told, base):
    """`base` is the time in the same message to which a short one is added."""
    when = row["device_time"]
    if told["type"] == "g50v4":
        return True  # TShark does not know this object.
    if told["time"]:
        expected = "utc_ms", milliseconds(told["time"])
    elif told["after"] and base is not None:
        expected = "common_time_ms", base + Fraction(told["after"]) * 1000
    elif told["after"]:
        expected = "relative_ms", Fraction(told["after"]) * 1000
    else:
        return when is None
    return when is not None and (when["basis"], int(when["value"])) == expected


def _iec104_time(row, told):
    when = row["device_time"]
    if told["time"] is None or when is None:
        return when is None and told["time"] is None
    ms, minute, *date = told["time"]
    text = f"{minute:02}:{ms // 1000:02}.{ms % 1000:03}"
    if date:
        hour, day, month, year = date
        text = f"20{year:02}-{month:02}-{day:02}T{hour:02}:{text}"
    # Random bytes are not always a time.
    value = text if ms < 60000 and minute < 60 else None
    basis = "station_clock" if date else "minute_of_hour"
    return when == when | dict(basis=basis, value=value, invalid=told["invalid"])


def differences(row, told, base=None):
    """The members of a row of the point search for which TShark says something else of the same
    point. What TShark does not show, as docs/search/POINTS.md names it, is not one."""
    if row["protocol"] == "dnp3":
        same = dict(
            value=_dnp3_value(row, told),
            quality=_dnp3_quality(row, told),
            device_time=_dnp3_time(row, told, base),
        )
        if row["role"] == "response":
            # TShark leaves out the highest bit, which has no meaning.
            status = row["command_status"]
            text = str(status & 127) if isinstance(status, int) else status
            same["command_status"] = text == told["status"]
    else:
        select = dict(name="select", value=True) in row["details"]
        value = told["value"]
        same = dict(
            value=row["value"] is None if value is None else same_number(row, value),
            function=row["function"] == told["cause"],
            station=row["station"] == told["station"],
            partner=row["partner"] == told["partner"],
            quality=row["quality"] == told["quality"],
            operation=(select or row["operation"] == "select") == bool(told["select"]),
            details=select == (bool(told["select"]) and row["role"] == "response"),
            device_time=_iec104_time(row, told),
        )
    return [name for name, equal in same.items() if not equal]


# The objects that TShark shows as bytes, or only the first one of several.
UNSHOWN = {"g43v1", *"17 18 19 20 38 39 40 102 104 106 113".split()}
POINTS = dict(dnp3=("dnp3", _dnp3), iec104=("iec60870_asdu", _iec104))


class Reader:
    """TShark with nothing of the settings of whoever runs it. It gets the capture through its
    input, because its profile on some systems lets it open no file of this project."""

    def __init__(self, seconds=None):
        self.seconds = seconds
        self.folder = tempfile.TemporaryDirectory()

    def __enter__(self):
        self.environment = dict(os.environ, TZ="UTC", WIRESHARK_CONFIG_DIR=self.folder.name)
        return self

    def __exit__(self, *_):
        self.folder.cleanup()

    def _run(self, *options, raw=None):
        return subprocess.run(
            ["tshark", *options],
            input=raw or b"",
            env=self.environment,
            capture_output=True,
            check=True,
            timeout=self.seconds,
        ).stdout

    def version(self):
        line = self._run("--version").decode().split("\n")[0]
        return "TShark " + re.search(r"\d+(\.\d+)+", line)[0]

    def packets(self, raw, *options):
        """What it says of each packet, one after the other. A tree is gone with the next one."""
        told = self._run("-n", "-r", "-", "-T", "pdml", *options, raw=raw)
        for _, element in ElementTree.iterparse(io.BytesIO(told)):
            if element.tag == "packet":
                yield element
                element.clear()


def read(raw, protocol):
    """What TShark says of each point in the capture, with the number of its frame."""
    name, points = POINTS[protocol]
    found = []
    with Reader() as reader:
        for packet in reader.packets(raw):
            frame = next(f.get("show") for f in packet.iter("field") if f.get("name") == "num")
            for tree in packet.iter("proto"):
                if tree.get("name") == name:
                    found += (dict(frame=int(frame), **point) for point in points(tree))
    return found


def main():
    with Reader() as reader:
        lines = [json.dumps(reader.version())]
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
