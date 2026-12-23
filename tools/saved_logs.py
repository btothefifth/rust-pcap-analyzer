"""Read stock Zeek logs and saved Arkime session lists as claims about local sessions.

Each row gives a claim, or the reason it cannot give one. One bad row never hides the others.
Decimal numbers stay text and are never turned into floats.
"""

import json
import re
from calendar import timegm
from decimal import Decimal
from ipaddress import ip_address
from time import strptime

from tools.desktop.investigation.common import canonical, parse

SYSTEMS = ("zeek", "arkime")
RECORD_BYTES = 1 << 20
MICROSECOND = 1_000
MILLISECOND = 1_000_000
SECOND = 1_000_000_000
TRANSPORTS = {6: "tcp", 17: "udp"}
ISO = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z")


class Unreadable(ValueError):
    """One row cannot be compared. `field` names the column at fault, when there is one."""

    def __init__(self, reason, field=None):
        self.reason = reason
        self.field = field
        super().__init__(f"{reason}: {field}" if field else reason)


def _json(raw, limit):
    parse(raw, limit)
    return json.loads(raw, parse_float=str)


def lookup(record, name):
    """A dotted name in a flat or nested object, as Arkime writes both."""
    if name in record:
        return record[name]
    head, dot, tail = name.partition(".")
    inner = record.get(head)
    return lookup(inner, tail) if dot and isinstance(inner, dict) else None


class _Row:
    """Typed access to one record. `used` lists the columns the claim rests on."""

    def __init__(self, record):
        self.record = record
        self.used = []

    def raw(self, name):
        value = lookup(self.record, name)
        if value is not None:
            self.used.append(name)
        return value

    def get(self, name):
        value = self.raw(name)
        return value[0] if isinstance(value, list) and len(value) == 1 else value

    def need(self, name):
        value = self.get(name)
        if value is None:
            raise Unreadable("missing_field", name)
        return value

    def text(self, name):
        value = self.get(name)
        if value is not None and not (isinstance(value, str) and 0 < len(value) <= 256):
            raise Unreadable("bad_text", name)
        return value

    def number(self, name, maximum):
        return self._number(self.need(name), name, maximum)

    @staticmethod
    def _number(value, name, maximum):
        if isinstance(value, str) and re.fullmatch("[0-9]{1,19}", value):
            value = int(value)
        if type(value) is not int or not 0 <= value <= maximum:
            raise Unreadable("bad_number", name)
        return value

    def endpoint(self, address, port):
        text = self.need(address)
        try:
            if not isinstance(text, str) or "%" in text:
                raise ValueError
            value = str(ip_address(text))
        except ValueError:
            raise Unreadable("bad_address", address) from None
        return dict(address=value, port=self.number(port, 65535))

    def count(self, name):
        """Arkime writes -1 for a count it did not load."""
        value = self.get(name)
        return None if value in (None, -1, "-1") else self._number(value, name, 2**63 - 1)

    def vlans(self, *names):
        """The tags without their order. None when the record names no VLAN."""
        tags = []
        for name in names:
            value = self.raw(name)
            if value is not None:
                values = value if isinstance(value, list) else [value]
                tags += [self._number(v, name, 4095) for v in values]
        return sorted(set(tags)) or None


def _decimal(value, name):
    if type(value) in (int, str) and len(text := str(value)) <= 64:
        if re.fullmatch(r"[0-9]+(\.[0-9]+)?([eE][-+]?[0-9]{1,2})?", text):
            return Decimal(text)
    raise Unreadable("bad_time", name)


def _nanoseconds(seconds, name):
    """Zeek reads packet times to the microsecond and prints them as doubles."""
    if seconds >= 1 << 33:
        raise Unreadable("bad_time", name)
    return int((seconds * 1_000_000).to_integral_value()) * MICROSECOND


def _zeek_time(row):
    """The start in seconds and its precision. Zeek writes epoch, epoch milliseconds or ISO 8601."""
    value = row.need("ts")
    if isinstance(value, str) and (match := ISO.fullmatch(value)):
        try:
            whole = timegm(strptime(match[1], "%Y-%m-%dT%H:%M:%S"))
        except ValueError:
            raise Unreadable("bad_time", "ts") from None
        return whole + Decimal("0." + (match[2] or "0")), MICROSECOND
    if type(value) is int and value >= 10**11:
        return Decimal(value) / 1000, MILLISECOND
    return _decimal(value, "ts"), MICROSECOND


def _zeek_claim(row):
    uid = row.text("uid")
    if uid is None:
        raise Unreadable("missing_field", "uid")
    transport = row.text("proto")
    if transport not in (None, "tcp", "udp"):
        raise Unreadable("unsupported_transport", "proto")
    endpoints = [row.endpoint(f"id.{side}_h", f"id.{side}_p") for side in ("orig", "resp")]
    start, precision = _zeek_time(row)
    first = last = _nanoseconds(start, "ts")
    # Only conn.log summarizes a connection. Any other row marks one moment of it.
    summary = "conn_state" in row.record or "orig_pkts" in row.record
    packets = None
    if summary:
        if transport is None:
            raise Unreadable("missing_field", "proto")
        duration = row.get("duration")
        last = None
        if duration is not None:
            last = _nanoseconds(start + _decimal(duration, "duration"), "duration")
        packets = [row.count("orig_pkts"), row.count("resp_pkts")]
    return dict(
        kind="session" if summary else "event",
        id=uid,
        transport=transport,
        endpoints=endpoints,
        vlans=row.vlans("vlan", "inner_vlan"),
        first_timestamp_ns=str(first),
        last_timestamp_ns=None if last is None else str(last),
        precision_ns=precision,
        # Zeek leaves a TCP connection's closing packets out of its duration.
        end_may_be_early=summary and transport == "tcp",
        vlans_merged=False,
        packets=None if packets is None or None in packets else packets,
        packet_count=None if packets is None or None in packets else sum(packets),
    )


def _arkime_claim(row):
    identity = row.text("id")
    if identity is None:
        raise Unreadable("missing_field", "id")
    transport = TRANSPORTS.get(row.number("ipProtocol", 255))
    if transport is None:
        raise Unreadable("unsupported_transport", "ipProtocol")
    endpoints = [row.endpoint(f"{side}.ip", f"{side}.port") for side in ("source", "destination")]
    first, last = (row.number(name, 2**43) for name in ("firstPacket", "lastPacket"))
    # The last packet Arkime read can be older than the first, when a capture is out of order.
    first, last = sorted((first, last))
    packets = [row.count("source.packets"), row.count("destination.packets")]
    total = row.count("network.packets")
    if None in packets:
        packets = None
    elif total is None:
        total = sum(packets)
    return dict(
        kind="session",
        id=identity,
        node=row.text("node"),
        root=row.text("rootId"),
        transport=transport,
        endpoints=endpoints,
        vlans=row.vlans("network.vlan.id"),
        first_timestamp_ns=str(first * MILLISECOND),
        last_timestamp_ns=str(last * MILLISECOND),
        precision_ns=MILLISECOND,
        end_may_be_early=False,
        # Arkime makes one session of all packets between two endpoints, whatever their VLANs.
        vlans_merged=True,
        packets=packets,
        packet_count=total,
    )


CLAIMS = dict(zeek=_zeek_claim, arkime=_arkime_claim)


def _unescape(text):
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), text)


class _Table:
    """The header state of a tab-separated Zeek log. A concatenated log repeats its header."""

    def __init__(self):
        self.separator = "\t"
        self.options = dict(set_separator=",", empty_field="(empty)", unset_field="-")
        self.fields = self.types = None

    def header(self, line):
        if line.startswith("#separator "):
            self.separator = _unescape(line.split(" ", 1)[1])
            return
        name, *values = line[1:].split(self.separator)
        if name in ("fields", "types"):
            setattr(self, name, values)
        elif name in self.options and values:
            self.options[name] = values[0]

    def _value(self, text, kind):
        if text == self.options["empty_field"]:
            return [] if "[" in kind else ""
        if inner := re.fullmatch(r"(?:set|vector)\[(.*)\]", kind):
            parts = text.split(self.options["set_separator"])
            return [self._value(part, inner[1]) for part in parts]
        if kind in ("count", "int", "port"):
            return int(text)
        return text == "T" if kind == "bool" else _unescape(text)

    def record(self, line):
        cells = line.split(self.separator)
        if self.fields is None or self.types is None:
            raise Unreadable("no_header")
        if not len(cells) == len(self.fields) == len(self.types):
            raise Unreadable("wrong_column_count")
        record = {}
        for name, kind, text in zip(self.fields, self.types, cells, strict=True):
            if text != self.options["unset_field"]:
                try:
                    record[name] = self._value(text, kind)
                except ValueError:
                    raise Unreadable("bad_number", name) from None
        return record


def _zeek_records(raw):
    """One record per line, in either of Zeek's formats. Positions are line numbers."""
    table = _Table()
    for position, line in enumerate(raw.split(b"\n"), 1):
        line = line.rstrip(b"\r")
        if not line.strip():
            continue
        record = reason = None
        try:
            if len(line) > RECORD_BYTES:
                raise Unreadable("record_too_long")
            if line.startswith(b"#"):
                table.header(line.decode("utf-8", "backslashreplace"))
                continue
            if table.fields is not None and not line.startswith(b"{"):
                record = table.record(line.decode("utf-8", "backslashreplace"))
            else:
                try:
                    record = _json(line, RECORD_BYTES)
                except ValueError:
                    raise Unreadable("not_json") from None
        except Unreadable as error:
            reason = error
        yield position, record, reason


def _arkime_records(document):
    for position, record in enumerate(document, 1):
        if len(canonical(record)) > RECORD_BYTES:
            yield position, None, Unreadable("record_too_long")
        else:
            yield position, record, None


def read(system, raw):
    """What the file says about itself, and an iterator over its rows.

    A row is `position`, `record`, `claim`, `reason`, `field` and `used_fields`. It has a claim or a
    reason, never both. ValueError means that the file as a whole is not such an export.
    """
    about = {}
    if system == "zeek":
        records = _zeek_records(raw)
    else:
        document = _json(raw, len(raw))
        if isinstance(document, dict):
            if document.get("error"):
                raise ValueError("Arkime saved an error, not sessions")
            total = document.get("recordsFiltered")
            about = dict(records_filtered=total if type(total) is int else None)
            document = document.get("data")
        if not isinstance(document, list):
            raise ValueError("expected Arkime's list of sessions")
        records = _arkime_records(document)
    return about, _rows(records, CLAIMS[system])


def keep_node(rows, node):
    """Refuse records of other Arkime nodes. None keeps every node."""
    for row in rows:
        if node is not None and row["claim"] and row["claim"]["node"] != node:
            row.update(claim=None, reason="other_node", field="node")


def _rows(records, claim):
    for position, record, error in records:
        row = _Row(record)
        found = None
        if error is None:
            try:
                if not isinstance(record, dict):
                    raise Unreadable("not_an_object")
                found = claim(row)
            except Unreadable as failure:
                error = failure
        yield dict(
            position=position,
            record=record,
            used_fields=sorted(set(row.used)),
            claim=found,
            reason=error and error.reason,
            field=error and error.field,
        )
