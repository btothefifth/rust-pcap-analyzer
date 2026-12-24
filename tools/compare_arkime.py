"""Compare one saved Arkime session list with the sessions of one snapshot.

See docs/product/ARKIME.md. Nothing here contacts Arkime.
"""

import math
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs

from tools import arkime_packets, saved_logs
from tools import comparison_report as shared
from tools.desktop.investigation.common import Problem

SCHEMA = "pcap-evidence.arkime-comparison.v1"
MILLISECOND = saved_logs.MILLISECOND
BOUNDINGS = ("first", "last", "both", "either", "database")
SHOWN = 20


class Query:
    """What the saved request asked for. It decides which sessions the export should hold."""

    def __init__(self, text):
        if text.startswith(("/", "http")):
            text = text.partition("?")[2]
        fields = parse_qs(text, keep_blank_values=True)
        self.parameters = {name: values[-1] for name, values in sorted(fields.items())}
        get = self.parameters.get
        # A view is a stored expression.
        self.filtered = bool(get("expression") or get("view"))
        self.length = self._whole("length") or 100
        # Arkime reads `strictly` as `both`, and a bounding it does not know as `last`.
        self.bounding = "both" if get("strictly") == "true" else get("bounding", "last")
        if self.bounding not in BOUNDINGS:
            self.bounding = "last"
        self.window = None
        if get("date") == "-1" or get("segments") == "all":
            self.window = -math.inf, math.inf
        elif "startTime" in self.parameters and "stopTime" in self.parameters:
            self.window = self._whole("startTime") * 1000, self._whole("stopTime") * 1000

    def _whole(self, name):
        text = self.parameters.get(name, "0")
        if not (text.isascii() and text.isdecimal()):
            raise ValueError(f"{name} must be a whole number")
        return int(text)

    def crossed(self, first, last):
        """Whether some of a session lies outside the window. Times are in milliseconds."""
        return first < self.window[0] or last > self.window[1]

    def returns(self, first, last):
        """Whether Arkime returns part of a session with these times. Both ends are inclusive."""
        start, stop = self.window
        return dict(
            first=start <= first <= stop,
            last=start <= last <= stop,
            both=start <= first and last <= stop,
            either=first <= stop and last >= start,
        )[self.bounding]


def _milliseconds(times):
    return [int(times[k]) // MILLISECOND for k in ("first_timestamp_ns", "last_timestamp_ns")]


def _unsure(query, truncated):
    """Why the export may lack a session Arkime holds, whatever the session's times are."""
    if truncated:
        return "export_truncated"
    if query.filtered:
        return "query_expression"
    if query.window is None:
        return "relative_window"
    return "query_window" if query.bounding == "database" else None


def _part(result, rows, query, truncated, known):
    """Why Arkime returned only part of these sessions, or None for a real difference."""
    lacks = dict(
        packets=lambda there, here: there < here,
        first_timestamp_ns=lambda there, here: int(there) > int(here),
        last_timestamp_ns=lambda there, here: int(there) < int(here),
    )
    for d in result.differences:
        if d["field"] not in lacks or not lacks[d["field"]](d["external"], d["local"]):
            return None
    roots = {rows[n]["claim"]["root"] for n in result.pairs} - {None}
    if roots - known:
        return "earlier_segment_not_exported"
    if query.window and query.crossed(*_milliseconds(result.local)):
        return "query_window"
    return _unsure(query, truncated)


def _row(result, rows, status, reason=None, **details):
    return dict(
        dict(field=None, differences=[]),
        records=[rows[n]["position"] for n in sorted(result.pairs)],
        sessions=[shared.name(s) for s in result.sessions],
        status=status,
        reason=reason,
        **details,
    )


def _values(records, name):
    """One field over all documents of a connection. Arkime writes a list or a single value."""
    found = set()
    for record in records:
        value = saved_logs.lookup(record, name)
        if value is not None:
            found.update(value if isinstance(value, list) else [value])
    # Arkime writes the numbers of a longer list as text.
    return {int(v) if isinstance(v, str) and re.fullmatch("[0-9]{1,5}", v) else v for v in found}


def _modbus(result, rows, local):
    """Arkime's Modbus fields as sets against the messages decoded here."""
    records = [rows[n]["record"] for n in result.pairs]
    there = {name: _values(records, "modbus." + name) for name in FIELDS}
    if not any(there.values()):
        return
    here = {name: set() for name in FIELDS}
    gap = None
    for session in result.sessions:
        exchanges, missing = local.exchanges(session)
        gap = gap or missing
        for exchange in exchanges:
            if exchange["request_reference"]:
                here["funccode"].add(exchange["source_function"])
                here["transactionid"].add(exchange["transaction_id"])
            if exchange["exception_code"] is not None:
                here["exccode"].add(exchange["exception_code"])
            here["unitid"].add(exchange["unit_id"])
    for name in FIELDS:
        excess, lacking = there[name] - here[name], here[name] - there[name]
        # Arkime keeps the unit of the first message in each direction only.
        partial = result.status == "partial" or name == "unitid"
        status, reason = "matched", None
        if excess and gap:
            status, reason = "not_comparable", gap
        elif lacking and not there[name]:
            status, reason = "not_comparable", "not_stated"
        elif excess or (lacking and not partial):
            status = "different"
        difference = dict(
            field="modbus." + name,
            external=sorted(excess, key=str)[:SHOWN],
            local=sorted(lacking)[:SHOWN],
        )
        yield _row(
            result,
            rows,
            status,
            reason,
            field="modbus." + name,
            differences=[difference] if status == "different" else [],
        )


FIELDS = ("unitid", "funccode", "exccode", "transactionid")


def _packets(path, result, rows, local):
    """One Arkime PCAP against the export of the sessions its record was matched to."""
    if result is None:
        return dict(status="not_comparable", reason="unknown_id")
    if result.status not in ("matched", "different", "partial"):
        return dict(status="not_comparable", reason=result.reason)
    try:
        with path.open("rb") as stream:
            raw = stream.read(shared.FILE_BYTES + 1)
        if len(raw) > shared.FILE_BYTES:
            raise arkime_packets.Refused("file_too_large")
        external = arkime_packets.packets(raw)
        ours = []
        for session in result.sessions:
            ours += arkime_packets.packets(local.export(session))
            if len(ours) > arkime_packets.PACKETS:
                raise arkime_packets.Refused("too_many_packets")
        return arkime_packets.compare(ours, external)
    except Problem as problem:
        return dict(status="not_comparable", reason=problem.code)
    except arkime_packets.Refused as refused:
        return dict(status="not_comparable", reason=str(refused))
    except OSError:
        return dict(status="not_comparable", reason="unreadable_file")


def compare(local, sessions, query, node=None, pcaps=()):
    """The report and its Markdown summary. `pcaps` pairs Arkime ids with files."""
    query = Query(query)
    rows, source, about = shared.load("arkime", sessions)
    saved_logs.keep_node(rows, node)
    matching = about.get("records_filtered")
    truncated = len(rows) >= query.length if matching is None else matching > len(rows)
    results = local.match(rows)
    known = {row["claim"]["id"] for row in rows if row["claim"]}
    by_id = {}
    for result in results:
        if result.status == "different":
            if reason := _part(result, rows, query, truncated, known):
                result.status, result.reason = "partial", reason
        for n in result.pairs:
            if rows[n]["claim"]:
                by_id[rows[n]["claim"]["id"]] = result

    def absent(session):
        if session.row["transport"] not in ("tcp", "udp"):
            return "not_comparable", "unsupported_transport"
        if not session.timed:
            return "not_comparable", "local_time_unknown"
        if reason := _unsure(query, truncated):
            return "not_comparable", reason
        times = session.first // MILLISECOND, session.last // MILLISECOND
        if query.returns(*times):
            return shared.ONLY_HERE, None
        return "not_comparable", "query_window"

    table, counts = shared.tabulate("arkime", rows, results, local, absent)
    decided = [r for r in results if r.status in ("matched", "different", "partial")]
    fields = [row for result in decided for row in _modbus(result, rows, local)]
    samples = []
    for identity, path in pcaps:
        found = by_id.get(identity)
        outcome = _packets(path, found, rows, local)
        place = _row(found, rows, **outcome) if found else dict(records=[], sessions=[], **outcome)
        samples.append(dict(dict(field=None, differences=[]), id=identity, file=path.name, **place))
    report = shared.header(
        SCHEMA,
        local,
        node=node,
        query=query.parameters,
        source=source,
        records_filtered=matching,
        truncated=truncated,
        counts=counts,
        sessions=table,
        modbus=dict(
            counts=shared.tally(fields), rows=[r for r in fields if r["status"] != "matched"]
        ),
        packets=samples,
    )
    notes = [f"{source['name']}: {source['records']} records"]
    if truncated:
        total = "more" if matching is None else str(matching)
        notes.append(f"The export is cut off. Arkime had {total} matching sessions.")
    notes.append(f"Capture point: {local.point}. Snapshot: {local.pin[:12]}.")
    every = {"Arkime records": counts["records"], "Local sessions": counts["sessions"]}
    for label, found in (("Modbus fields", fields), ("Packet samples", samples)):
        if found:
            every[label] = shared.tally(found)
    tables = {source["name"]: table, "Modbus fields": fields, "Packets": samples}
    return report, shared.summary("Arkime sessions against local sessions", notes, every, tables)


def _sample(text):
    identity, _, path = text.partition("=")
    if not identity or not path:
        raise ValueError
    return identity, Path(path)


def main(argv=None):
    parser = shared.arguments(__doc__.splitlines()[0])
    parser.add_argument("--sessions", type=Path, required=True, help="a saved /api/sessions reply")
    parser.add_argument("--query", required=True, help="the query string of that request")
    parser.add_argument("--node", help="compare only this Arkime node's sessions")
    parser.add_argument(
        "--pcap",
        type=_sample,
        action="append",
        default=[],
        metavar="ID=FILE",
        help="a PCAP Arkime exported for one session id; repeat for more",
    )
    return shared.run(
        parser, lambda local, o: compare(local, o.sessions, o.query, o.node, o.pcap), argv
    )


if __name__ == "__main__":
    sys.exit(main())
