"""Compare stock Zeek conn.log and modbus.log with the sessions of one snapshot.

See docs/product/ZEEK.md. No Zeek runs here, and no log is changed.
"""

import re
import sys
from collections import defaultdict
from pathlib import Path

from tools import comparison_report as shared

SCHEMA = "pcap-evidence.zeek-comparison.v1"
ONLY_IN_ZEEK = "only_in_zeek"
# Names from Zeek's own table of function codes, scripts/base/protocols/modbus/consts.zeek.
FUNCTIONS = dict(
    READ_COILS=1,
    READ_DISCRETE_INPUTS=2,
    READ_HOLDING_REGISTERS=3,
    READ_INPUT_REGISTERS=4,
    WRITE_SINGLE_COIL=5,
    WRITE_SINGLE_REGISTER=6,
    READ_EXCEPTION_STATUS=7,
    DIAGNOSTICS=8,
    PROGRAM_484=9,
    POLL_484=10,
    GET_COMM_EVENT_COUNTER=11,
    GET_COMM_EVENT_LOG=12,
    PROGRAM_584_984=13,
    POLL_584_984=14,
    WRITE_MULTIPLE_COILS=15,
    WRITE_MULTIPLE_REGISTERS=16,
    REPORT_SLAVE_ID=17,
    PROGRAM_884_U84=18,
    RESET_COMM_LINK_884_U84=19,
    READ_FILE_RECORD=20,
    WRITE_FILE_RECORD=21,
    MASK_WRITE_REGISTER=22,
    READ_WRITE_MULTIPLE_REGISTERS=23,
    READ_FIFO_QUEUE=24,
    PROGRAM_CONCEPT=40,
    MULTIPLE_FUNCTION_CODES=41,
    ENCAP_INTERFACE_TRANSPORT=43,
    PROGRAM_UNITY=90,
    OBJECT_MESSAGING=91,
    FIRMWARE_REPLACEMENT=125,
    PROGRAM_584_984_2=126,
    REPORT_LOCAL_ADDRESS=127,
)
EXCEPTIONS = dict(
    ILLEGAL_FUNCTION=1,
    ILLEGAL_DATA_ADDRESS=2,
    ILLEGAL_DATA_VALUE=3,
    SLAVE_DEVICE_FAILURE=4,
    ACKNOWLEDGE=5,
    SLAVE_DEVICE_BUSY=6,
    MEMORY_PARITY_ERROR=8,
    GATEWAY_PATH_UNAVAILABLE=10,
    GATEWAY_TARGET_DEVICE_FAILED_TO_RESPOND=11,
)
ROLES = dict(REQ="request", RESP="response")
# Zeek logs a message when its last packet arrives. Local times are those of the first packet.
ASSEMBLY = 1_000_000_000
VALUES = ("unit_id", "function", "exception", "exception_code")


def _code(text, table):
    """A code from Zeek's name for it, or None for a name this table lacks."""
    if match := re.fullmatch("unknown-([0-9]{1,3})", text or ""):
        return int(match[1])
    return table.get(text)


def _external(row):
    """One modbus.log row as a message, or the reason and column that prevent it."""
    record = row["record"]
    for column in ("tid", "unit", "func", "pdu_type"):
        if column not in record:
            return None, "missing_field", column
    # Zeek marks an exception in the function name, or leaves the high bit in an unnamed code.
    text = str(record["func"])
    function = _code(text.removesuffix("_EXCEPTION"), FUNCTIONS)
    if function is None:
        return None, "unknown_name", "func"
    if record["pdu_type"] not in ROLES:
        return None, "unknown_name", "pdu_type"
    code = record.get("exception")
    if code is not None and (code := _code(str(code), EXCEPTIONS)) is None:
        return None, "unknown_name", "exception"
    message = dict(
        role=ROLES[record["pdu_type"]],
        transaction_id=record["tid"],
        unit_id=record["unit"],
        function=function & 0x7F,
        exception=text.endswith("_EXCEPTION") or function > 0x7F,
        exception_code=code,
        timestamp_ns=row["claim"]["first_timestamp_ns"],
    )
    return message, None, None


def _messages(exchanges):
    """The requests and responses behind the local exchanges."""
    for exchange in exchanges:
        for role in ("request", "response"):
            reference = exchange[role + "_reference"]
            if reference is None:
                continue
            exception = role == "response" and exchange["outcome"] == "exception"
            yield dict(
                role=role,
                transaction_id=exchange["transaction_id"],
                unit_id=exchange["unit_id"],
                function=exchange["source_function"],
                exception=exception,
                exception_code=exchange["exception_code"] if exception else None,
                timestamp_ns=exchange[role + "_time_ns"],
                reference=reference,
            )


def _time(message):
    return int(message["timestamp_ns"])


def _key(message):
    return message["role"], message["transaction_id"], message["timestamp_ns"]


def _align(external, local, early, late):
    """Pair messages with one role and transaction ID by time. Then pair what is left in order,
    if both sides have as many. Returns the pairs, and the leftovers of each side.

    `early` and `late` bound how far a local time can lie from the logged one.
    """
    external, local = sorted(external, key=lambda e: _time(e[1])), sorted(local, key=_time)
    pairs, rest, spare = [], [], []
    i = j = 0
    while i < len(external) and j < len(local):
        ahead = _time(local[j]) - _time(external[i][1])
        if ahead < -early:
            spare.append(local[j])
            j += 1
        elif ahead > late:
            rest.append(external[i])
            i += 1
        else:
            pairs.append((external[i], local[j]))
            i, j = i + 1, j + 1
    rest += external[i:]
    spare += local[j:]
    if len(rest) == len(spare):
        return pairs + list(zip(rest, spare, strict=True)), [], []
    return pairs, rest, spare


def _differences(external, local, early, late):
    names = [n for n in VALUES if external[n] != local[n]]
    if external["exception"] != local["exception"] or None in (
        external["exception_code"],
        local["exception_code"],
    ):
        # A code one side lacks says nothing beyond the exception itself.
        names = [n for n in names if n != "exception_code"]
    if not -early - ASSEMBLY <= _time(local) - _time(external) <= late:
        names.append("timestamp_ns")
    return [dict(field=n, external=external[n], local=local[n]) for n in names]


class _Modbus:
    """Compares modbus.log row by row and message by message, one session at a time."""

    def __init__(self, local, connections):
        self.local = local
        # Sessions of each connection whose conn.log row was matched, by Zeek's uid.
        self.connections = connections
        self.early = local.tolerance
        self.late = local.tolerance
        self.rows = []
        self.counts = dict(records=defaultdict(int), messages=defaultdict(int))

    def _add(self, status, reason, *, session=None, external=None, local=None, **details):
        for side, message in (("records", external), ("messages", local)):
            if message is not None:
                self.counts[side][status] += 1
        if status == "matched":
            return
        row, message = external or (None, None)
        self.rows.append(
            dict(
                dict(field=None, differences=[]),
                records=[row["position"]] if row else [],
                sessions=[shared.name(session)] if session else [],
                status=status,
                reason=reason,
                external=message,
                local=local,
                **details,
            )
        )

    def _session(self, row, result):
        """The one session a row belongs to. The row's conn.log entry can settle a choice."""
        time = int(row["claim"]["first_timestamp_ns"])
        near = [
            s
            for s in self.connections.get(row["claim"]["id"], ())
            if s.first - self.late <= time <= s.last + self.early
        ]
        if len(near) == 1:
            return near[0]
        return result.sessions[0] if result.status == "matched" else None

    def compare(self, rows, covered):
        """`covered(time)` tells whether the log has rows around a local message."""
        found = defaultdict(list)
        self.late += max((r["claim"]["precision_ns"] for r in rows if r["claim"]), default=1) - 1
        for result in self.local.match(rows):
            (n,) = result.pairs
            row = rows[n]
            session = row["claim"] and self._session(row, result)
            message, reason, column = _external(row) if session else (None, None, None)
            if message:
                found[session].append((row, message))
            elif session:
                self._add(
                    "not_comparable", reason, session=session, external=(row, None), field=column
                )
            else:
                status = ONLY_IN_ZEEK if result.status == "not_found" else "not_comparable"
                self._add(status, result.reason, external=(row, None), field=result.column)
        for session in self.local.sources.at(self.local.point):
            hinted = session.row["transport"] == "tcp" and (
                "modbus" in session.row["application_probe"]["candidates"]
            )
            if session in found or hinted:
                self._compare_session(session, found.get(session, []), covered)

    def _compare_session(self, session, rows, covered):
        exchanges, gap = self.local.exchanges(session)
        buckets = defaultdict(lambda: ([], []))
        coded = {_key(m) for _, m in rows if m["exception_code"] is not None}
        for row, message in rows:
            if (
                message["exception"]
                and message["exception_code"] is None
                and _key(message) in coded
            ):
                # Zeek writes some exceptions twice, first without their code.
                self._add(
                    "not_comparable", "repeated_row", session=session, external=(row, message)
                )
                continue
            buckets[message["role"], message["transaction_id"]][0].append((row, message))
        for message in _messages(exchanges):
            if message["timestamp_ns"] is None:
                self._add("not_comparable", "local_time_unknown", session=session, local=message)
                continue
            buckets[message["role"], message["transaction_id"]][1].append(message)
        for _, (external, local) in sorted(buckets.items()):
            pairs, rest, spare = _align(external, local, self.early, self.late)
            for one, other in pairs:
                differences = _differences(one[1], other, self.early, self.late)
                self._add(
                    "different" if differences else "matched",
                    None,
                    session=session,
                    external=one,
                    local=other,
                    differences=differences,
                )
            for one in rest:
                status, reason = ONLY_IN_ZEEK, None
                if gap or spare:
                    status, reason = "not_comparable", gap or "transaction_id_reused"
                self._add(status, reason, session=session, external=one)
            for message in spare:
                status, reason = shared.ONLY_HERE, None
                if rest:
                    status, reason = "not_comparable", "transaction_id_reused"
                elif not covered(session, _time(message)):
                    status, reason = "not_comparable", "outside_log_time"
                self._add(status, reason, session=session, local=message)


def _span(claims):
    """The time some rows cover together."""
    first = min(int(c["first_timestamp_ns"]) for c in claims)
    last = max(int(c["last_timestamp_ns"] or c["first_timestamp_ns"]) for c in claims)
    return first, last + max(c["precision_ns"] for c in claims) - 1


def _claims(rows):
    return [row["claim"] for row in rows if row["claim"]]


def compare(local, conn, modbus=None):
    """The report and its Markdown summary for the log files at these paths."""
    rows, source, _ = shared.load("zeek", conn)
    span = _span(_claims(rows)) if _claims(rows) else None
    slack = local.tolerance

    def absent(session):
        if session.row["transport"] not in ("tcp", "udp"):
            return "not_comparable", "unsupported_transport"
        if not session.timed:
            return "not_comparable", "local_time_unknown"
        if span and span[0] - slack <= session.first and session.last <= span[1] + slack:
            return shared.ONLY_HERE, None
        return "not_comparable", "outside_log_time"

    results = local.match(rows)
    table, counts = shared.tabulate("zeek", rows, results, local, absent)
    logs = dict(conn=source)
    details = None
    every = {"conn.log rows": counts["records"], "Local sessions": counts["sessions"]}
    if modbus is not None:
        messages, logs["modbus"], _ = shared.load("zeek", modbus)
        connections = defaultdict(list)
        closed = {}
        for result in results:
            if result.status in ("matched", "different"):
                claims = [rows[n]["claim"] for n in result.pairs]
                closed.update((session, _span(claims)) for session in result.sessions)
                for claim in claims:
                    connections[claim["id"]] += result.sessions
        busy = _span(_claims(messages)) if _claims(messages) else None

        def covered(session, time):
            """Zeek saw this connection then, or logged Modbus both before and after."""
            spans = [span for span in (closed.get(session), busy) if span]
            return any(first - slack <= time <= last + slack for first, last in spans)

        work = _Modbus(local, connections)
        work.compare(messages, covered)
        details = dict(counts={k: dict(v) for k, v in work.counts.items()}, rows=work.rows)
        every["modbus.log rows"] = details["counts"]["records"]
        every["Local Modbus messages"] = details["counts"]["messages"]
    report = shared.header(SCHEMA, local, logs=logs, counts=counts, sessions=table, modbus=details)
    notes = [f"{log['name']}: {log['records']} records" for log in logs.values()]
    notes.append(f"Capture point: {local.point}. Snapshot: {local.pin[:12]}.")
    tables = {source["name"]: table}
    if details:
        tables[logs["modbus"]["name"]] = details["rows"]
    return report, shared.summary("Zeek logs against local sessions", notes, every, tables)


def main(argv=None):
    parser = shared.arguments(__doc__.splitlines()[0])
    parser.add_argument("--conn", type=Path, required=True, help="conn.log, JSON or TSV")
    parser.add_argument("--modbus", type=Path, help="modbus.log from the same run")
    return shared.run(parser, lambda local, o: compare(local, o.conn, o.modbus), argv)


if __name__ == "__main__":
    sys.exit(main())
