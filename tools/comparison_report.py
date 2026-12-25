"""What the Zeek and Arkime comparisons share: arguments, one row per result, and the report."""

import argparse
import hashlib
import sys
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

from tools import saved_logs, session_match
from tools.desktop.investigation import helpers, interop, parts, semantic_search
from tools.desktop.investigation.common import Problem, canonical, checked
from tools.desktop.storage import StorageDenied, WorkspaceBusy, interruptible, ownership
from tools.desktop.workspace import EXPORT_PEAK, Workspace

FILE_BYTES = 64 << 20
RECORDS = 50_000
SHOWN = 20
ONLY_HERE = "only_here"


def arguments(description):
    parser = argparse.ArgumentParser(description=description)
    for name in ("workspace", "capture-root", "bin-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--disk-bytes", type=int, default=1 << 30)
    helpers.option(parser)
    parser.add_argument("--snapshot", required=True)
    parser.add_argument(
        "--capture-point", required=True, help="the local capture point which saw the same traffic"
    )
    parser.add_argument(
        "--tolerance-ns", type=int, default=0, help="accepted difference between the two clocks"
    )
    parser.add_argument(
        "--output", type=Path, required=True, help="a new .json file; a .md summary goes beside it"
    )
    return parser


class Local:
    """One snapshot of a workspace, its sessions, and their decoded Modbus messages."""

    def __init__(self, workspace, pin, point, tolerance=0):
        self.workspace = workspace
        self.pin = checked(pin)
        self.point = point
        self.tolerance = tolerance
        self.snapshot, self.inputs = workspace.repo.open_snapshot(workspace.repo.load(), pin)
        self.sources = session_match.Sessions(self.inputs)
        points = {canonical(d["entry"]["capture_point"]): d for d in self.inputs.values()}
        if canonical(point) not in points:
            known = ", ".join(sorted(p.decode() for p in points))
            raise ValueError(f"no input has the capture point {point}, only {known}")

    def match(self, rows):
        elsewhere = session_match.outside(self.workspace, self.inputs)
        return session_match.match(self.sources, rows, self.point, self.tolerance, elsewhere)

    def exchanges(self, session):
        """Replay one session. Returns its Modbus exchanges, and why they may be incomplete."""
        if not parts.fits(session.row):
            return self._divided(session)
        link = dict(snapshot=self.pin, input=session.input, session=session.row["identity"])
        try:
            job = self.workspace.call("run-job", dict(snapshot=self.pin, link=link))
            if job["state"] != "complete":
                return [], job["error"]
            _, _, found, _ = interop.projected(
                self.workspace, self.snapshot, session.data, link["session"]
            )
        except Problem as problem:
            return [], problem.code
        if found["undecoded"]:
            return found["exchanges"], found["undecoded"][0]
        # A session without any message was not read as Modbus, whatever the other tool saw.
        return found["exchanges"], None if found["exchanges"] else "no_modbus_decoded"

    def _divided(self, session):
        """The exchanges of a connection that is too long for one replay, from its parts."""
        request = dict(
            snapshot=self.pin,
            selector=dict(input=session.input, sessions=[session.row["identity"]]),
            mode="complete",
            relation="exchanges",
            limits=semantic_search.MAXIMUM,
            page_size=1,
            include_quality=False,
            include_sessions=False,
        )
        exchanges, missing, left = [], [], None

        def observe(_unit, status, reason, projection):
            if projection:
                exchanges.extend(projection["exchanges"])
                missing.extend(projection["undecoded"])
            elif status == "pending":
                missing.append("not_decoded")
            else:
                missing.append(reason)

        while left != 0:
            exchanges.clear()
            missing.clear()
            try:
                with self.workspace.searching(*semantic_search.peak(request)):
                    found = semantic_search.search(self.workspace, request, observe=observe)
            except Problem as problem:
                return [], problem.code
            # One search has a limited time. The next one goes on where it stopped.
            before, left = left, found["counts"]["pending"]
            if left == before:
                break
        if missing:
            return exchanges, missing[0]
        return exchanges, None if exchanges else "no_modbus_decoded"

    def export(self, session):
        """The packets of one session as a PCAPNG file."""
        name = session.row["identity"]
        with (
            self.workspace.reserve(EXPORT_PEAK),
            interop.exported(self.workspace, self.snapshot, session.data, name) as (_, folder),
        ):
            return (folder / "session.pcapng").read_bytes()


@contextmanager
def opened(options):
    """Own the workspace while the comparison runs, like every other writer."""
    workspace = Workspace(
        options.workspace,
        options.capture_root,
        options.bin_dir,
        max_bytes=options.disk_bytes,
        decoders=options.decoders,
    )
    with ownership(workspace.budget.root) as owner:
        workspace.recover(owner)
        try:
            yield Local(workspace, options.snapshot, options.capture_point, options.tolerance_ns)
        finally:
            workspace.close()


def load(system, path):
    """The rows of one saved file, with a description of it for the report."""
    with path.open("rb") as stream:
        raw = stream.read(FILE_BYTES + 1)
    if len(raw) > FILE_BYTES:
        raise ValueError(f"{path.name} is over {FILE_BYTES} bytes")
    about, found = saved_logs.read(system, raw)
    rows = []
    for row in found:
        if len(rows) == RECORDS:
            raise ValueError(f"{path.name} has over {RECORDS} records")
        rows.append(row)
    source = dict(name=path.name, sha256=hashlib.sha256(raw).hexdigest(), records=len(rows))
    return rows, source, about


def name(session):
    return dict(input=session.input, session=session.row["identity"])


def _alone(session):
    row = session.row
    return dict(
        packets=sum(session.packets.values()),
        ambiguous_packets=session.ambiguous,
        first_timestamp_ns=row["first_timestamp_ns"],
        last_timestamp_ns=row["last_timestamp_ns"],
    )


def tabulate(system, rows, results, local, absent):
    """Every record, and every local session at the capture point, at least once.

    `absent(session)` gives the status and reason of a session which no record overlaps.
    """
    table = []
    known = {}
    for result in results:
        status = "only_in_" + system if result.status == "not_found" else result.status
        sessions = result.sessions
        members = [rows[n] for n in sorted(result.pairs)]
        table.append(
            dict(
                records=[row["position"] for row in members],
                ids=[row["claim"]["id"] for row in members if row["claim"]],
                sessions=[name(s) for s in sessions],
                status=status,
                reason=result.reason,
                field=result.column,
                external=result.external,
                local=result.local,
                differences=result.differences,
            )
        )
        for session in sessions:
            if result.reason != "session_already_matched":
                known[session] = status
    for session in local.sources.at(local.point):
        if session in known:
            continue
        known[session], reason = absent(session)
        table.append(
            dict(
                records=[],
                ids=[],
                sessions=[name(session)],
                status=known[session],
                reason=reason,
                field=None,
                external=None,
                local=_alone(session),
                differences=[],
            )
        )
    records = Counter()
    for row in table:
        records[row["status"]] += len(row["records"])
    return table, dict(records=dict(+records), sessions=dict(Counter(known.values())))


def tally(rows):
    return dict(Counter(row["status"] for row in rows))


def header(schema, local, **parts):
    return dict(
        schema=schema,
        snapshot=local.pin,
        capture_point=local.point,
        tolerance_ns=local.tolerance,
        **parts,
    )


def summary(title, notes, counts, tables):
    """The counts, the reasons, then the first rows which need a look. `tables` is by file name."""
    lines = [f"# {title}", "", *(f"- {note}" for note in notes), ""]
    lines += ["| Compared | Status | Count |", "| --- | --- | ---: |"]
    for label, found in counts.items():
        lines += [f"| {label} | {status} | {n} |" for status, n in sorted(found.items())]
    look = [(label, r) for label, rows in tables.items() for r in rows if r["status"] != "matched"]
    reasons = Counter((label, r["status"], r["reason"]) for label, r in look if r["reason"])
    if reasons:
        lines += ["", "| File | Status | Reason | Rows |", "| --- | --- | --- | ---: |"]
        lines += [f"| {' | '.join(key)} | {n} |" for key, n in sorted(reasons.items())]
    if look:
        lines += ["", f"The first {min(SHOWN, len(look))} of {len(look)} rows to look at:", ""]
    for label, row in look[:SHOWN]:
        # A packet sample has an id. Its record numbers belong to another file.
        where = [f"{label} record {n}" for n in row["records"][:3]]
        if "id" in row:
            where = [f"{label} {row['id']}"]
        where += [f"session {s['session'][:12]}" for s in row["sessions"][:3]]
        details = [
            f"{d['field']} {_brief(d['external'])} there, {_brief(d['local'])} here"
            for d in row["differences"]
        ]
        parts = [p for p in (row["status"], row["reason"], row["field"], *details) if p]
        lines.append(f"- {', '.join(where)}: {'; '.join(parts)}")
    return "\n".join(lines) + "\n"


def _brief(value):
    if isinstance(value, list):
        parts = [
            f"{v['address']}:{v['port']} {v['packets']}" if isinstance(v, dict) else str(v)
            for v in value
        ]
        return ", ".join(parts) or "nothing more"
    return "none" if value is None else str(value)


def run(parser, compare, argv=None):
    """Compare, write both files, print the summary. `compare` returns the report and its text."""
    options = parser.parse_args(argv)
    interruptible()
    text = options.output.with_suffix(".md")
    try:
        if options.output.suffix != ".json" or options.output.exists() or text.exists():
            raise ValueError("--output must name a new .json file with no .md file beside it")
        with opened(options) as local:
            report, page = compare(local, options)
        with options.output.open("xb") as stream:
            stream.write(canonical(report) + b"\n")
        with text.open("x") as stream:
            stream.write(page)
    except Problem as error:
        failure = canonical(error.as_dict()).decode()
    except WorkspaceBusy as error:
        failure = str(error)
    except FileExistsError as error:
        failure = f"already there: {error.filename}"
    except (OSError, ValueError, StorageDenied) as error:
        failure = str(error)
    else:
        print(page, end="")
        return 0
    print(f"{parser.prog}: {failure}", file=sys.stderr)
    return 1
