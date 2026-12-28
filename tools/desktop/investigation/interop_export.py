"""Portable data exchange with typed JSON, NDJSON and explicit scalar CSV projections."""

import csv
import hashlib
import io
from collections import defaultdict
from contextlib import nullcontext

from . import (
    archive,
    case_writer,
    casefile,
    health,
    left_out,
    parts,
    predicate,
    quality,
    quality_replay,
    recorded,
    recordings,
    semantic_search,
    service_ports,
    snapshots,
    transaction_rows,
    views,
)
from .common import MAX_DOC, Problem, canonical, check_cancel, checked, digest, need, parse
from .interop import LINK, link, projected, publish

SCHEMA = "pcap-evidence.evidence-export.v2"
FORMATS = ("json", "ndjson", "csv")
KINDS = {
    "session": ("pcap-evidence.session-record.v1", "pcap-evidence.session-segment.v1"),
    "transaction": (transaction_rows.SCHEMA,),
    "coverage": (predicate.SCHEMA,),
    "quality": (quality.SCHEMA,),
}
# Workspaces also have exports of an earlier program. They are read as they are.
_EARLIER = {
    "pcap-evidence.evidence-export.v1": KINDS
    | {"transaction": ("pcap-evidence.transaction-row.v1",)}
}
_READABLE = {SCHEMA: KINDS, **_EARLIER}
CSV_FIELDS = {
    "session": frozenset(
        """
        schema identity possible_predecessor birth_frame transport protocol community_id
        ambiguous_frames ambiguous_first_frame first_timestamp_ns last_timestamp_ns
        packets_without_timestamp first_frame last_frame member source_sha256 frame_base
        birth_member birth_local_frame coverage
    """.split()
    ),
    "transaction": frozenset(
        """
        schema id capture_point epoch revision session analysis_key flow transaction ordinal
        transaction_id operation source_function unit_id address address_basis address_reference
        starting_address start_reference first_frame member frame space value value_reference
        request_time_ns response_time_ns request_reference response_reference association
        framing pairing_status pairing_reason pairing_reference unit_reference
        function_reference bundle_sha256 outcome reply exception_code
        no_reply_until_ns no_reply_until no_reply_waited_ns
    """.split()
    ),
    "coverage": frozenset(
        """
        schema session epoch revision analysis_key status reason undecoded_count
        time_unknown matched verified_pairs candidate_pairs ambiguous_pairs unknown_predicate
    """.split()
    ),
    "quality": frozenset(
        """
        schema provider_counters snapshot input view_sha256 total_rows
    """.split()
    ),
}
# Until when nobody replied to a request, what came then, and how long that was.
_NO_REPLY = ("until_ns", "until", "waited_ns")
HEADER = {
    "schema",
    "snapshot",
    "profile_sha256",
    "query",
    "case_references",
    "case_dependency_closure",
    "third_party_equivalence",
    "decoding",
    "row_count",
    "rows_sha256",
}


def _case_references(workspace, pin, refs):
    need(isinstance(refs, list) and len(refs) <= 16, "cases")
    for sha in refs:
        path = workspace.repo.path / "cases" / (checked(sha) + ".zip")
        _, manifest, _ = casefile.unpack(case_writer._file(path, archive.MAX_PACKAGE), sha)
        snapshots.require_snapshot(pin, manifest["snapshot"], "case")
    return sorted(set(refs))


def _flat(no_reply):
    """A table has no objects, so these three stand beside the fields of the row."""
    return {"no_reply_" + name: no_reply and no_reply[name] for name in _NO_REPLY}


def _query(request, inputs, fmt):
    need(
        request.keys()
        <= {
            "snapshot",
            "input",
            "sessions",
            "time_ns",
            "cases",
            "format",
            "limits",
            "kinds",
            "fields",
        },
        "request",
    )
    kinds = request.get("kinds", list(KINDS))
    need(
        isinstance(kinds, list)
        and 1 <= len(kinds) <= len(KINDS)
        and set(kinds) <= KINDS.keys()
        and len(set(kinds)) == len(kinds),
        "kinds",
    )
    key = checked(request["input"]) if "input" in request else None
    if key is not None:
        health.chosen(inputs, key)
    sessions = request.get("sessions")
    if "sessions" in request:
        need(isinstance(sessions, list) and 1 <= len(sessions) <= 4096, "sessions")
        sessions = sorted(set(map(checked, sessions)))
    fields = request.get("fields")
    if fmt == "csv":
        need(
            len(kinds) == 1
            and isinstance(fields, list)
            and 1 <= len(fields) <= 64
            and len(set(fields)) == len(fields)
            and all(
                isinstance(k, str) and k.isascii() and k.isidentifier() and len(k) <= 64
                for k in fields
            ),
            "csv_fields",
        )
        if not set(fields) <= CSV_FIELDS[kinds[0]]:
            raise Problem("nested_csv_field", "fields", "select_flat_fields")
    else:
        need("fields" not in request, "fields")
    period = {k: request[k] for k in ("time_ns",) if k in request}
    views.Filters(period)
    return dict(
        input=key, sessions=sessions, time_ns=period.get("time_ns"), kinds=kinds, fields=fields
    )


def _decoded(workspace, snapshot, data, readings, job):
    """The digest of a replay result and the transactions in it, or None twice without one."""
    session, part = job["inputs"]["session"], job["inputs"].get("part")
    try:
        if found := readings.one(session, part):
            return found.manifest_sha256, readings.projection(found)
    except Problem as error:
        if error.code != "invalid_projection":
            raise
    # No search kept its rows. If a job made the result, it can be made again.
    try:
        _, manifest, projection, _ = projected(workspace, snapshot, data, session, part=part)
    except Problem as error:
        if error.code != "pinned_executable_mismatch":
            raise
        # It made room for others, and only the older programs can repeat it.
        return None, None
    return manifest, projection


def _replays(workspace, snapshot, key, data, query):
    """The replays that a search of these TCP connections would use, by connection."""
    selector = {k: query[k] for k in ("sessions", "time_ns") if query[k] is not None}
    selected = semantic_search.candidates({key: data}, selector)
    budget = semantic_search.Budget(semantic_search.MAXIMUM)
    found = defaultdict(list)
    for unit in semantic_search.units(workspace, snapshot, {key: data}, selected, selector, budget):
        found[unit.job["inputs"]["session"]].append(unit)
    return found


def _during(row, window):
    """Whether a transaction has a message in the period, or one whose time is not known."""
    if window is None:
        return True
    messages = [
        row[side + "_time_ns"]
        for side in ("request", "response")
        if row[side + "_reference"] is not None
    ]
    return None in messages or any(window[0] <= int(time) < window[1] for time in messages)


def _rows(workspace, snapshot, inputs, query, limits):
    rows = []
    pin = digest(snapshot)
    kinds = set(query["kinds"])
    wanted = None if query["sessions"] is None else set(query["sessions"])
    period = views.Filters({k: query[k] for k in ("time_ns",) if query[k] is not None})
    structured = not query["fields"]
    seen = set()
    times = recorded.Recorded(workspace.repo.path, {})
    whole = recordings.Recordings(workspace.repo.path, inputs)
    # Without its result a connection has no transactions here, whatever it holds.
    decoding = None
    if "transaction" in kinds:
        decoding = dict(complete=0, incomplete=0, partial=0, pending=0, pending_modbus=0)

    def add(kind, key, record, **links):
        if kind not in kinds:
            return
        limits.check("rows", len(rows) + 1)
        if query["fields"]:
            if kind == "transaction":
                record = record | _flat(links["no_reply"])
            need(all(name in record for name in query["fields"]), "csv_fields")
            row = {name: record[name] for name in query["fields"]}
            if any(isinstance(v, (list, dict)) for v in row.values()):
                raise Problem("nested_csv_field", "fields", "select_flat_fields")
        else:
            row = dict(kind=kind, input=key, record=record, **links)
        limits.charge(row)
        rows.append(row)

    def transactions(key, data, s, manifest, part, records):
        waited = {item["row"]: item for item in times.waited([(key, data)], records)}
        for row in records:
            found = waited.get(row["id"])
            found = found and {name: found[name] for name in _NO_REPLY}
            if not structured:
                add("transaction", key, row, no_reply=found)
                continue
            targets = ("transaction", "id"), ("reference", "value_reference")
            tx, ref = (
                link(
                    workspace,
                    pin,
                    key,
                    data,
                    s,
                    target=target,
                    identifier=row[name],
                    manifest=manifest,
                    part=part,
                )
                for target, name in targets
            )
            add("transaction", key, row, link=tx, value_link=ref, no_reply=found)

    def connection(key, data, s, token, readings, units):
        """The transactions and the coverage of one TCP connection, by replay."""
        decoded = undecoded = 0
        for unit in units:
            check_cancel(limits.flag)
            job, manifest, projection, reason = unit.job, None, None, unit.reason
            if reason is None:
                manifest, projection = _decoded(workspace, snapshot, data, readings, job)
                projection = projection and whole.adjust(key, s["identity"], projection)
            if projection is None and reason is None:
                reason = semantic_search.given_up(readings, job["key"])
            found = projection["rows"] if projection else []
            found = [row for row in found if _during(row, period.window)]
            coverage = predicate.coverage(
                job,
                "projected" if projection else "unavailable" if reason else "pending",
                entry=data["entry"],
                reason=reason,
                undecoded=projection["undecoded"] if projection else (),
                time_unknown=unit.time_unknown,
                matched=found,
            )
            add("coverage", key, coverage, link=token)
            if projection:
                decoded += 1
                undecoded += bool(projection["undecoded"])
            if "transaction" in kinds:
                transactions(key, data, s, manifest, job["inputs"].get("part"), found)
        if decoding is None or not units:
            return
        if decoded == len(units):
            decoding["incomplete" if undecoded else "complete"] += 1
        elif decoded:
            decoding["partial"] += 1
        else:
            decoding["pending"] += 1
            decoding["pending_modbus"] += parts.modbus(s)

    replayed = bool(kinds & {"transaction", "coverage"})
    with quality.searched(workspace, snapshot) if replayed else nullcontext() as kept:
        for key, data in sorted(inputs.items()):
            if query["input"] not in (None, key):
                continue
            if "quality" in kinds:
                report = quality.build(workspace, snapshot, data)
                add(
                    "quality",
                    key,
                    dict(
                        report,
                        snapshot=pin,
                        input=key,
                        view_sha256=digest(report),
                        next_cursor=None,
                        total_rows=len(report["rows"]),
                    ),
                )
            if kinds == {"quality"} and wanted is None:
                continue
            if replayed:
                if snapshot["projections"]["derived"].get("transaction") != (
                    transaction_rows.identity()
                ):
                    raise Problem("projection_mismatch", "transaction", "refresh")
                units = _replays(workspace, snapshot, key, data, query)
                readings = quality_replay.Readings(workspace, snapshot, data, kept=kept)
                for session, s in semantic_search.sessions(data).items():
                    times.session(key, session, s)
            for session, s in sorted(semantic_search.sessions(data).items()):
                if wanted is not None and session not in wanted:
                    continue
                seen.add(session)
                if not (left_out.untimed(s) or period.matches(s)):
                    continue
                token = None
                if structured and (
                    "session" in kinds or ("coverage" in kinds and s["transport"] == "tcp")
                ):
                    token = link(workspace, pin, key, data, s)
                add("session", key, service_ports.without(s), link=token)
                if s["transport"] == "tcp" and replayed:
                    connection(key, data, s, token, readings, units[session])
    if wanted not in (None, seen):
        problem = Problem("invalid_request", "sessions", "check_request")
        raise health.otherwise(inputs, problem)
    return rows, decoding


def encode(header, rows, fmt):
    if fmt == "json":
        return canonical(dict(header, rows=rows)) + b"\n"
    if fmt == "ndjson":
        return b"".join(canonical(item) + b"\n" for item in [header, *rows])
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow([header["schema"], canonical(header).decode()])
    fields = header["query"]["fields"]
    writer.writerow(fields)
    for row in rows:
        writer.writerow([canonical(row[name]).decode() for name in fields])
    return stream.getvalue().encode()


def _decode(raw, fmt, limits):
    if fmt == "json":
        data = parse(raw, MAX_DOC)
        rows = data.pop("rows")
        return data, rows
    if fmt == "ndjson":
        lines = io.BytesIO(raw)
        header = parse(next(lines), MAX_DOC)
        rows = []
        for count, line in enumerate(lines, 1):
            limits.check("rows", count)
            rows.append(parse(line, MAX_DOC))
        return header, rows
    reader = csv.reader(io.StringIO(raw.decode(), newline=""), strict=True)
    marker, meta = next(reader)
    header = parse(meta.encode(), MAX_DOC)
    need(marker == header["schema"], "schema")
    fields = next(reader)
    need(fields == header["query"]["fields"], "csv_fields")
    rows = []
    for count, cells in enumerate(reader, 1):
        limits.check("rows", count)
        row = {
            name: parse(cell.encode(), MAX_DOC) for name, cell in zip(fields, cells, strict=True)
        }
        need(all(not isinstance(v, (dict, list)) for v in row.values()), "csv_fields")
        rows.append(row)
    return header, rows


def decode(raw, fmt, limits):
    try:
        header, rows = _decode(raw, fmt, limits)
        if isinstance(rows, list):
            limits.check("rows", len(rows))
        need(
            header.keys() - {"damaged_inputs"} == HEADER
            and header["schema"] in _READABLE
            and header["case_dependency_closure"] is False
            and header["third_party_equivalence"] is False
            and isinstance(rows, list)
            and type(header["row_count"]) is int
            and header["row_count"] == len(rows)
            and header["rows_sha256"] == digest(rows),
            "evidence_export",
        )
        checked(header["snapshot"])
        checked(header["profile_sha256"])
        if fmt != "csv":
            for row in rows:
                kind = row["kind"]
                known = _READABLE[header["schema"]].get(kind, ())
                need(
                    kind in header["query"]["kinds"] and row["record"]["schema"] in known,
                    "record",
                )
                checked(row["input"])
                names = {
                    "session": ["link"],
                    "transaction": ["link", "value_link"],
                    "coverage": ["link"],
                    "quality": [],
                }[kind]
                beside = set()
                if row["record"]["schema"] == transaction_rows.SCHEMA:
                    beside = {"no_reply"}
                    told = row["no_reply"]
                    need(told is None or told.keys() == {*_NO_REPLY}, "record")
                need(row.keys() == {"input", "kind", "record", *names, *beside}, "record")
                for name in names:
                    token = row[name].copy()
                    uid = token.pop("id")
                    need(
                        token["schema"] == LINK
                        and token["input"] == row["input"]
                        and token["snapshot"] == header["snapshot"]
                        and uid == digest(token),
                        "link",
                    )
        return dict(header, rows=rows)
    except Problem:
        raise
    except (
        ValueError,
        KeyError,
        AttributeError,
        TypeError,
        IndexError,
        csv.Error,
        StopIteration,
    ) as exc:
        raise Problem("invalid_export", "evidence_export", "check_request") from exc


def write_export(workspace, snapshot, inputs, request, limits):
    fmt = request.get("format", "json")
    need(fmt in FORMATS, "format")
    query = _query(request, inputs, fmt)
    refs = _case_references(workspace, request["snapshot"], request.get("cases", []))
    rows, decoding = _rows(workspace, snapshot, inputs, query, limits)
    header = dict(
        schema=SCHEMA,
        snapshot=digest(snapshot),
        query=query,
        case_references=refs,
        profile_sha256=snapshot["analysis"]["profile_sha256"],
        case_dependency_closure=False,
        third_party_equivalence=False,
        decoding=decoding,
        row_count=len(rows),
        rows_sha256=digest(rows),
    )
    header = health.told(header, inputs, {k: v for k, v in query.items() if k == "input" and v})
    raw = encode(header, rows, fmt)
    limits.check("output_bytes", len(raw))
    need(canonical(decode(raw, fmt, limits)) == canonical(dict(header, rows=rows)), "round_trip")
    return dict(
        {k: v for k, v in header.items() if k == "damaged_inputs"},
        format=fmt,
        row_count=len(rows),
        decoding=decoding,
        **publish(workspace, "evidence-exports", "." + fmt, raw, limits),
    )


def read_export(workspace, request, limits):
    need(
        request.keys() - {"limits"} == {"sha256", "format"} and request["format"] in FORMATS,
        "request",
    )
    sha = checked(request["sha256"])
    path = workspace.repo.path / "evidence-exports" / (sha + "." + request["format"])
    raw = case_writer._file(path, MAX_DOC)
    if hashlib.sha256(raw).hexdigest() != sha:
        raise Problem("identity_mismatch", "evidence_export", "restore_dependency")
    result = decode(raw, request["format"], limits)
    limits.charge(result)
    return result
