"""Portable data exchange with typed JSON, NDJSON and explicit scalar CSV projections."""

import csv
import hashlib
import io

from . import (
    archive,
    case_writer,
    casefile,
    job_key,
    parts,
    predicate,
    quality,
    semantic_search,
    snapshots,
    transaction_rows,
)
from .common import MAX_DOC, Problem, canonical, checked, digest, need, parse
from .interop import LINK, link, projected, publish

SCHEMA = "pcap-evidence.evidence-export.v1"
FORMATS = ("json", "ndjson", "csv")
KINDS = {
    "session": ("pcap-evidence.session-record.v1", "pcap-evidence.session-segment.v1"),
    "transaction": (transaction_rows.SCHEMA,),
    "coverage": (predicate.SCHEMA,),
    "quality": (quality.SCHEMA,),
}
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
        request_time_ns response_time_ns request_reference response_reference pairing_status
        pairing_reason pairing_reference unit_reference function_reference bundle_sha256
        outcome exception_code
    """.split()
    ),
    "coverage": frozenset(
        """
        schema session epoch revision analysis_key status reason undecoded_count
        time_unknown matched unverified_pairs unknown_predicate
    """.split()
    ),
    "quality": frozenset(
        """
        schema provider_counters snapshot input view_sha256 total_rows
    """.split()
    ),
}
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


def _query(request, inputs, fmt):
    need(
        request.keys()
        <= {"snapshot", "input", "sessions", "cases", "format", "limits", "kinds", "fields"},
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
    need(key is None or key in inputs, "input")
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
    return dict(input=key, sessions=sessions, kinds=kinds, fields=fields)


def _rows(workspace, snapshot, inputs, query, limits):
    rows = []
    pin = digest(snapshot)
    kinds = set(query["kinds"])
    wanted = None if query["sessions"] is None else set(query["sessions"])
    structured = not query["fields"]
    seen = set()
    # Without its result a connection has no transactions here, whatever it holds.
    decoding = None
    if "transaction" in kinds:
        decoding = dict(complete=0, incomplete=0, pending=0, pending_modbus=0)

    def add(kind, key, record, **links):
        if kind not in kinds:
            return
        limits.check("rows", len(rows) + 1)
        if query["fields"]:
            need(all(name in record for name in query["fields"]), "csv_fields")
            row = {name: record[name] for name in query["fields"]}
            if any(isinstance(v, (list, dict)) for v in row.values()):
                raise Problem("nested_csv_field", "fields", "select_flat_fields")
        else:
            row = dict(kind=kind, input=key, record=record, **links)
        limits.charge(row)
        rows.append(row)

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
        for session, s in sorted(semantic_search.sessions(data).items()):
            if wanted is not None and session not in wanted:
                continue
            seen.add(session)
            token = None
            if structured and (
                "session" in kinds or ("coverage" in kinds and s["transport"] == "tcp")
            ):
                token = link(workspace, pin, key, data, s)
            add("session", key, s, link=token)
            if s["transport"] != "tcp" or not kinds.intersection({"transaction", "coverage"}):
                continue
            try:
                job, manifest, projection, _ = projected(workspace, snapshot, data, session)
            except Problem as error:
                if error.code != "pinned_executable_mismatch":
                    raise
                # Its result made room for others, and only the older programs can repeat it.
                job, projection = job_key.envelope(snapshot, data, session), None
            transactions = projection["rows"] if projection else []
            coverage = predicate.coverage(
                job,
                "projected" if projection else "pending",
                entry=data["entry"],
                undecoded=projection["undecoded"] if projection else (),
                time_unknown=bool(int(s["packets_without_timestamp"])),
                matched=len(transactions),
                unverified_pairs=sum(map(predicate.unverified_pair, transactions)),
            )
            add("coverage", key, coverage, link=token)
            if decoding:
                if projection is None:
                    decoding["pending"] += 1
                    decoding["pending_modbus"] += parts.modbus(s)
                else:
                    decoding["incomplete" if projection["undecoded"] else "complete"] += 1
                for row in transactions:
                    if not structured:
                        add("transaction", key, row)
                        continue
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
                        )
                        for target, name in (
                            ("transaction", "id"),
                            ("reference", "value_reference"),
                        )
                    )
                    add("transaction", key, row, link=tx, value_link=ref)
    need(wanted is None or seen == wanted, "sessions")
    return rows, decoding


def encode(header, rows, fmt):
    if fmt == "json":
        return canonical(dict(header, rows=rows)) + b"\n"
    if fmt == "ndjson":
        return b"".join(canonical(item) + b"\n" for item in [header, *rows])
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow([SCHEMA, canonical(header).decode()])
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
    need(marker == SCHEMA, "schema")
    header = parse(meta.encode(), MAX_DOC)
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
            header.keys() == HEADER
            and header["schema"] == SCHEMA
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
                need(
                    kind in header["query"]["kinds"] and row["record"]["schema"] in KINDS[kind],
                    "record",
                )
                checked(row["input"])
                names = {
                    "session": ["link"],
                    "transaction": ["link", "value_link"],
                    "coverage": ["link"],
                    "quality": [],
                }[kind]
                need(row.keys() == {"input", "kind", "record", *names}, "record")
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
    raw = encode(header, rows, fmt)
    limits.check("output_bytes", len(raw))
    need(canonical(decode(raw, fmt, limits)) == canonical(dict(header, rows=rows)), "round_trip")
    return dict(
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
