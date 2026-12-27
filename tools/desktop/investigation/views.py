"""Page fixed workspace inputs. Native search owns chain filtering and identity."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from functools import partial
from io import BytesIO

from . import health, rotation, snapshots
from .common import (
    MAX_DOC,
    MAX_LINES,
    MAX_SESSIONS,
    Problem,
    canonical,
    confined,
    digest,
    parse,
    patience,
)
from .ingest import SEARCH_FLAGS, unreadable

MAX_ROWS = MAX_SESSIONS
PAGE_SIZE = 100
SELECTORS = {"scope", "tuple", "time_ns", "transport"}
# Only unavailable or mismatched projections may be skipped. Cancellation,
# resource limits and producer failures still fail the entire request.
PENDING = {
    "alias_sequence",
    "alias_membership",
    "projection_pin",
    "projection_chain",
    "projection_manifest",
    "projection_manifest_digest",
    "projection_unavailable",
    "index_not_refreshed",
}


def native(call, record, operation, *arguments):
    """Run a search command on the history this version committed, whatever came later."""
    directory = record["directory"]
    return call(
        "pcap-search",
        operation,
        rotation.chain_file(record),
        directory / "ledger",
        directory / "catalog",
        *arguments,
        "--cursor-sequence",
        record["projection"]["cursor_sequence"],
        *SEARCH_FLAGS,
        limit=MAX_LINES,
    )


def restage(call, record):
    """Stage the search documents that a new or incomplete catalog lacks. This can read every
    file of the rotation."""
    rotation.declare(record)
    size = sum(row["bytes"] for row in record["objects"])
    slow = partial(call, seconds=patience(size, len(record["objects"])))
    native(slow, record, "sync", record["directory"] / "sources")


def rebuild(call, record):
    """Make the search documents of a rotation again."""
    rotation.empty(record["directory"])
    restage(call, record)


def staged(call, record):
    """Whether the catalog has all search documents of this version, and they can be read."""
    rotation.declare(record)
    # Only a query opens the documents.
    return _native(call, record, "query") is not None


def _native(call, record, operation, *flags):
    try:
        return native(call, record, operation, *flags)
    except Problem as error:
        if unreadable(error, record["directory"]):
            return None
        if error.code == "invalid_index" and error.details.get("field") in PENDING:
            return None
        raise


def matches_projection(call, snapshot, record):
    entry = record["entry"]
    if entry["header_sha256"] is None:
        # Standalone captures have a committed index run and no search projection.
        return (
            entry in snapshot["inputs"] and record["pin"] is None and record["projection"] is None
        )
    if not record["pin"] or not snapshots.matches_search(snapshot, entry, record["projection"]):
        return False
    actual = _native(call, record, "manifest")
    # A version of the earlier layout may name the view that it replaced.
    expected = dict(record["projection"], supersedes=None)
    return actual == expected and snapshots.matches_search(snapshot, entry, actual)


def _require(ok, artifact):
    if not ok:
        raise Problem("invalid_request", artifact, "check_request")


def _endpoint(text):
    match = re.fullmatch(r"(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):([0-9]{1,5})", text)
    _require(match is not None, "tuple")
    try:
        address = ipaddress.ip_address(match[1] or match[2])
    except ValueError as error:
        raise Problem("invalid_request", "tuple", "check_request") from error
    port = int(match[3])
    _require((address.version == 6) == bool(match[1]) and port <= 65535, "tuple")
    return address, port


def _scope(value):
    _require(
        isinstance(value, dict)
        and value.keys()
        == {
            "section",
            "interface",
            "link_interface",
            "vlans",
            "tunnel_path",
        },
        "scope",
    )
    for key in ("section", "interface", "link_interface"):
        n = value[key]
        if key != "link_interface" or n is not None:
            _require(type(n) is int and 0 <= n < 2**32, "scope")
    vlans, path = value["vlans"], value["tunnel_path"]
    _require(
        isinstance(vlans, list) and all(type(n) is int and 0 <= n < 2**16 for n in vlans), "scope"
    )
    _require(isinstance(path, list) and all(isinstance(n, str) for n in path), "scope")
    raw = canonical(value)
    _require(len(raw) <= 65536 and len(vlans) + len(path) + 6 <= 1024, "scope")
    return raw.decode()


def _pair(value, key):
    _require(
        isinstance(value, list) and len(value) == 2 and all(isinstance(x, str) for x in value), key
    )
    return value


class Filters:
    """Validate once for both the native flags and the single-file predicates."""

    def __init__(self, request):
        self.flags = []
        self.scope = request.get("scope")
        self.transport = request.get("transport")
        self.endpoints = self.window = None
        if "scope" in request:
            self.flags.extend(("--scope", _scope(self.scope)))
        if "transport" in request:
            _require(self.transport in ("tcp", "udp", "sctp", "icmp", "icmpv6"), "transport")
            self.flags.extend(("--transport", self.transport))
        if "tuple" in request:
            pair = _pair(request["tuple"], "tuple")
            self.endpoints = [_endpoint(text) for text in pair]
            self.flags.extend(("--tuple", *pair))
        if "time_ns" in request:
            pair = _pair(request["time_ns"], "time_ns")
            _require(all(re.fullmatch("-?[0-9]{1,39}", n) for n in pair), "time_ns")
            start, end = map(int, pair)
            _require(-(2**127) <= start < end < 2**127, "time_ns")
            self.window = start, end
            self.flags.extend(("--time-ns", *pair))

    def matches(self, row):
        if self.scope is not None and row["scope"] != self.scope:
            return False
        if self.transport is not None and row["transport"] != self.transport:
            return False
        if self.window:
            start, end = self.window
            first, last = row["first_timestamp_ns"], row["last_timestamp_ns"]
            if first is None or last is None or int(first) >= end or int(last) < start:
                return False
        if self.endpoints:
            pair = [
                (ipaddress.ip_address(row[k]["address"]), row[k]["port"])
                for k in ("initiator", "responder")
            ]
            if pair != self.endpoints and pair[::-1] != self.endpoints:
                return False
        return True


def _read_rows(record, member, name, schema):
    relative = f"{record['runs'][str(member)]}/{name}.ndjson"
    path = confined(record["directory"], relative)
    if not path.is_file():
        raise Problem("snapshot_dependency_missing", name, "restore_dependency", member=member)
    with path.open("rb") as stream:
        data = stream.read(MAX_LINES + 1)
    if len(data) > MAX_LINES or data.count(b"\n") > MAX_ROWS:
        raise Problem("view_limit", name, "reduce_input")
    if data and not data.endswith(b"\n"):
        raise Problem("invalid_index", name, "restore_dependency")
    # Only trust the fixed native session schema after authenticating the
    # exact buffer being parsed, including changes since snapshot verification.
    expected = record.get("dependencies", {}).get(relative) if name == "sessions" else None
    if expected is not None and hashlib.sha256(data).hexdigest() != expected:
        raise Problem("identity_mismatch", relative, "restore_dependency")
    for raw in BytesIO(data):
        try:
            row = json.loads(raw) if expected is not None else parse(raw, MAX_DOC)
        except (ValueError, RecursionError) as error:
            raise Problem("invalid_index", name, "restore_dependency") from error
        if not isinstance(row, dict) or row.get("schema") != schema:
            raise Problem("invalid_index", name, "restore_dependency")
        yield row


def _lone(record, filters):
    for row in _read_rows(record, 0, "sessions", "pcap-evidence.session-record.v1"):
        if filters.matches(row):
            sizes = row["payload_bytes"]
            yield dict(
                identity=row["identity"],
                members=[0],
                open=False,
                frame_count=row["frames"]["count"],
                payload_bytes=str(int(sizes["initiator"]) + int(sizes["responder"])),
                first_timestamp_ns=row["first_timestamp_ns"],
                last_timestamp_ns=row["last_timestamp_ns"],
                end_reason=row["end"]["reason"],
                tcp_closed=None if row["tcp"] is None else row["tcp"]["closed"],
            )


def _sessions(call, record, filters):
    if record["entry"]["header_sha256"] is None:
        return _lone(record, filters)
    view = _native(call, record, "query", *filters.flags)
    # A version of the earlier layout pins the digest of a published view instead.
    if view is None or (
        "step" in record
        and record["pin"][0] is None
        and view["projection_manifest_sha256"] != record["pin"][1]
    ):
        return None
    rows = view["sessions"]
    if len(rows) > MAX_ROWS:
        raise Problem("view_limit", "sessions", "reduce_input")
    return rows


def _cursor(snapshot, selectors, position):
    # The continuation identifies the next row in immutable input order.
    # Bind the operation and filters as well as the snapshot. A page-size
    # change affects only how many rows are returned.
    key, index = position
    return f"{snapshot}:{key}:{index}:{digest([selectors, key, index])}"


def _resume(request, selectors):
    if "cursor" not in request:
        return "", 0
    text = request["cursor"]
    if isinstance(text, str) and len(text) <= 210:
        m = re.fullmatch("([0-9a-f]{64}):([0-9a-f]{64}):([0-9]{1,9}):[0-9a-f]{64}", text)
        if m:
            snapshots.require_snapshot(request["snapshot"], m[1], "cursor")
            pos = m[2], int(m[3])
            if text == _cursor(m[1], selectors, pos):
                return pos
    raise Problem("invalid_cursor", "cursor", "restart_query")


def _unassigned(record):
    for obj in record["objects"]:
        if obj["status"] == "committed":
            n = obj["member"]
            for row in _read_rows(
                record, n, "unassigned-frames", "pcap-evidence.unassigned-frame.v1"
            ):
                yield dict(row, member=n)


def query(call, snapshot: dict, inputs: dict, request: dict, unassigned: bool = False) -> dict:
    snapshots.require_snapshot(digest(snapshot), request.get("snapshot"), "query")
    allowed = {"snapshot", "limit", "cursor", "input"}
    if not unassigned:
        allowed.update(SELECTORS)
    _require(not request.keys() - allowed, "query")
    limit = request.get("limit", PAGE_SIZE)
    _require(type(limit) is int and 1 <= limit <= PAGE_SIZE, "limit")
    sid = request["snapshot"]
    filters = Filters(request)
    selectors = [unassigned, {k: v for k, v in request.items() if k not in ("limit", "cursor")}]
    first, offset = _resume(request, selectors)
    keys = sorted(inputs)
    if "input" in request:
        keys = [request["input"]]
        health.chosen(inputs, *keys)
    # One that was damaged since is left out like in every answer, and the page says so.
    _require(not first or first in keys or first in inputs.damaged, "cursor")

    page = []
    pending = []
    cursor = None
    for key in keys:
        record = inputs[key]
        if not unassigned and not matches_projection(call, snapshot, record):
            pending.append(key)
            continue
        if key < first or cursor is not None:
            continue
        rows = _unassigned(record) if unassigned else _sessions(call, record, filters)
        if rows is None:
            pending.append(key)
            continue
        for i, row in enumerate(rows):
            if key == first and i < offset:
                continue
            if len(page) == limit:
                cursor = _cursor(sid, selectors, (key, i))
                break
            item = dict(row, input=key)
            if not unassigned:
                item["link"] = dict(snapshot=sid, input=key, session=row["identity"])
            page.append(item)
    found = {
        "snapshot": sid,
        "rows" if unassigned else "sessions": page,
        "next_cursor": cursor,
        "pending": pending,
    }
    return health.told(found, inputs, request)
