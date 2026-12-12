"""Reconcile one committed dataset and aggregate the independent header pass."""

import hashlib
import struct
from collections import Counter
from io import BytesIO

from tools.evidence.common import unsigned
from tools.research.contract import decode_json

from .common import (
    HEX,
    MAX_BYTES,
    MAX_DOC,
    MAX_MEMBERS,
    Problem,
    canonical,
    check_cancel,
    confined,
    digest,
)
from .quality_headers import Pass, limit, require

_COUNTS = (
    "records",
    "peak_open",
    "ledger_cuts",
    "predecessor_links_forgotten",
    "tcp_late_syn_after_data",
)
_BOUNDARY = "reconstruction-limiting"


def row(
    scope,
    metric,
    reason,
    links,
    *,
    member=None,
    packet_scope=None,
    session=None,
    bin_start_ns=None,
    kind=None,
    quantity="exact",
    count=None,
    **extra,
):
    """The shared row shape for receipt and replay observations."""
    return dict(
        scope=scope,
        member=member,
        packet_scope=packet_scope,
        session=session,
        bin_start_ns=bin_start_ns,
        metric=metric,
        reason=reason,
        count=len(links) if count is None else count,
        additive=metric == "disposition",
        links=links,
        kind=kind,
        quantity=quantity,
        **extra,
    )


# Keep the canonical view small. Fetch further witnesses from the sealed input.
PREVIEW = 4


class LinkPage:
    def __init__(self, row, offset, size):
        self.row = row
        self.offset = offset
        self.size = size
        self.links = []
        self.target = None


class _Rows:
    def __init__(self, bin_ns, max_bins, max_scopes, page=None):
        self.page = page
        self.frame_times = {}
        self.bin_ns = bin_ns
        self.max_bins = max_bins
        self.max_scopes = max_scopes
        self.rows = {}
        self.bins = set()
        self.scopes = set()
        self.scope_ids = {}
        self.link_hashes = {}
        self.remaining = MAX_DOC

    def time(self, at):
        if at is None or at.denominator != 1:
            return "unknown_time"
        start = str(at.numerator // self.bin_ns * self.bin_ns)
        self.bins.add(start)
        if len(self.bins) > self.max_bins:
            limit("bins", self.max_bins)
        return start

    def add(
        self,
        metric,
        reason,
        link,
        scope=None,
        *,
        at=None,
        quantity="exact",
        kind=None,
        count=1,
        member_only=False,
    ):
        n = link["member"]
        targets = [("member", n, None, None)]
        if not member_only:
            targets.append(("capture_point", None, None, None))
        if scope is not None:
            identity = link["session"]
            if identity not in self.scope_ids:
                self.scope_ids[identity] = digest(scope)
            targets.extend(
                (
                    ("packet_scope", self.scope_ids[identity], scope, None),
                    ("session", identity, scope, identity),
                )
            )
        encoded = canonical(link)
        cost = len(encoded) + 1
        for level, tag, packet_scope, session in targets:
            self.scopes.add((level, tag))
            if len(self.scopes) > self.max_scopes:
                limit("scopes", self.max_scopes)
            key = (level, tag, at, metric, reason, quantity, kind)
            if key not in self.rows:
                current = row(
                    level,
                    metric,
                    reason,
                    [],
                    member=n if level == "member" else None,
                    packet_scope=packet_scope,
                    session=session,
                    bin_start_ns=at,
                    quantity=quantity,
                    kind=kind,
                )
                if self.page and len(self.rows) == self.page.row:
                    self.page.target = current
                self.rows[key] = current
                self.remaining -= len(canonical(current)) + 48
            current = self.rows[key]
            if metric in ("time", "disposition"):
                if self.page and self.page.target is current:
                    if self.page.offset <= current["count"] < self.page.offset + self.page.size:
                        self.page.links.append(link)
                if current["count"] >= PREVIEW:
                    if key not in self.link_hashes:
                        hasher = self.link_hashes[key] = hashlib.sha256()
                        for previous in current["links"]:
                            hasher.update(canonical(previous))
                        self.remaining -= 128
                        if self.remaining < 0:
                            limit("quality_bytes", MAX_DOC)
                    self.link_hashes[key].update(encoded)
                    current["count"] += count
                    current["link_count"] = current["count"]
                    continue
            self.remaining -= cost
            if self.remaining < 0:
                limit("quality_bytes", MAX_DOC)
            current["count"] += count
            current["links"].append(link)


def _bytes(data, run, name, expected=None):
    relative = run + "/" + name
    path = confined(data["directory"], relative)
    with path.open("rb") as stream:
        raw = stream.read(MAX_DOC + 1)
    require(len(raw) <= MAX_DOC)
    sha = hashlib.sha256(raw).hexdigest()
    require(sha == data["dependencies"][relative] and (expected is None or expected == sha))
    return raw, sha


def _lines(raw, schema):
    for line in BytesIO(raw):
        require(line.endswith(b"\n"))
        item = decode_json(line, MAX_DOC)
        require(item["schema"] == "pcap-evidence." + schema + ".v1")
        yield item


def _artifacts(data, obj):
    n = obj["member"]
    run = data["runs"][str(n)]
    if n:
        binding, sha = _bytes(data, run, "member.json")
        context = decode_json(binding, MAX_DOC)
        require(context["schema"] == "pcap-evidence.chain-receipt.v1")
        c = context["context"]
        require(
            c["member"] == n
            and c["source_sha256"] == obj["sha256"]
            and c["object"] == obj["object"]
        )
        require(c["header_sha256"] == data["entry"]["header_sha256"])
        if obj["status"] == "gap":
            require(c["boundary"] == "chain_gap" and obj["sha256"] is None)
            raw, _ = _bytes(data, run, "sessions.ndjson", context["artifacts"]["sessions.ndjson"])
            return sha, context, {"sessions.ndjson": raw}
        expected = context["artifacts"]["receipt.json"]
    else:
        expected = None
    raw, receipt_sha = _bytes(data, run, "receipt.json", expected)
    receipt = decode_json(raw, MAX_DOC)
    schema = "member-index" if n else "ingest-receipt"
    require(receipt["schema"] == "pcap-evidence." + schema + ".v1")
    require(receipt["object"] == obj["object"] and receipt["source"]["sha256"] == obj["sha256"])
    outputs = {item["name"]: item for item in receipt["outputs"]}
    files = {}
    for name in (
        "session-frames.bin",
        "sessions.ndjson",
        "unassigned-frames.ndjson",
        "range-index.bin",
    ):
        raw, _ = _bytes(data, run, name, outputs[name]["sha256"])
        require(len(raw) == unsigned(outputs[name]["bytes"]))
        files[name] = raw
    return sha if n else receipt_sha, receipt, files


def _partition(files, n, member, latest, rows):
    data = files["session-frames.bin"]
    packet_count = member["source"]["packets"]
    assigned, other = {}, {}
    count = records = 0
    for s in _lines(files["sessions.ndjson"], "session-segment" if n else "session-record"):
        records += 1
        identity = s["identity"]
        require(HEX.fullmatch(identity) and (not n or s["member"] == n))
        require(unsigned(s["frames"]["offset"]) == count)
        first = last = None
        for _ in range(unsigned(s["frames"]["count"])):
            (frame,) = struct.unpack_from("<Q", data, count * 8)
            require(1 <= frame <= packet_count and frame not in assigned)
            assigned[frame] = identity
            first = first or frame
            last = frame
            count += 1
        link = dict(member=n, session=identity)
        if first:
            link["frame"] = str(first)
        scope = s["scope"]
        if identity in latest:
            require(scope == latest[identity][0]["scope"])
        elif s["tcp"] and s["tcp"]["midstream"]:
            rows.add(
                "boundary",
                "midstream_start",
                link,
                scope,
                kind="pairing-limiting",
                quantity="extent_unknown",
            )
        # An end belongs to the last assigned packet, even across member boundaries.
        end_link = dict(link, frame=str(last)) if last else latest.get(identity, (None, link))[1]
        latest[identity] = (s, end_link)
    require(records == member["sessions"]["records"] and count * 8 == len(data))
    for item in _lines(files["unassigned-frames.ndjson"], "unassigned-frame"):
        frame = unsigned(item["frame"])
        require(1 <= frame <= packet_count and frame not in assigned and frame not in other)
        other[frame] = item
    require(count == member["frames"]["assigned"] and len(other) == member["frames"]["unassigned"])
    require(count + len(other) == packet_count)
    return assigned, other


def _visit(data, obj, member, files, latest, rows, scan):
    n = obj["member"]
    assigned, other = _partition(files, n, member, latest, rows)
    previous = None
    packet_bytes = unknown = absent = 0
    source = member["source"]
    path = confined(data["directory"], f"sources/{n}.pcap")
    for frame, length, time, cut, payload_cut in scan.frames(
        path, files["range-index.bin"], source, obj["object"]
    ):
        packet_bytes += length
        at = rows.time(time)
        rows.frame_times.setdefault(n, []).append(at)
        link = dict(member=n, frame=str(frame))
        if frame in assigned:
            link["session"] = assigned[frame]
            scope = latest[assigned[frame]][0]["scope"]
            reason = "assigned"
        else:
            scope = None  # The unassigned-frame schema has no attribution to a VLAN or tunnel.
            reason = other[frame]["reason"]
            detail = other[frame]["detail"]
            if detail:
                link["detail"] = detail
                if ":" in detail:
                    link["error_code"] = detail.split(":", 1)[0]
        rows.add("disposition", reason, link, scope)
        unknown += at == "unknown_time"
        # The ledger counts an assigned frame without exact Unix ns as untimed.
        absent += frame in assigned and at == "unknown_time"
        rows.add("time", "unknown_time" if at == "unknown_time" else "timed", link, scope, at=at)
        if cut:
            witness = dict(link, cut_bytes=cut)
            rows.add("frame", "snaplen_truncated_packet", witness, scope, at=at)
            if payload_cut:
                rows.add(
                    "inferred_loss",
                    "tcp_payload_truncated",
                    witness,
                    scope,
                    at=at,
                    quantity="inferred",
                )
        if time is not None:
            if previous and time < previous[0]:
                rows.add(
                    "frame",
                    "capture_clock_reversal",
                    dict(link, previous_frame=previous[1]),
                    scope,
                    at=at,
                )
            previous = (time, str(frame))
    member.update(
        packet_record_bytes=packet_bytes,
        non_packet_record_bytes=source["bytes"] - packet_bytes,
        unknown_time=unknown,
        packets_without_timestamp=absent,
    )


def _sessions(latest, rows):
    payload = Counter(initiator=0, responder=0)
    packets = 0
    for s, link in latest.values():
        scope = s["scope"]
        end = s["end"]["reason"]
        cut = end == "ledger_cut"
        rows.add("session_end", end, link, scope, kind=_BOUNDARY if cut else None)
        if cut:
            rows.add("boundary", "cut_by_budget", link, scope, kind=_BOUNDARY)
        tcp = s["tcp"]
        if tcp:
            for anomaly in tcp["anomalies"]:
                rows.add("session_anomaly", anomaly, link, scope)
            if not tcp["closed"]:
                rows.add("boundary", "unclosed_end", link, scope, quantity="extent_unknown")
        for side in payload:
            payload[side] += unsigned(s["payload_bytes"][side])
            packets += unsigned(s["packets"][side])
    return packets, dict(payload)


def _build(data, scan, rows):
    members = []
    latest = {}
    seals = []
    totals = Counter(
        packets=0,
        assigned=0,
        unassigned=0,
        source_bytes=0,
        packet_record_bytes=0,
        non_packet_record_bytes=0,
        unknown_time=0,
        packets_without_timestamp=0,
    )
    objects = data["objects"]
    is_chain = data["entry"]["header_sha256"] is not None
    require(0 < len(objects) <= MAX_MEMBERS and (is_chain or len(objects) == 1))
    for n, obj in enumerate(objects, int(is_chain)):
        require(n == obj["member"] and obj["status"] in ("committed", "gap"))
        sha, receipt, files = _artifacts(data, obj)
        seals.append(dict(member=n, status=obj["status"], receipt_sha256=sha))
        item = dict(member=n, status=obj["status"], receipt_sha256=sha)
        members.append(item)
        link = dict(member=n)
        if obj["status"] == "gap":
            item["source"] = dict(packets="unknown", bytes="unknown", records="unknown")
            rows.add("boundary", "chain_gap", link, kind=_BOUNDARY, quantity="extent_unknown")
            forgotten = unsigned(receipt["predecessor_links_forgotten"])
            if forgotten:
                rows.add(
                    "receipt",
                    "sessions.predecessor_links_forgotten",
                    link,
                    count=forgotten,
                    member_only=True,
                )
            for closure in _lines(files["sessions.ndjson"], "session-closure"):
                require(closure["member"] == n and closure["identity"] in latest)
                require(closure["coverage"] == "chain_gap")
                latest[closure["identity"]][0]["end"]["reason"] = "chain_boundary"
            continue
        if n > 1 and members[-2]["status"] == "committed":
            rows.add("boundary", "member_boundary", link, kind="informational")
        src = receipt["source"]
        source = {key: unsigned(src[key]) for key in ("bytes", "packets", "records")}
        require(
            source["bytes"] == obj["bytes"]
            and totals["source_bytes"] + source["bytes"] <= MAX_BYTES
        )
        source["sha256"] = src["sha256"]
        frames = {key: unsigned(receipt["frames"][key]) for key in ("assigned", "unassigned")}
        counts = {key: unsigned(receipt["sessions"][key]) for key in _COUNTS}
        item.update(source=source, frames=frames, sessions=counts)
        for key, count in counts.items():
            rows.add("receipt", "sessions." + key, link, count=count, member_only=True)
        _visit(data, obj, item, files, latest, rows, scan)
        totals.update(packets=source["packets"], source_bytes=source["bytes"], **frames)
        for field in (
            "packet_record_bytes",
            "non_packet_record_bytes",
            "unknown_time",
            "packets_without_timestamp",
        ):
            totals[field] += item[field]
    require(digest(seals) == data["entry"]["receipts_sha256"])
    # Segment counters include all preceding segments of the same session.
    untimed = sum(unsigned(s["packets_without_timestamp"]) for s, _ in latest.values())
    require(untimed == totals["packets_without_timestamp"])
    packets, payload = _sessions(latest, rows)
    require(packets == totals["assigned"] and packets + totals["unassigned"] == totals["packets"])
    require(
        totals["packet_record_bytes"] + totals["non_packet_record_bytes"] == totals["source_bytes"]
    )
    for key, hasher in rows.link_hashes.items():
        rows.rows[key]["links_sha256"] = hasher.hexdigest()
    return dict(
        members=members,
        totals=dict(totals),
        payload_bytes=payload,
        pass_cost=scan.cost(),
        frame_times=rows.frame_times,
        bin_ns=rows.bin_ns,
        bins=len(rows.bins),
        scopes=len(rows.scopes),
        rows=list(rows.rows.values()),
        sessions={identity: s["scope"] for identity, (s, _) in latest.items()},
    )


def build(
    data,
    *,
    source_bytes=MAX_BYTES,
    bin_ns=1_000_000_000,
    max_bins=4096,
    max_scopes=4096,
    page=None,
    automatic=False,
    flag=None,
):
    """Derive a complete view or fail before publication. Dataset is snapshot-pinned."""
    for name, value in (
        ("source_bytes", source_bytes),
        ("bin_ns", bin_ns),
        ("bins", max_bins),
        ("scopes", max_scopes),
    ):
        if type(value) is not int or value < 0 or (name == "bin_ns" and not value):
            raise Problem("invalid_request", name, "check_request")
    scan = Pass(source_bytes)
    widths = [bin_ns, 60 * bin_ns, 3600 * bin_ns] if automatic else [bin_ns]
    try:
        for width in widths:
            if flag is not None:
                check_cancel(flag)
            try:
                return _build(data, scan, _Rows(width, max_bins, max_scopes, page))
            except Problem as exc:
                if (
                    width == widths[-1]
                    or exc.code != "quality_limit"
                    or exc.artifact not in ("bins", "quality_bytes")
                ):
                    raise
                if page:
                    page.links.clear()
                    page.target = None
    except Problem:
        raise
    except (KeyError, TypeError, ValueError, IndexError, AttributeError, struct.error) as exc:
        raise Problem("quality_reconciliation", "member", "restore_dependency") from exc
