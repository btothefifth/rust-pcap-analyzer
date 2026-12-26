"""Reconcile one committed dataset and aggregate the independent header pass."""

import hashlib
import struct
from collections import Counter
from copy import copy
from io import BytesIO

from tools.evidence.common import unsigned

from .common import (
    HEX,
    MAX_DOC,
    MAX_MEMBERS,
    MAX_SOURCE,
    Problem,
    canonical,
    check_cancel,
    confined,
    digest,
    parse,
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


PREVIEW = 4
# For the coverage of some sessions of a dataset that is too large for a view.
MAX_BINS = 4096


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
        self.bins = {}
        self.scopes = set()
        self.scope_ids = {}
        self.link_hashes = {}
        self.remaining = MAX_DOC

    def branch(self):
        """A copy that takes rows with keys of their own and leaves this one as it is."""
        other = copy(self)
        other.rows, other.scopes = dict(self.rows), set(self.scopes)
        return other

    def listed(self):
        """The rows as they are now. The next member can still add links to these."""
        for key, item in self.rows.items():
            item = dict(item, links=list(item["links"]))
            if hasher := self.link_hashes.get(key):
                item.update(link_count=item["count"], links_sha256=hasher.hexdigest())
            yield item

    def time(self, at):
        if at is None or at.denominator != 1:
            return "unknown_time"
        start = at.numerator // self.bin_ns * self.bin_ns
        if start not in self.bins:
            if len(self.bins) >= self.max_bins:
                limit("bins", self.max_bins)
            self.bins[start] = str(start)
        return self.bins[start]

    def _preview(self, key, current, link, encoded):
        index = current["count"]
        page = self.page
        if page and page.target is current and page.offset <= index < page.offset + page.size:
            page.links.append(link)
        if index < PREVIEW:
            return True
        if key not in self.link_hashes:
            hasher = self.link_hashes[key] = hashlib.sha256()
            for previous in current["links"]:
                hasher.update(canonical(previous))
            self.remaining -= 128
        self.link_hashes[key].update(encoded)
        return False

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
            if metric not in ("time", "disposition") or self._preview(key, current, link, encoded):
                self.remaining -= cost
                current["links"].append(link)
            if self.remaining < 0:
                limit("quality_bytes", MAX_DOC)
            current["count"] += count


class _Focused(_Rows):
    """Only the rows of some sessions, and those of whole files."""

    def __init__(self, sessions, bin_ns, max_bins):
        # Each session, its packet scope, each file and the capture point.
        super().__init__(bin_ns, max_bins, 2 * len(sessions) + MAX_MEMBERS + 1)
        self.sessions = sessions

    def add(self, metric, reason, link, scope=None, **options):
        session = link.get("session")
        if session in self.sessions if session else metric == "boundary":
            super().add(metric, reason, link, scope, **options)


def _bytes(data, run, name, expected=None):
    relative = run + "/" + name
    path = confined(data["directory"], relative)
    with path.open("rb") as stream:
        # The index of a capture of empty packets is larger than the capture.
        raw = stream.read(2 * MAX_SOURCE + 1)
    require(len(raw) <= 2 * MAX_SOURCE)
    sha = hashlib.sha256(raw).hexdigest()
    require(sha == data["dependencies"][relative] and (expected is None or expected == sha))
    return raw, sha


def _lines(raw, schema):
    for line in BytesIO(raw):
        require(line.endswith(b"\n"))
        item = parse(line, MAX_DOC)
        require(item["schema"] == "pcap-evidence." + schema + ".v1")
        yield item


def _artifacts(data, obj):
    n = obj["member"]
    run = data["runs"][str(n)]
    if n:
        binding, sha = _bytes(data, run, "member.json")
        context = parse(binding, MAX_DOC)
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
    receipt = parse(raw, MAX_DOC)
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


class Fold:
    """The pass over the members so far. The next member of the chain continues it."""

    def __init__(self, scan, rows):
        self.scan = scan
        self.rows = rows
        self.read = []
        self.members = []
        self.latest = {}
        self.seals = []
        self.totals = Counter(
            packets=0,
            assigned=0,
            unassigned=0,
            source_bytes=0,
            packet_record_bytes=0,
            non_packet_record_bytes=0,
            unknown_time=0,
            packets_without_timestamp=0,
        )

    def precedes(self, data):
        """Whether these members are the first ones of this dataset."""
        return self.read == _identities(data)[: len(self.read)]

    def extend(self, data):
        objects = data["objects"]
        is_chain = data["entry"]["header_sha256"] is not None
        require(0 < len(objects) <= MAX_MEMBERS and (is_chain or len(objects) == 1))
        if sum(obj["bytes"] for obj in objects if obj["status"] == "committed") > MAX_SOURCE:
            limit("source_bytes", MAX_SOURCE)
        done = len(self.members)
        for n, obj in enumerate(objects[done:], done + int(is_chain)):
            require(n == obj["member"] and obj["status"] in ("committed", "gap"))
            self._member(data, n, obj)
        self.read = _identities(data)

    def _member(self, data, n, obj, packets=True):
        """Read a file, or only its index, which says how sessions begin and end there."""
        rows, latest = self.rows, self.latest
        sha, receipt, files = _artifacts(data, obj)
        self.seals.append(dict(member=n, status=obj["status"], receipt_sha256=sha))
        item = dict(member=n, status=obj["status"], receipt_sha256=sha)
        self.members.append(item)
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
            return
        if n > 1 and self.members[-2]["status"] == "committed":
            rows.add("boundary", "member_boundary", link, kind="informational")
        src = receipt["source"]
        source = {key: unsigned(src[key]) for key in ("bytes", "packets", "records")}
        require(source["bytes"] == obj["bytes"])
        source["sha256"] = src["sha256"]
        frames = {key: unsigned(receipt["frames"][key]) for key in ("assigned", "unassigned")}
        counts = {key: unsigned(receipt["sessions"][key]) for key in _COUNTS}
        item.update(source=source, frames=frames, sessions=counts)
        for key, count in counts.items():
            rows.add("receipt", "sessions." + key, link, count=count, member_only=True)
        if not packets:
            _partition(files, n, item, latest, rows)
            return
        _visit(data, obj, item, files, latest, rows, self.scan)
        self.totals.update(packets=source["packets"], source_bytes=source["bytes"], **frames)
        for field in (
            "packet_record_bytes",
            "non_packet_record_bytes",
            "unknown_time",
            "packets_without_timestamp",
        ):
            self.totals[field] += item[field]

    def view(self, data):
        """What the members so far amount to. How each session ends may change with the next."""
        latest, totals, rows = self.latest, self.totals, self.rows.branch()
        require(digest(self.seals) == data["entry"]["receipts_sha256"])
        # Segment counters include all preceding segments of the same session.
        untimed = sum(unsigned(s["packets_without_timestamp"]) for s, _ in latest.values())
        require(untimed == totals["packets_without_timestamp"])
        packets, payload = _sessions(latest, rows)
        assigned = totals["assigned"]
        require(packets == assigned and packets + totals["unassigned"] == totals["packets"])
        records = totals["packet_record_bytes"] + totals["non_packet_record_bytes"]
        require(records == totals["source_bytes"])
        return dict(
            members=[dict(item) for item in self.members],
            totals=dict(totals),
            payload_bytes=payload,
            pass_cost=self.scan.cost(),
            frame_times=dict(rows.frame_times),
            bin_ns=rows.bin_ns,
            bins=len(rows.bins),
            scopes=len(rows.scopes),
            rows=list(rows.listed()),
            sessions={identity: s["scope"] for identity, (s, _) in latest.items()},
        )


def _ends(data, sessions):
    """The files with the first packet, the last one and the end of each session."""
    result, quiet = set(), set()
    for identity, row in sessions.items():
        result.update((row.get("birth_member"), row.get("member")))
        if not unsigned(row["frames"]["count"]):
            quiet.add(identity)
    for obj in reversed(data["objects"]):
        if not quiet:
            break
        if obj["status"] != "committed":
            continue
        _, _, files = _artifacts(data, obj)
        for s in _lines(files["sessions.ndjson"], "session-segment"):
            if s["identity"] in quiet and unsigned(s["frames"]["count"]):
                quiet.remove(s["identity"])
                result.add(obj["member"])
    return result


def _focus(data, sessions, members, fold):
    """Read only some files. The others count as they are listed."""
    rows = fold.rows
    ends = _ends(data, sessions)
    for obj in data["objects"]:
        n, status = obj["member"], obj["status"]
        if status == "committed" and (n in members or n in ends):
            fold._member(data, n, obj, packets=n in members)
            continue
        fold.members.append(dict(member=n, status=status))
        link = dict(member=n)
        if status == "gap":
            rows.add("boundary", "chain_gap", link, kind=_BOUNDARY, quantity="extent_unknown")
        elif n > 1 and fold.members[-2]["status"] == "committed":
            rows.add("boundary", "member_boundary", link, kind="informational")
    _sessions({identity: fold.latest[identity] for identity in sessions}, rows)
    return dict(
        frame_times=rows.frame_times,
        bin_ns=rows.bin_ns,
        rows=list(rows.listed()),
        sessions={identity: row["scope"] for identity, row in sessions.items()},
    )


def focus(data, sessions, members, flag=None):
    """What the packets of the files `members` show of `sessions`, how these begin and end, and
    which files are missing. For a dataset with more sessions or bytes than a view can have.
    `sessions` has the last row of each one."""
    size = sum(obj["bytes"] for obj in data["objects"] if obj["member"] in members)
    if size > MAX_SOURCE:
        limit("source_bytes", MAX_SOURCE)
    scan = Pass(MAX_SOURCE)
    for seconds in (1, 60, 3600):
        if flag is not None:
            check_cancel(flag)
        fold = Fold(scan, _Focused(sessions, seconds * 1_000_000_000, MAX_BINS))
        try:
            return _focus(data, sessions, members, fold)
        except Problem as exc:
            wider = exc.code == "quality_limit" and exc.artifact in ("bins", "quality_bytes")
            if seconds == 3600 or not wider:
                raise
        except (KeyError, TypeError, ValueError, IndexError, AttributeError, struct.error) as exc:
            raise Problem("quality_reconciliation", "member", "restore_dependency") from exc
    raise AssertionError


def _identities(data):
    """What the pass reads of each member. The receipt pins the index files."""
    result = []
    for obj in data["objects"]:
        n = obj["member"]
        receipt = data["runs"][str(n)] + ("/member.json" if n else "/receipt.json")
        result.append(digest([obj, receipt, data["dependencies"][receipt]]))
    return result


def build(
    data,
    *,
    source_bytes=MAX_SOURCE,
    bin_ns=1_000_000_000,
    max_bins=4096,
    max_scopes=4096,
    page=None,
    automatic=False,
    flag=None,
):
    """Derive a complete view or fail before publication. Dataset is snapshot-pinned."""
    options = dict(source_bytes=source_bytes, bin_ns=bin_ns, max_bins=max_bins)
    options.update(max_scopes=max_scopes, page=page, automatic=automatic, flag=flag)
    return extend(data, None, **options)[0]


def extend(data, fold, *, source_bytes, bin_ns, max_bins, max_scopes, page, automatic, flag):
    """Derive the view from a fold of the first members, which must have the same options and
    is used up. The result is the same as without it. Return the view and a fold for the next
    member, or None instead of it where the next view has to start again."""
    for name, value in (
        ("source_bytes", source_bytes),
        ("bin_ns", bin_ns),
        ("bins", max_bins),
        ("scopes", max_scopes),
    ):
        if type(value) is not int or value < 0 or (name == "bin_ns" and not value):
            raise Problem("invalid_request", name, "check_request")
    scan = fold.scan if fold else Pass(source_bytes)
    widths = [bin_ns, 60 * bin_ns, 3600 * bin_ns] if automatic else [bin_ns]
    if fold:
        widths = widths[widths.index(fold.rows.bin_ns) :]
    repeatable = True
    try:
        for width in widths:
            if flag is not None:
                check_cancel(flag)
            fold = fold or Fold(scan, _Rows(width, max_bins, max_scopes, page))
            read = False
            try:
                fold.extend(data)
                read = True
                return fold.view(data), fold if repeatable else None
            except Problem as exc:
                if (
                    width == widths[-1]
                    or exc.code != "quality_limit"
                    or exc.artifact not in ("bins", "quality_bytes")
                ):
                    raise
                if read:
                    # The end of the sessions took too much room. With the next member it may fit.
                    repeatable = False
                if page:
                    page.links.clear()
                    page.target = None
            fold = None
    except Problem:
        raise
    except (KeyError, TypeError, ValueError, IndexError, AttributeError, struct.error) as exc:
        raise Problem("quality_reconciliation", "member", "restore_dependency") from exc
