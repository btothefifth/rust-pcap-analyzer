"""One in-memory, scope-filtered graph. The ordered observations own the evidence links."""

from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from time import monotonic_ns

from .common import MAX_DOC, Problem, canonical, check_cancel, checked, need

SCHEMA = "pcap-evidence.graph-query.v1"
DEFAULTS = dict(visited_edges=8192, expansions=512, time_ms=5000, results=100, nodes=4096)
MAXIMUM = dict(visited_edges=65536, expansions=4096, time_ms=60000, results=500, nodes=16384)


@dataclass(frozen=True, slots=True)
class Observation:
    link: dict
    analysis_key: str | None
    initiator: str
    initiator_basis: str
    first_ns: str | None
    last_ns: str | None
    counts: dict

    def detail(self):
        return dict(
            link=self.link,
            analysis_key=self.analysis_key,
            initiator=self.initiator,
            initiator_basis=self.initiator_basis,
        )


class Index:
    """Normalize point/scope on nodes and transport/protocol on edges."""

    def __init__(self):
        self.nodes = {}
        self.absent = set()
        self.unknown = []
        self.edges = {}
        self.members = defaultdict(list)
        self.incident = defaultdict(list)
        self.session_edges = {}

    def add(self, edge, observation):
        row = edge.row
        key = row["id"]
        if key not in self.edges:
            self.edges[key] = edge
            self.incident[row["a"]].append((row["b"], key))
            if row["b"] != row["a"]:
                self.incident[row["b"]].append((row["a"], key))
        self.members[key].append(observation)
        self.session_edges[observation.link["session"]] = row["link"]

    def seal(self, filters):
        signatures = sha256()
        for key, edge in self.edges.items():
            edge.row["link"].update(
                filters=filters, contributions_sha256=edge.contributions.hexdigest()
            )
            signatures.update(bytes.fromhex(key))
            signatures.update(edge.contributions.digest())
        for items in self.incident.values():
            items.sort()
        self.contributions = signatures.hexdigest()

    def page(self, query, projections):
        if query.edge:
            edge = self.edges.get(query.edge)
            if edge is None or edge.row["link"]["contributions_sha256"] != query.expected:
                raise Problem("projection_changed", "edge", "restart_query")
            items = self.members[query.edge]
        else:
            items = self.unknown if query.unknown else []
        end = query.offset + query.limits["page_size"]
        if query.link:
            selected = next((m for m in items if m.link == query.link), None)
            if selected is None:
                raise Problem("snapshot_mismatch", "link", "reopen_under_snapshot")
            items = projections[selected.analysis_key, True][1] if selected.analysis_key else []
            page = items[query.offset : end]
        else:
            page = [item.detail() for item in items[query.offset : end]]
        return page, end if end < len(items) else None


class Traversal:
    """Return the first simple two-edge witness per distinct endpoint or common neighbor."""

    def __init__(self, request, flag):
        need(request.get("schema") == SCHEMA, "schema")
        self.operation = request.get("operation")
        need(self.operation in ("common_neighbors", "two_hop"), "operation")
        allowed = {"schema", "operation", "start", "limits", "snapshot", "filters"}
        self.start = checked(request.get("start"))
        self.target = None
        if self.operation == "common_neighbors":
            allowed.add("target")
            self.target = checked(request.get("target"))
            need(self.target != self.start, "target")
        need(request.keys() <= allowed, "graph-query")
        limits = request.get("limits", {})
        need(isinstance(limits, dict) and limits.keys() <= DEFAULTS.keys(), "limits")
        self.limits = DEFAULTS | limits
        for name, value in self.limits.items():
            need(type(value) is int and 1 <= value <= MAXIMUM[name], name)
        self.deadline = monotonic_ns() + self.limits["time_ms"] * 1_000_000
        self.flag = flag
        self.used = dict(visited_edges=0, expansions=0, nodes=0)

    def check(self):
        check_cancel(self.flag)
        if monotonic_ns() >= self.deadline:
            raise Problem("view_limit", "time_ms", "reduce_input", limit=self.limits["time_ms"])

    def charge(self, name):
        self.check()
        if self.used[name] >= self.limits[name]:
            raise Problem("view_limit", name, "reduce_input", limit=self.limits[name])
        self.used[name] += 1

    def neighbors(self, index, node):
        self.charge("expansions")
        previous = None
        for other, edge in index.incident.get(node, ()):
            self.charge("visited_edges")
            if other != node and other != previous:
                yield other, edge
            previous = other

    def run(self, index, query, pin):
        # No path ordering is inferred from overlapping session ranges. Give
        # an actual dated boundary only if that boundary itself is in-window.
        def witness(key):
            observation = index.members[key][0]
            stamp = next(
                (
                    t
                    for t in (observation.first_ns, observation.last_ns)
                    if t is not None
                    and (not query.window or query.window[0] <= int(t) < query.window[1])
                ),
                None,
            )
            return dict(
                edge=index.edges[key].row["link"], **observation.detail(), timestamp_ns=stamp
            )

        found = set()
        rows = []
        for via, first in self.neighbors(index, self.start):
            if via == self.target:
                continue
            for end, second in self.neighbors(index, via):
                if end == self.start or (self.target and end != self.target):
                    continue
                match = via if self.target else end
                if match not in found:
                    self.charge("nodes")
                    found.add(match)
                    if len(rows) < self.limits["results"]:
                        rows.append(
                            dict(
                                node=match,
                                via=via,
                                end=end,
                                witnesses=[witness(first), witness(second)],
                                order="ambiguous",
                            )
                        )
        self.check()
        report = dict(
            schema=SCHEMA,
            snapshot=pin,
            filters=query.filters,
            operation=self.operation,
            start=self.start,
            target=self.target,
            limits=self.limits,
            used=self.used,
            rows=rows,
            overflow=len(found) - len(rows),
            unknown_time=len(index.unknown),
            contributions_sha256=index.contributions,
            verification="pinned_ledgers_and_available_replays",
        )
        if len(canonical(report)) > MAX_DOC:
            raise Problem("view_limit", "graph-query", "reduce_input")
        return report
