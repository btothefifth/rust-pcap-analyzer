"""Observation graph over pinned ledgers and available verified session replays."""

from collections import Counter, defaultdict
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

from . import health, opening, semantic_search, snapshots, topology_index, transaction_rows, views
from .common import MAX_DOC, Problem, canonical, check_cancel, checked, digest
from .repository import file_hash

SCHEMA = "pcap-evidence.topology-export.v1"
DEFAULTS = dict(max_nodes=100, max_edges=100, page_size=50)
MAXIMUM = dict(max_nodes=500, max_edges=500, page_size=200)
MAX_SESSIONS = 65536
FILTERS = {"time_ns", "scope", "protocol", "capture_point", "vlan", "device"}
FIRST = "first_observed_sender"
UNKNOWN_COVERAGE = "not observed, coverage unknown"


def identity():
    sources = [Path(m) for m in (__file__, opening.__file__, topology_index.__file__)]
    return dict(schema_version=1, builder_sha256=digest({p.name: file_hash(p) for p in sources}))


def endpoint_id(point, scope, address):
    return digest(["observed_endpoint", point, scope, address])


def _bounded(sessions):
    if sessions > MAX_SESSIONS:
        raise Problem("view_limit", "sessions", "choose_period", limit=MAX_SESSIONS)


def _sessions(inputs, flag):
    for key, data in sorted(inputs.items()):
        for session, row in sorted(semantic_search.sessions(data).items()):
            if flag is not None:
                check_cancel(flag)
            yield key, data, session, row


def endpoints(inputs, flag=None):
    """Every observed address by endpoint, with the TCP ports it was the responder on."""
    found = {}
    for _, data, _, row in _sessions(inputs, flag):
        if len(found) > 2 * MAX_SESSIONS:
            raise Problem("view_limit", "endpoints", "reduce_input", limit=2 * MAX_SESSIONS)
        point = data["entry"]["capture_point"]
        for side in ("initiator", "responder"):
            address = row[side]["address"]
            key = endpoint_id(point, row["scope"], address)
            node = found.setdefault(
                key,
                dict(
                    endpoint=key,
                    address=address,
                    capture_point=point,
                    scope=row["scope"],
                    sessions=0,
                    services={},
                ),
            )
            node["sessions"] += 1
            port = row[side]["port"]
            if side == "responder" and row["transport"] == "tcp":
                node["services"][port] = None
    for node in found.values():
        node["services"] = list(node["services"])
    return found


def beside(sessions, names):
    """These sessions, and all others between the same addresses."""

    def pair(row):
        return frozenset(row[side]["address"] for side in ("initiator", "responder"))

    pairs = {pair(sessions[name]) for name in names}
    return {name: row for name, row in sessions.items() if pair(row) in pairs}


def _need(condition, field):
    if not condition:
        raise Problem("invalid_request", field, "check_request")


class Request:
    def __init__(self, pin, request):
        snapshots.require_snapshot(pin, request.get("snapshot"), "topology")
        _need(
            not request.keys()
            - FILTERS
            - DEFAULTS.keys()
            - {"snapshot", "edge", "link", "list_unknown", "offset"},
            "topology",
        )
        self.limits = {k: request.get(k, v) for k, v in DEFAULTS.items()}
        for key, value in self.limits.items():
            _need(type(value) is int and 1 <= value <= MAXIMUM[key], key)
        self.offset = request.get("offset", 0)
        _need(type(self.offset) is int and 0 <= self.offset <= MAX_SESSIONS, "offset")
        self.unknown = request.get("list_unknown", False)
        _need(type(self.unknown) is bool, "list_unknown")
        self.edge = self.link = self.expected = None
        filters = {k: request[k] for k in FILTERS & request.keys()}
        if "edge" in request:
            edge = request["edge"]
            _need(
                not self.unknown
                and isinstance(edge, dict)
                and edge.keys() == {"snapshot", "edge", "filters", "contributions_sha256"},
                "edge",
            )
            snapshots.require_snapshot(pin, edge["snapshot"], "edge")
            self.edge = checked(edge["edge"])
            self.expected = checked(edge["contributions_sha256"])
            embedded = edge["filters"]
            _need(isinstance(embedded, dict) and not embedded.keys() - FILTERS, "filters")
            _need(not filters or canonical(filters) == canonical(embedded), "filters")
            filters = embedded
        self.filters = deepcopy(dict(sorted(filters.items())))
        self.window = views.Filters(self.filters).window
        if "protocol" in self.filters:
            _need(
                self.filters["protocol"]
                in ("tcp", "udp", "sctp", "icmp", "icmpv6", "modbus", "undecided"),
                "protocol",
            )
        if "vlan" in self.filters:
            _need(type(self.filters["vlan"]) is int and 0 <= self.filters["vlan"] <= 4095, "vlan")
        for key in ("capture_point", "device"):
            if key in self.filters:
                _need(
                    isinstance(self.filters[key], str) and 0 < len(self.filters[key]) <= 4096, key
                )
        if "link" in request:
            link = request["link"]
            _need(
                self.edge
                and isinstance(link, dict)
                and link.keys() == {"snapshot", "input", "session"},
                "link",
            )
            snapshots.require_snapshot(pin, link["snapshot"], "link")
            self.link = link
        _need(self.unknown or self.edge or not self.offset, "offset")

    def in_scope(self, point, scope):
        f = self.filters
        return (
            f.get("capture_point", point) == point
            and f.get("scope", scope) == scope
            and ("vlan" not in f or scope["vlans"] == [f["vlan"]])
        )


def _uncertain(view, window):
    """An unlocated missing member can overlap any interval for this input."""
    scopes = set()
    if window and view:
        width = int(view.get("receipt", view)["bin_ns"])
        start, end = window
        for item in view["rows"]:
            at = item["bin_start_ns"]
            gap = item["reason"] == "chain_gap"
            if not gap and item["quantity"] != "extent_unknown":
                continue
            if at in (None, "unknown_time"):
                if not gap:
                    continue
            elif int(at) >= end or int(at) + width <= start:
                continue
            scope = item["packet_scope"]
            if scope is not None:
                scopes.add(digest(scope))
            elif gap:
                scopes.add(None)
    return scopes


def _services(row, pair, transactions):
    found = {}
    for side, node in zip(("initiator", "responder"), pair, strict=True):
        peer = row[side]
        units = {t["unit_id"] for t in transactions if t["server"] == peer}
        for unit in units or {None}:
            key = digest(["service_endpoint", node, row["transport"], peer["port"], unit])
            found[key] = (
                node,
                dict(id=key, transport=row["transport"], port=peer["port"], unit_id=unit),
            )
    return found


class Rows:
    """The page of the transaction rows of one session. A long one can have very many."""

    def __init__(self, query=None):
        self.session = query.link["session"] if query and query.link else None
        self.skip = query.offset if query else 0
        self.size = query.limits["page_size"] if query else 0
        self.page = []

    def take(self, rows):
        """Go on with the rows of the next replay. `rows` reads them."""
        wanted = self.size + 1 - len(self.page)
        if wanted > 0:
            found = rows()
            self.page += found[self.skip :][:wanted]
            self.skip = max(0, self.skip - len(found))

    def result(self):
        return self.page[: self.size], len(self.page) > self.size


class _Edge:
    def __init__(self, pin, key, entry, scope, pair, transport, protocol):
        a, b = sorted(pair)
        basis = "decoded" if protocol == "modbus" else "undecided"
        identifier = digest(["communication", entry, scope, a, b, transport, protocol, basis])
        self.row = dict(
            id=identifier,
            input=key,
            a=a,
            b=b,
            transport=transport,
            protocol=protocol,
            protocol_basis=basis,
            sessions=0,
            packets=dict(a_to_b=0, b_to_a=0),
            initiator=pair[0],
            initiator_basis="opening_syn",
            link=dict(snapshot=pin, edge=identifier),
        )
        self.contributions = sha256()
        self.services = {}
        self.assets = set()

    def add(self, sender, counts, basis, services, assets, session, analysis):
        # Ordered fixed-width digests detect membership changes after an
        # additional session is replayed, even when the ledger pin is unchanged.
        self.contributions.update(bytes.fromhex(digest([session, analysis, basis])))
        row = self.row
        row["sessions"] += 1
        i, r = int(counts["initiator"]), int(counts["responder"])
        if sender != row["a"]:
            i, r = r, i
        row["packets"]["a_to_b"] += i
        row["packets"]["b_to_a"] += r
        if sender != row["initiator"]:
            row.update(initiator=None, initiator_basis="unknown")
        elif basis == FIRST:
            row["initiator_basis"] = FIRST
        self.services.update(services)
        self.assets.update(assets)


class Graph:
    def __init__(self, snapshot, inputs, *, service=None, quality=None, annotations=None):
        self.snapshot = snapshot
        self.pin = digest(snapshot)
        self.inputs = inputs
        left = Counter(digest(entry) for entry in snapshot["inputs"])
        left.subtract(digest(data["entry"]) for data in inputs.values())
        if min(left.values()) < 0 or left.total() != len(health.missed(inputs)):
            raise Problem("snapshot_mismatch", "inputs", "reopen_under_snapshot")
        self.service = service
        self.quality = quality or {}
        # What the replays of a session say, by their keys. A long one has several.
        self.projections = defaultdict(dict)
        self.rows = Rows()
        annotations = annotations or {}
        self.labels = {
            label["endpoint"]: {k: v for k, v in label.items() if k != "endpoint"}
            for label in annotations.get("labels", [])
        }
        self.assets = {a["id"]: a for a in annotations.get("assets", [])}
        self.joins = defaultdict(list)
        for asset in self.assets.values():
            for node in asset["endpoints"]:
                self.joins[node].append(asset)

    def cache_projection(self, session, reading, rows):
        """Take what quality_replay read of a session, or of a part of a long one. A result is
        too large to keep that of every session."""
        known, key = self.projections[session], reading.job["key"]
        if key in known:
            return  # The view was too large and is read again without its details.
        source = reading.result and reading.result["export"]["sha256"]
        known[key] = reading.job, reading.findings, source
        if session == self.rows.session:
            self.rows.take(rows)

    def _projection(self, session, row):
        """The replay of a session, or how many parts of it were replayed, what identifies all
        that is known of it, the units that answered, who began it, and its protocol."""
        found = list(self.projections.get(session, {}).values())
        if not found or row["transport"] != "tcp":
            return None, 0, None, [], FIRST, "undecided"
        check_cancel(self.service.workspace.native.flag)
        units = [unit for _, findings, _ in found for unit in findings["units"]]
        decoded = any(findings["modbus"] for _, findings, _ in found)
        protocol = "modbus" if decoded else "undecided"
        (job, findings, source), *_ = found
        if "part" in job["inputs"]:
            # No single replay shows it. They can come in any order.
            known = digest(sorted(job["key"] for job, _, _ in found))
            return None, len(found), known, units, FIRST, protocol
        basis = "opening_syn" if self._opened(job, findings["opening"], source, row) else FIRST
        return job["key"], 0, job["key"], units, basis, protocol

    def _opened(self, job, kept, source, row):
        producer = self.snapshot["analysis"]["executables"][opening.PROGRAM]
        if kept and kept["producer_sha256"] == producer:
            return kept["shown"]
        if not source:
            return False
        packets = self.service.jobs.results / job["key"] / "export/session.pcapng"
        return opening.shown(self.service, packets, source, row, producer)

    def _assets(self, pair, first):
        if first is None:
            return set()
        return {
            a["id"]
            for node in pair
            for a in self.joins.get(node, ())
            if int(a["valid_from_ns"]) <= int(first) < int(a["valid_until_ns"])
        }

    def verify_producers(self):
        if self.service:
            binary = self.service.workspace.native.paths["pcap-history"]
            if (
                not binary.is_file()
                or file_hash(binary) != self.snapshot["analysis"]["executables"]["pcap-history"]
            ):
                raise Problem("pinned_executable_mismatch", "pcap-history", "register_executable")
            if (
                self.snapshot["projections"]["derived"].get("transaction")
                != transaction_rows.identity()
            ):
                raise Problem("projection_mismatch", "transaction", "refresh")

    def check_size(self, query):
        """Without a filter all sessions count. Do not read all about them to find too many."""
        if not query.filters:
            _bounded(sum(len(semantic_search.sessions(data)) for data in self.inputs.values()))

    def build(self, query, traversal=None):
        index = topology_index.Index()
        gaps = {key: _uncertain(view, query.window) for key, view in self.quality.items()}
        edges = {}
        nodes = index.nodes
        observed, absent = set(), set()
        total = 0
        flag = self.service and self.service.workspace.native.flag
        for key, data, session, row in _sessions(self.inputs, flag):
            if traversal:
                traversal.check()
            entry, scope = data["entry"], row["scope"]
            point = entry["capture_point"]
            if not query.in_scope(point, scope):
                continue
            first, last = row["first_timestamp_ns"], row["last_timestamp_ns"]
            unknown = first is None or last is None or int(row["packets_without_timestamp"]) != 0
            outside = (
                query.window
                and not unknown
                and (int(first) >= query.window[1] or int(last) < query.window[0])
            )
            if outside and not (None in gaps.get(key, ()) or digest(scope) in gaps.get(key, ())):
                continue
            analysis, parts, known, units, basis, protocol = self._projection(session, row)
            if query.filters.get("protocol") not in (None, protocol, row["transport"]):
                continue
            addresses = (row["initiator"]["address"], row["responder"]["address"])
            pair = tuple(endpoint_id(point, scope, addr) for addr in addresses)
            services = _services(row, pair, units)
            assets = self._assets(pair, None if unknown else first)
            device = query.filters.get("device")
            if device and device not in pair and device not in services and device not in assets:
                continue
            # One outside the period is only named, because of a missing file.
            total += not outside
            _bounded(total)
            link = dict(snapshot=self.pin, input=key, session=session)
            observation = topology_index.Observation(
                link,
                analysis,
                parts,
                pair[0],
                basis,
                None if unknown else first,
                None if unknown else last,
                row["packets"],
            )
            if unknown:
                index.unknown.append(observation)
                if query.window:
                    continue
            for node, addr in zip(pair, addresses, strict=True):
                nodes[node] = dict(
                    id=node,
                    kind="observed_endpoint",
                    address=addr,
                    capture_point=point,
                    scope=scope,
                    label=self.labels.get(node),
                )
            if len(nodes) > 2 * MAX_SESSIONS:
                raise Problem("view_limit", "endpoints", "reduce_input", limit=2 * MAX_SESSIONS)
            if outside:
                absent.update(pair)
                continue
            observed.update(pair)
            group = (key, *sorted(pair), row["transport"], protocol)
            if group not in edges:
                edges[group] = _Edge(self.pin, key, entry, scope, pair, row["transport"], protocol)
            edge = edges[group]
            edge.add(pair[0], row["packets"], basis, services, assets, session, known)
            index.add(edge, observation)
        index.absent = absent - observed
        index.seal(query.filters)
        return index

    def render(self, request):
        query = Request(self.pin, request)
        self.verify_producers()
        self.check_size(query)
        index = self.build(query)
        self.session_edges = index.session_edges
        return self.display(query, index)

    def display(self, query, index):
        page, next_offset = index.page(query, self.rows.result)
        rows, visible, overflow = self._visible(query, index.edges, index.nodes, index.absent)
        result = dict(
            schema=SCHEMA,
            snapshot=self.pin,
            filters=query.filters,
            **query.limits,
            nodes=visible,
            edges=rows,
            overflow=overflow,
            unknown_time=len(index.unknown),
            sessions=[] if query.link else page,
            rows=page if query.link else [],
            next_offset=next_offset,
        )
        if len(canonical(result)) > MAX_DOC:
            raise Problem("view_limit", "topology", "reduce_input")
        return result

    def _visible(self, query, edges, nodes, absent):
        picked = []
        wire, assets = set(), set()
        services = defaultdict(dict)
        limit = query.limits["max_nodes"]
        ordered = sorted(edges.values(), key=lambda edge: (-edge.row["sessions"], edge.row["id"]))
        for edge in ordered:
            row = edge.row
            required = {row["a"], row["b"]}
            if len(picked) == query.limits["max_edges"] or len(wire | required) > limit:
                break
            wire.update(required)
            picked.append(row)
            assets.update(edge.assets)
            for key, (node, service) in edge.services.items():
                services[node][key] = service
        joined = sorted(assets)[: limit - len(wire)]
        wire.update(sorted(absent)[: limit - len(wire) - len(joined)])
        visible = [
            dict(
                nodes[n],
                services=[services[n][k] for k in sorted(services[n])],
                coverage=UNKNOWN_COVERAGE if n in absent else "observed",
            )
            for n in sorted(wire)
        ]
        visible.extend(dict(self.assets[key], kind="asset_candidate") for key in joined)
        all_assets = {asset for edge in ordered for asset in edge.assets}
        overflow = dict(
            nodes=len(nodes) + len(all_assets) - len(visible),
            edges=len(ordered) - len(picked),
            sessions=sum(edge.row["sessions"] for edge in ordered[len(picked) :]),
        )
        return picked, visible, overflow
