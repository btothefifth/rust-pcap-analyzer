"""Observation graph over pinned ledgers and available verified session replays."""

from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from . import job_key, semantic_search, snapshots, transaction_rows, views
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
    return dict(schema_version=1, builder_sha256=file_hash(Path(__file__)))


def endpoint_id(point, scope, address):
    return digest(["observed_endpoint", point, scope, address])


def _sessions(inputs):
    total = 0
    for key, data in sorted(inputs.items()):
        current = semantic_search.sessions(data)
        total += len(current)
        if total > MAX_SESSIONS:
            raise Problem("view_limit", "sessions", "reduce_input", limit=MAX_SESSIONS)
        for session, row in sorted(current.items()):
            yield key, data, session, row


def endpoint_ids(inputs):
    return {
        endpoint_id(data["entry"]["capture_point"], row["scope"], row[side]["address"])
        for _, data, _, row in _sessions(inputs)
        for side in ("initiator", "responder")
    }


def _need(condition, field):
    if not condition:
        raise Problem("invalid_request", field, "check_request")


class _Request:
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
        self.filters = dict(sorted(filters.items()))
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


def _opening(service, job, source_sha, row, producer):
    if row["tcp"]["midstream"] or row["tcp"]["late_syn_after_data"] or int(row["ambiguous_frames"]):
        return False
    key = (source_sha, producer)
    proof = service.opening_proofs.get(key)
    if proof is None:
        source = service.jobs.results / job["key"] / "export/session.pcapng"
        with TemporaryDirectory(dir=service.repo.path) as tmp:
            proof = service.workspace.native(
                "pcap-history", "opening", source, Path(tmp) / "history"
            )
        if proof["source_sha256"] != source_sha:
            raise Problem("identity_mismatch", "session.pcapng", "verify_job")
        if len(service.opening_proofs) >= 256:
            service.opening_proofs.pop(next(iter(service.opening_proofs)))
        service.opening_proofs[key] = proof
    return (
        proof["first_tcp"]
        == dict(row["initiator"], frame="1", observed_syn_generation_boundary=True)
        and proof["packets"] == proof["tcp_records"] == str(sum(map(int, row["packets"].values())))
        and proof["one_selected_generation"]
        and not proof["simultaneous_open_candidate"]
    )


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
        if sorted(digest(d["entry"]) for d in inputs.values()) != sorted(
            digest(e) for e in snapshot["inputs"]
        ):
            raise Problem("snapshot_mismatch", "inputs", "reopen_under_snapshot")
        self.service = service
        self.quality = quality or {}
        self.projections = {}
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

    def cache_projection(self, result, data, selected=None):
        detail = result["inputs"]["session"] == selected
        items = (
            transaction_rows.build(result, data)["rows"]
            if detail
            else transaction_rows.service_units(result, data)
        )
        decoded = any(
            b["protocol"] == "modbus"
            and any(f["name"] == "function" and f["status"] == "observed" for f in b["fields"])
            for b in result["bundles"]
        )
        self.projections[result["key"], detail] = (
            result["export"]["sha256"],
            items,
            "modbus" if decoded else "undecided",
        )

    def _projection(self, data, session, row, selected):
        if self.service and row["transport"] == "tcp":
            check_cancel(self.service.workspace.native.flag)
            job = job_key.envelope(self.snapshot, data, session)
            path = self.service.jobs.results / job["key"]
            key = (job["key"], session == selected)
            if key not in self.projections and (path.exists() or path.is_symlink()):
                self.cache_projection(self.service.read_result(job), data, selected)
            if key in self.projections:
                source, items, protocol = self.projections[key]
                opening = _opening(
                    self.service,
                    job,
                    source,
                    row,
                    self.snapshot["analysis"]["executables"]["pcap-history"],
                )
                return job["key"], items, ("opening_syn" if opening else FIRST), protocol
        return None, [], FIRST, "undecided"

    def _assets(self, pair, first):
        if first is None:
            return set()
        return {
            a["id"]
            for node in pair
            for a in self.joins.get(node, ())
            if int(a["valid_from_ns"]) <= int(first) < int(a["valid_until_ns"])
        }

    def render(self, request):
        query = _Request(self.pin, request)
        self.session_edges = {}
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
        gaps = {key: _uncertain(view, query.window) for key, view in self.quality.items()}
        edges = {}
        nodes = {}
        observed, absent = set(), set()
        selected = None
        requested_session = query.link["session"] if query.link else None
        details = []
        unknown_count = 0
        for key, data, session, row in _sessions(self.inputs):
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
            analysis, items, basis, protocol = self._projection(
                data, session, row, requested_session
            )
            if query.filters.get("protocol") not in (None, protocol, row["transport"]):
                continue
            addresses = (row["initiator"]["address"], row["responder"]["address"])
            pair = tuple(endpoint_id(point, scope, addr) for addr in addresses)
            services = _services(row, pair, items)
            assets = self._assets(pair, None if unknown else first)
            device = query.filters.get("device")
            if device and device not in pair and device not in services and device not in assets:
                continue
            link = dict(snapshot=self.pin, input=key, session=session)
            if unknown:
                unknown_count += 1
                if query.unknown:
                    details.append(
                        dict(
                            link=link,
                            analysis_key=analysis,
                            initiator=pair[0],
                            initiator_basis=basis,
                        )
                    )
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
            if outside:
                absent.update(pair)
                continue
            observed.update(pair)
            group = (key, *sorted(pair), row["transport"], protocol)
            if group not in edges:
                edges[group] = _Edge(self.pin, key, entry, scope, pair, row["transport"], protocol)
            edge = edges[group]
            edge.add(pair[0], row["packets"], basis, services, assets, session, analysis)
            self.session_edges[session] = edge.row["link"]
            if query.edge == edge.row["id"]:
                if query.link is None:
                    details.append(
                        dict(
                            link=link,
                            analysis_key=analysis,
                            initiator=pair[0],
                            initiator_basis=basis,
                        )
                    )
                elif link == query.link:
                    selected = items
        for edge in edges.values():
            member_digest = edge.contributions.hexdigest()
            edge.row["link"].update(filters=query.filters, contributions_sha256=member_digest)
            if edge.row["id"] == query.edge and member_digest != query.expected:
                raise Problem("projection_changed", "edge", "restart_query")
        if query.link:
            if selected is None:
                raise Problem("snapshot_mismatch", "link", "reopen_under_snapshot")
            details = selected
        elif query.edge and not details:
            raise Problem("snapshot_mismatch", "edge", "reopen_under_snapshot")
        rows, visible, overflow = self._visible(query, edges, nodes, absent - observed)
        end = query.offset + query.limits["page_size"]
        page = details[query.offset : end]
        result = dict(
            schema=SCHEMA,
            snapshot=self.pin,
            filters=query.filters,
            **query.limits,
            nodes=visible,
            edges=rows,
            overflow=overflow,
            unknown_time=unknown_count,
            sessions=[] if query.link else page,
            rows=page if query.link else [],
            next_offset=end if end < len(details) else None,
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
