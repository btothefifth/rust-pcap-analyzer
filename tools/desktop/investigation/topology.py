"""Snapshot-bound observed endpoints and immutable operator assertions."""

import json
import re
from ipaddress import ip_address
from time import perf_counter_ns

from . import health, quality, replay, topology_graph, topology_index, transaction_rows
from .common import MAX_DOC, Problem, canonical, checked, digest, read, seal

SCHEMA = "pcap-evidence.asset-annotations.v1"
EXCERPT = "pcap-evidence.annotation-excerpt.v1"
# An export that has to name what it lacks. See `health.told`.
LACKING = "pcap-evidence.topology-export.v2"
KINDS = ("labels", "assets")
LISTED = 500
OPERATIONS = {
    "graph-query",
    "topology",
    "annotate",
    "select-annotations",
    "annotations",
    "endpoints",
}


def _need(ok, field):
    if not ok:
        raise Problem("invalid_annotations", field, "check_request")


def _revision(value):
    _need(
        isinstance(value, str)
        and re.fullmatch(r"0|[1-9][0-9]{0,19}", value)
        and int(value) < 2**64,
        "revision",
    )
    return value


def _text(value):
    _need(
        isinstance(value, str)
        and 0 < len(value) <= 200
        and value.isprintable()
        and value == value.strip(),
        "name",
    )


def _time(value):
    _need(
        isinstance(value, str)
        and re.fullmatch(r"0|-?[1-9][0-9]{0,38}", value)
        and -(2**127) <= int(value) < 2**127,
        "validity",
    )
    return int(value)


def validate(doc, available=None):
    _need(
        isinstance(doc, dict)
        and doc.keys() == {"schema", "revision", "labels", "assets"}
        and doc["schema"] == SCHEMA,
        "document",
    )
    revision = _revision(doc["revision"])
    _need(revision != "0", "revision")
    for kind in ("labels", "assets"):
        seen = set()
        items = doc[kind]
        _need(isinstance(items, list) and len(items) <= 2048, kind)
        for item in items:
            specific = (
                {"endpoint"}
                if kind == "labels"
                else {"id", "endpoints", "valid_from_ns", "valid_until_ns"}
            )
            _need(
                isinstance(item, dict) and item.keys() == specific | {"name", "roles", "aliases"},
                kind,
            )
            _text(item["name"])
            for k in ("roles", "aliases"):
                _need(isinstance(item[k], list) and len(item[k]) <= 32, k)
                for word in item[k]:
                    _text(word)
                _need(len(set(item[k])) == len(item[k]), k)
            uid = checked(item["endpoint"] if kind == "labels" else item["id"])
            _need(uid not in seen, "duplicate")
            seen.add(uid)
            if kind == "labels":
                refs = [uid]
            else:
                refs = item["endpoints"]
                _need(isinstance(refs, list) and 1 <= len(refs) <= 128, "endpoints")
                _need(_time(item["valid_from_ns"]) < _time(item["valid_until_ns"]), "validity")
                _need(available is None or uid not in available, "asset_id")
            for endpoint in refs:
                checked(endpoint)
                _need(available is None or endpoint in available, "endpoint")
            _need(len(set(refs)) == len(refs), "duplicate_endpoint")
    _need(len(canonical(doc)) <= 1 << 20, "document_size")
    return doc


def revision_path(repo, revision):
    return repo.path / "annotations" / (_revision(revision) + ".json")


def revised(repo, revision):
    """The names of one revision."""
    if revision == "0":
        return None
    path = revision_path(repo, revision)
    if not path.is_file():
        raise Problem("snapshot_dependency_missing", "annotation_revision", "restore_dependency")
    doc = validate(read(path, 1 << 20))
    if doc["revision"] != revision or digest(doc) != read(path.with_suffix(".sha256"))["sha256"]:
        raise Problem("identity_mismatch", "annotation_revision", "restore_dependency")
    return doc


def _binding(sha):
    return dict(schema_version=1, builder_sha256=digest(["asset-annotations.v1", sha]))


def binding(doc):
    return _binding(digest(doc))


class Concerned:
    """Which names belong to the devices of one replay, at the time of its packets."""

    def __init__(self, export, replayed, point):
        analysis = replayed["analysis"]
        scopes = transaction_rows.flow_scopes(dict(export=export, replay=replayed))
        ends = [
            (scopes[flow["id"]], flow[side]["address"])
            for flow in analysis["flows"]
            for side in ("endpoint_a", "endpoint_b")
        ]
        self.addresses = {address for _, address in ends}
        self.endpoints = {topology_graph.endpoint_id(point, *end) for end in ends}
        times = [p["metadata"]["timestamp"]["unix_ns"] for p in analysis["packets"]]
        # A packet without a time can be of any time.
        known = times and None not in times
        self.window = [edge(map(int, times)) for edge in (min, max)] if known else None

    def __call__(self, item):
        if "endpoint" in item:
            return item["endpoint"] in self.endpoints
        return not self.endpoints.isdisjoint(item["endpoints"]) and (
            self.window is None
            or int(item["valid_from_ns"]) <= self.window[1]
            and self.window[0] < int(item["valid_until_ns"])
        )


def excerpt(doc, wanted):
    """Some names of a revision, with its digest and how many others it has. Who gets them can
    check which revision it was, but not that these names are in it."""
    chosen = {kind: [item for item in doc[kind] if wanted(item)] for kind in KINDS}
    return dict(
        schema=EXCERPT,
        revision=doc["revision"],
        revision_sha256=digest(doc),
        **chosen,
        left_out={kind: len(doc[kind]) - len(chosen[kind]) for kind in KINDS},
    )


def bound(doc, concerned):
    """The revision and the binding that a document in a case has: all of it, or an excerpt."""
    if doc.get("schema") != EXCERPT:
        return doc["revision"], binding(validate(doc))
    _need(
        doc.keys() == {"schema", "revision", "revision_sha256", "left_out", *KINDS}
        and doc["left_out"].keys() == set(KINDS)
        and all(type(n) is int and 0 <= n <= 2048 for n in doc["left_out"].values()),
        "document",
    )
    kept = {kind: doc[kind] for kind in KINDS}
    validate(dict(schema=SCHEMA, revision=doc["revision"], **kept))
    _need(all(map(concerned, doc["labels"] + doc["assets"])), "endpoint")
    return doc["revision"], _binding(checked(doc["revision_sha256"]))


def load(repo, snapshot):
    doc = revised(repo, snapshot["analysis"]["annotation_revision"])
    if doc is not None and snapshot["projections"]["derived"].get("annotations") != binding(doc):
        raise Problem("identity_mismatch", "annotation_revision", "restore_dependency")
    return doc


def _publish(repo, manifest, pin, snapshot, doc):
    # Only the current input generation may become the new workspace default.
    if manifest["current_snapshot"] != pin:
        raise Problem("snapshot_mismatch", "annotation_revision", "refresh")
    snapshot["analysis"]["annotation_revision"] = doc["revision"] if doc else "0"
    specs = snapshot["projections"]["derived"]
    if doc:
        specs["annotations"] = binding(doc)
    else:
        specs.pop("annotations", None)
    key = repo.publish_snapshot(manifest, snapshot, manifest["snapshots"][pin])
    return dict(snapshot=key, **snapshot)


def graph(workspace, snapshot, inputs, request, *, traversal=None):
    started = perf_counter_ns()
    if snapshot["projections"]["derived"].get("topology") != topology_graph.identity():
        raise Problem("projection_mismatch", "topology", "refresh")
    annotations = load(workspace.repo, snapshot)
    if workspace.replays is None:
        workspace.replays = replay.Replay(workspace)
    graph = topology_graph.Graph(
        snapshot, inputs, service=workspace.replays, annotations=annotations
    )
    if traversal:
        filters = request.get("filters", {})
        if not isinstance(filters, dict) or filters.keys() - topology_graph.FILTERS:
            raise Problem("invalid_request", "filters", "check_request")
        request = dict(filters, snapshot=request["snapshot"])
    query = topology_graph.Request(graph.pin, request)
    graph.verify_producers()
    graph.check_size(query)
    graph.rows = topology_graph.Rows(query)
    verified = perf_counter_ns()

    def cache_projection(session, reading, rows):
        if traversal:
            traversal.check()
        graph.cache_projection(session, reading, rows)

    for key, data in inputs.items():
        if traversal:
            traversal.check()
        try:
            view = quality.build(workspace, snapshot, data, on_replay=cache_projection)
        except Problem as error:
            view = quality.unavailable(workspace, snapshot, data, error, cache_projection)
        graph.quality[key] = view
    metadata = dict(
        annotation_revision=snapshot["analysis"]["annotation_revision"],
        annotation_sha256=digest(annotations) if annotations else None,
        projection=topology_graph.identity(),
        quality={k: None if "limit" in v else digest(v) for k, v in graph.quality.items()},
    )
    # Quality includes every verified replay manifest, even if that replay
    # yields no transaction. Never bypass source or producer checks on a hit.
    signature = digest(
        [
            graph.pin,
            metadata,
            [digest(v) for v in graph.quality.values()],
            query.filters,
            {k: data["dependencies"] for k, data in inputs.items()},
        ]
    )
    prepared = perf_counter_ns()
    cached = getattr(workspace, "_graph_view", None)
    hit = cached is not None and cached[0] == signature
    if hit:
        index = cached[1]
    else:
        workspace._graph_view = cached = None
        index = graph.build(query, traversal)
        workspace._graph_view = (signature, index)
    built = perf_counter_ns()
    if traversal:
        report = traversal.run(index, query, graph.pin)
        report["coverage"] = {
            key: dict(
                chain_gap=any(row["reason"] == "chain_gap" for row in view["rows"]),
                unknown_extent=any(row["quantity"] == "extent_unknown" for row in view["rows"]),
                not_replayed=view["replay"]["not_replayed"],
            )
            for key, view in graph.quality.items()
        }
    else:
        report = graph.display(query, index)
    report.update(metadata)
    raw = canonical(report)
    if len(raw) > MAX_DOC:
        raise Problem("view_limit", "topology", "reduce_input")
    # Separate returned mutable objects from this workspace's private view.
    result = json.loads(raw)
    if traversal:
        traversal.check()
    workspace.graph_metrics = dict(
        validation_ns=verified - started,
        quality_and_replay_ns=prepared - verified,
        grouping_ns=built - prepared,
        rendering_ns=perf_counter_ns() - built,
        reused=hit,
    )
    return result


def _known(doc, inputs):
    """Check that the devices of these names are in the captures."""
    try:
        validate(doc, topology_graph.endpoints(inputs))
    except Problem as problem:
        if problem.artifact != "endpoint":
            raise
        raise health.otherwise(inputs, problem) from None


def operate(workspace, op, request):
    traversal = (
        topology_index.Traversal(request, workspace.native.flag) if op == "graph-query" else None
    )
    repo = workspace.repo
    manifest = repo.load()
    pin = checked(request["snapshot"])
    snapshot, inputs = repo.open_snapshot(manifest, pin, partial=True)
    if traversal:
        traversal.check()
    if op in ("topology", "graph-query"):
        report = graph(workspace, snapshot, inputs, request, traversal=traversal)
        schema = LACKING if op == "topology" else None
        return health.told(report, inputs, schema=schema)
    if op == "annotations":
        return dict(snapshot=pin, annotations=load(repo, snapshot))
    if op == "endpoints":
        rows = topology_graph.endpoints(inputs, workspace.native.flag).values()
        if "address" in request:
            rows = [r for r in rows if r["address"] == str(ip_address(request["address"]))]
        doc = load(repo, snapshot)
        named = {
            endpoint
            for item in (doc["labels"] + doc["assets"] if doc else ())
            for endpoint in item.get("endpoints", [item.get("endpoint")])
        }

        def order(row):
            """Every named endpoint is listed, then those which others contacted over TCP."""
            return (
                row["endpoint"] not in named,
                not row["services"],
                -row["sessions"],
                row["address"],
            )

        rows = sorted(rows, key=order)
        shown = rows[: max(LISTED, len(named))]
        found = dict(snapshot=pin, total=len(rows), endpoints=shown, annotations=doc)
        return health.told(found, inputs)
    if pin != manifest["current_snapshot"]:
        raise Problem("snapshot_mismatch", "annotation_revision", "refresh")
    if op == "annotate":
        _need(request.keys() == {"snapshot", "labels", "assets"}, "request")
        folder = repo.path / "annotations"
        folder.mkdir(exist_ok=True)
        revision = str(
            1 + max((int(_revision(p.stem)) for p in folder.glob("*.sha256")), default=0)
        )
        doc = dict(
            schema=SCHEMA, revision=revision, labels=request["labels"], assets=request["assets"]
        )
        _known(doc, inputs)
        path = revision_path(repo, revision)
        seal(path.with_suffix(".sha256"), dict(sha256=digest(doc)))
        seal(path, doc)
    else:
        _need(request.keys() == {"snapshot", "revision"}, "request")
        revision = _revision(request["revision"])
        doc = revised(repo, revision)
        if doc:
            _known(doc, inputs)
    return _publish(repo, manifest, pin, snapshot, doc)
