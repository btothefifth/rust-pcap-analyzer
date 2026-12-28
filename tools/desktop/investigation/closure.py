"""Derive case dependencies from the producer documents and verified member inventory."""

from __future__ import annotations

from copy import deepcopy
from graphlib import CycleError, TopologicalSorter

from .common import Problem, canonical, checked, digest

OFFLINE = "reproducible_offline"
SOURCES = "reproducible_with_sources"
SLICE = "selected_records"
EXTENSIONS = {"coverage", "annotations", "correlation", "baseline"}
# The fields by which a response belongs to its request.
_KEYS = dict(
    modbus={"transaction_id", "unit_id", "function"},
    dnp3={"source", "destination", "sequence", "unsolicited_namespace", "function"},
    iec104={"common_address", "type_id", "originator", "ioa", "cause", "test", "u_function"},
)


def _unsupported(categories):
    raise Problem(
        "closure_claim_unsupported",
        "finding",
        "restore_dependency",
        categories=sorted(categories),
    )


def _coordinate(row):
    return row["member"], str(row["frame"])


class _References:
    """Follow the input graph, including copies of overlapping observations."""

    def __init__(self, bundle, citations):
        rows = bundle["references"]
        self.refs = {r["sha256"]: r for r in rows}
        if (
            not 1 <= len(rows) <= 4096
            or len(self.refs) != len(rows)
            or sum(len(r.get("inputs", ())) for r in rows) > 16384
        ):
            _unsupported({"cited_records"})
        edges = {key: row.get("inputs", ()) for key, row in self.refs.items()}
        depth = {}
        try:
            for key in TopologicalSorter(edges).static_order():
                if key not in edges:
                    _unsupported({"cited_records"})
                depth[key] = 1 + max((depth[i] for i in edges[key]), default=-1)
                if depth[key] > 32:
                    _unsupported({"cited_records"})
        except CycleError:
            _unsupported({"cited_records"})
        if citations is None:
            citations = [f["reference"] for f in bundle["fields"]] or [
                w for r in bundle["observations"] for w in r["witnesses"]
            ]
        if not isinstance(citations, (list, tuple, set)) or not 1 <= len(citations) <= len(rows):
            _unsupported({"cited_records"})
        self.citations = sorted(set(checked(c) for c in citations))
        self.cited = self.records(self.citations, "cited_records")
        if not self.cited:
            _unsupported({"cited_records"})

    def check_origins(self, origins, broken):
        for span in self.refs.values():
            if span["type"] != "span":
                continue
            origin = origins.get(_coordinate(span))
            if origin is None:
                broken.add("session_records")
                continue
            for field in (
                "object",
                "source_sha256",
                "record_offset",
                "record_sha256",
                "data_offset",
            ):
                if (
                    field not in span
                    or field not in origin
                    or canonical(span[field]) != canonical(origin[field])
                ):
                    _unsupported({"cited_records"})

    def records(self, roots, category):
        todo = list(roots)
        visited = set()
        result = set()
        while todo:
            key = todo.pop()
            if key in visited:
                continue
            visited.add(key)
            row = self.refs.get(key)
            if row is None:
                _unsupported({category})
            if row["type"] == "span":
                result.add(_coordinate(row))
            elif row["type"] == "derived":
                todo.extend(row["inputs"])
            else:
                _unsupported({category})
        return result


def cited_records(bundle, citations=None):
    """The original (member, decimal frame) pairs required for a record slice."""
    return _References(bundle, citations).cited


def _parameters(ref):
    return {p["name"]: p["value"] for p in ref["parameters"]}


def _pairing(bundle, graph):
    verdict = bundle["pairing"]
    ref = graph.refs[verdict["reference"]]
    params = _parameters(ref)
    units = {
        role: [f["reference"] for f in bundle["fields"] if f["role"] == role]
        for role in ("request", "response", "unknown")
    }
    starts = {
        f["reference"]
        for f in bundle["fields"]
        if f["role"] == "request"
        and f["name"] in ("starting_address_zero_based", "read_start_zero_based")
    }
    # Preserve the wire values of the key components on both sides. The
    # verdict itself always comes from the correlator.
    names = _KEYS[bundle["protocol"]]
    keys, mapping = [], []
    for field in bundle["fields"]:
        role, key = field["role"], field["reference"]
        if field["name"] in names:
            direction = _parameters(graph.refs[key])["direction"]
            keys.append(
                dict(
                    role=role,
                    direction=direction,
                    name=field["name"],
                    value=field["value"],
                    reference=key,
                )
            )
        if (
            role == "response"
            and field["name"] == "register_u16"
            and verdict["status"] == "paired"
            and starts
            and field.get("address_reference") is None
        ):
            _unsupported({"pairing"})
        if role == "response" and field.get("address_reference") is not None:
            address = field["address_reference"]
            recipe = graph.refs[address]
            if (
                recipe.get("kind") != "address"
                or verdict["reference"] not in recipe["inputs"]
                or starts.isdisjoint(recipe["inputs"])
            ):
                _unsupported({"pairing"})
            mapping.append(dict(field=key, address=field["address"], reference=address))
    if ref.get("kind") != "pairing" or (
        verdict["status"] == "paired" and not (units["request"] and units["response"])
    ):
        _unsupported({"pairing"})
    # An unpaired Modbus write can carry its own address in the request.
    if (
        bundle["protocol"] == "modbus"
        and verdict["status"] == "unpaired"
        and units["request"]
        and not units["response"]
        and any(
            f["name"] == "function" and f["value"] in (5, 6, 15, 16, 22)
            for f in bundle["fields"]
            if f["role"] == "request"
        )
    ):
        return set(), None
    roots = [verdict["reference"], *(f["reference"] for f in bundle["fields"])]
    return graph.records(roots, "pairing"), dict(
        units=units,
        read_mapping=mapping,
        verdict=verdict,
        correlation_key=dict(
            protocol=bundle["protocol"],
            flow=bundle["flow"],
            generation=params["generation"],
            components=keys,
        ),
    )


def _maps(bundle, graph):
    selections = []
    files = set()
    for row in bundle["interpretations"]:
        ref = graph.refs[row["reference"]]
        params = _parameters(ref)
        file = checked(params["map_file"])
        files.add(file)
        selections.append(
            dict(
                reference=row["reference"],
                map_file=file,
                model=ref["model"],
                matched_scope=row["matched_scope"],
                request_unix_ns=row["request_unix_ns"],
                response_unix_ns=row["response_unix_ns"],
                response_version=row["response_version"],
            )
        )
    return files, selections


def _extensions(extensions):
    if extensions is None:
        return {}
    if not isinstance(extensions, dict) or not extensions.keys() <= EXTENSIONS:
        raise Problem("invalid_request", "extensions", "check_request")
    required = {}
    for name, items in extensions.items():
        if not isinstance(items, (list, tuple)) or not 1 <= len(items) <= 256:
            _unsupported({name})
        required[name] = sorted(set(checked(item) for item in items))
    return required


def _evaluate(
    bundle,
    export,
    snapshot,
    *,
    mode,
    records,
    indexes,
    citations=None,
    maps=(),
    extensions=None,
    members=(),
):
    if mode not in ("self_contained", "references_only", SLICE):
        raise Problem("invalid_request", "mode", "check_request")
    graph = _References(bundle, citations)
    required = _extensions(extensions)
    included = {(member, str(frame)) for member, frame in records}
    packets = export["packets"]
    origins = {_coordinate(p["origin"]): p["origin"] for p in packets}
    available = included.intersection(origins)
    receipts = export["pins"]["receipts"]
    hashes = {
        r["member"]: a["sha256"]
        for r in receipts
        for a in r["artifacts"]
        if a["name"] == "range-index.bin"
    }
    depend = {}
    broken = set()
    graph.check_origins(origins, broken)
    if mode in ("references_only", SLICE) and (
        bundle["payload_bytes_omitted"] is not True
        or any(packet["hex"] is not None for packet in bundle["packets"])
    ):
        _unsupported({"cited_records"})
    if mode == "references_only" and included:
        _unsupported({"cited_records", "session_records"})
    if not packets or len(origins) != len(packets):
        broken.add("session_records")
    if not graph.cited <= origins.keys():
        broken.add("cited_records")

    def add(category, present, **details):
        if mode == SLICE and category != "cited_records":
            depend[category] = dict(status="absent")
            return
        if not present and mode != "references_only":
            broken.add(category)
        depend[category] = dict(status="included" if present else "referenced", **details)

    # Even when the records are included, the receiver needs every applicable
    # range index to bind them and to rerun the bundle producer.
    cited_members = {n for n, _ in graph.cited}
    needed = cited_members if mode == SLICE else {n for n, _ in origins}
    if not needed <= hashes.keys():
        broken.add("cited_records")
    add(
        "cited_records",
        graph.cited <= available,
        records=[dict(member=m, frame=f) for m, f in sorted(graph.cited)],
        indexes=[dict(member=m, sha256=hashes.get(m)) for m in sorted(cited_members)],
    )
    if not needed <= set(indexes):
        depend["cited_records"]["status"] = "referenced"

    add(
        "session_records",
        origins.keys() <= available,
        export_sha256=export["sha256"],
        count=len(packets),
        origins_sha256=digest(list(origins.values())),
    )
    scopes = [
        [
            p["origin"]["member"],
            p["origin"]["frame"],
            p["export_interface"],
            p["logical_section"],
            p["logical_interface"],
            # The side of a declared line decides which packets belong together.
            *([p["line"]] if "line" in p else []),
            p["scope_sha256"],
        ]
        for p in packets
    ]
    add("scope_map", True, mapping_sha256=digest(scopes))
    pair_records, pairing = _pairing(bundle, graph)
    if not pair_records <= origins.keys() and mode != SLICE:
        broken.update(("session_records", "pairing"))
    if pairing:
        add("pairing", pair_records <= available, **pairing)
    copies = [
        r for r in bundle["observations"] if r["status"] == "conflicting" or len(r["witnesses"]) > 1
    ]
    if copies:
        witnesses = [w for r in copies for w in r["witnesses"]]
        copies_needed = graph.records(witnesses, "conflict")
        if not copies_needed <= origins.keys():
            broken.add("conflict")
        add("conflict", copies_needed <= available, ranges=copies)
    add(
        "coverage",
        True,
        selection=export["coverage"],
        scopes=sorted({s[-1] for s in scopes}),
        boundaries=export["boundaries"],
        gaps=[
            dict(member=r["member"], receipt_sha256=r["receipt_sha256"])
            for r in receipts
            if r["source_sha256"] is None
        ],
    )
    files, selections = _maps(bundle, graph)
    if files:
        add("map", files <= set(maps), selections=selections)
    analysis = snapshot["analysis"]
    add(
        "analysis",
        True,
        executables=analysis["executables"],
        profile_sha256=analysis["profile_sha256"],
    )
    included_members = set(members)
    for name, ids in required.items():
        if name == "coverage":
            if not set(ids) <= included_members:
                broken.add(name)
            depend[name]["digests"] = ids
        else:
            add(name, set(ids) <= included_members, digests=ids)
    closure = (
        SLICE
        if mode == SLICE
        else (SOURCES if any(row["status"] == "referenced" for row in depend.values()) else OFFLINE)
    )
    return dict(
        closure=closure, dependencies=depend, citations=graph.citations, extensions=required
    ), broken


def build(bundle, export, snapshot, **inventory):
    """Construct one finding from the actual assets selected for the archive."""
    finding, broken = _evaluate(bundle, export, snapshot, **inventory)
    if broken:
        _unsupported(broken)
    return deepcopy(finding)


def verify(finding, bundle, export, snapshot, **inventory):
    """Recompute all category evidence. Never use the claimed states as inputs."""
    inventory.setdefault("citations", finding.get("citations"))
    inventory.setdefault("extensions", finding.get("extensions"))
    actual, broken = _evaluate(bundle, export, snapshot, **inventory)
    expected = actual["dependencies"]
    claims = finding.get("dependencies")
    if not isinstance(claims, dict):
        _unsupported(expected.keys())
    for name in claims.keys() | expected.keys():
        if (
            name not in claims
            or name not in expected
            or canonical(claims[name]) != canonical(expected[name])
        ):
            broken.add(name)
    if finding.get("citations") != actual["citations"]:
        broken.add("cited_records")
    if finding.get("extensions") != actual["extensions"]:
        broken.update(EXTENSIONS.intersection(actual["extensions"] or claims) or {"extensions"})
    if finding.get("closure") != actual["closure"]:
        allowed = {"included"}
        if finding.get("closure") == SOURCES:
            allowed.add("referenced")
        missing = {name for name, row in expected.items() if row["status"] not in allowed}
        broken.update(missing or {"closure"})
    if broken:
        _unsupported(broken)
    return actual
