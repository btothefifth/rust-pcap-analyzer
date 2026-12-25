"""Assemble a case from native exports under one immutable investigation snapshot."""

from pathlib import Path
from tempfile import TemporaryDirectory

from . import archive, basis, casefile, closure, drilldown, job_key, records, snapshots, views
from .casefile import checksum
from .common import MIB, Problem, canonical, checked, confined, digest

INDEX_LIMIT = 64 << 20
QUERY_LIMIT = 64 << 10
_MARGIN = 4 * MIB  # The manifest, and a header for each member.


def _file(path, limit=archive.MAX_MEMBER):
    # To open a pipe would wait until somebody writes to it.
    if not path.is_file():
        raise Problem("file_missing", path.name, "check_request")
    with path.open("rb") as src:
        data = src.read(limit + 1)
    if len(data) > limit:
        raise Problem("archive_member_bytes", path.name, "reduce_input")
    return data


def export_indexes(data, manifest):
    return {
        r["member"]: data["directory"] / data["runs"][str(r["member"])] / "range-index.bin"
        for r in manifest["pins"]["receipts"]
        if r["source_sha256"]
    }


def build(call, out, pin, indexes, model=None, omit=False, point="local"):
    flags = []
    if model:
        flags.extend(
            (
                "--register-map",
                model,
                "--capture-point",
                point,
                "--register-map-sha256",
                checksum(_file(model)),
            )
        )
    if omit:
        flags.append("--omit-payload")
    return drilldown.bundle(call, "build", out, pin, indexes, *flags)["bundles"]


def _fitting(files, indexes, sizes, cited, limit, room):
    """The packet indexes for which there is room, first those of the packets that are cited.
    Without all of them the receiver needs the capture files to decode the packets again."""
    room -= sum(map(len, files.values())) + _MARGIN
    for n in sorted(indexes, key=lambda n: (n not in cited, n)):
        if sizes[n] <= min(limit, room):
            room -= sizes[n]
            yield n


def _context(query, link):
    """The search that a person came from, kept as they gave it. It has the form of one, and
    proves nothing about the session: whether that exists is looked up in the index."""
    body = dict(query)
    operation = body.pop("operation", "query")
    named = body.get("input")
    if len(canonical(query)) > QUERY_LIMIT:
        raise Problem("invalid_request", "query", "reduce_input")
    if operation == "query":
        if body.keys() - {"snapshot", "limit", "cursor", "input"} - views.SELECTORS:
            raise Problem("invalid_request", "query", "check_request")
        views.Filters(body)
    elif operation == "search-sessions":
        from .session_query import Plan

        Plan.parse(body)
    elif operation == "search-transactions":
        from . import semantic_search

        if body.keys() - semantic_search.REQUEST or not isinstance(body.get("selector", {}), dict):
            raise Problem("invalid_request", "query", "check_request")
        semantic_search.Filter(body.get("where", {}), body.get("relation", "items"))
        named = body.get("selector", {}).get("input")
    else:
        raise Problem("invalid_request", "query", "check_request")
    if named is not None and named != link["input"]:
        raise Problem("case_selection", "query", "repeat_query")
    return query


def _member(snapshot, data, link):
    """The part of the session, if one is named. Both have to be in the pinned index."""
    held = basis.packets(data, checked(link["session"]))
    if held is None:
        raise Problem("case_selection", "session", "repeat_query")
    # The envelope checks the part before any of it reaches a command line.
    job = job_key.envelope(snapshot, data, link["session"], part=link.get("part"))
    part = job["inputs"].get("part")
    if part and int(part["last"]) > held:
        raise Problem("case_selection", "part", "repeat_query", packets=str(held))
    return part


def _finding(workspace, snapshot, data, choice, request, folder, room):
    pin = digest(snapshot)
    mode = request.get("mode", "self_contained")
    link = choice["link"]
    if not views.matches_projection(workspace.native, snapshot, data):
        raise Problem("projection_pending", "session_search", "rebuild")
    part = _member(snapshot, data, link)
    query = _context(choice["query"], link) if "query" in choice else None
    out = folder / "export"
    out.mkdir()
    manifest = drilldown.export(workspace.native, data, link["session"], pin, out, part=part)
    files = {"manifest.json": _file(out / "manifest.json")}
    if data["projection"] is None:
        committed = [
            dict(
                member=0,
                status="committed",
                receipt_sha256=manifest["pins"]["receipts"][0]["receipt_sha256"],
            )
        ]
    else:
        committed = [
            {key: r[key] for key in ("member", "status", "receipt_sha256")}
            for r in data["projection"]["members"]
        ]
    files["receipts.json"] = canonical(committed)
    indexes = {}
    for receipt in manifest["pins"]["receipts"]:
        n = receipt["member"]
        run = data["directory"] / data["runs"][str(n)]
        files[f"receipts/{n}"] = _file(run / ("member.json" if n else "receipt.json"))
        if receipt["source_sha256"] is None:
            continue
        indexes[n] = run / "range-index.bin"
        if request.get("full_sources"):
            files[f"sources/{n}"] = _file(data["directory"] / "sources" / f"{n}.pcap")
    model = None
    map_hash = None
    if snapshot["analysis"]["maps"]:
        from .replay import model as snapshot_model

        model = snapshot_model(workspace.repo, snapshot)
        files["model.json"] = _file(model, 1 << 20)
        map_hash = checksum(files["model.json"])
        if "register_map" in choice:
            raise Problem("snapshot_mismatch", "register_map", "refresh")
    elif "register_map" in choice:
        model = folder / "model.json"
        files["model.json"] = _file(
            confined(workspace.capture_root, choice["register_map"]), 1 << 20
        )
        map_hash = checksum(files["model.json"])
        model.write_bytes(files["model.json"])
    # The point that the rows and the open session have. The export of a capture without one
    # has a digest instead, which no register map can name.
    point = data["entry"]["capture_point"]
    if not isinstance(point, str):
        point = "local"
    bundles = build(
        workspace.native,
        out,
        pin,
        indexes,
        model,
        mode != "self_contained",
        point,
    )
    if "bundle_sha256" in choice:
        displayed = (
            build(
                workspace.native,
                out,
                pin,
                indexes,
                model if snapshot["analysis"]["maps"] else None,
                point=point,
            )
            if "register_map" in choice or mode != "self_contained"
            else bundles
        )
        bundles = [
            b
            for shown, b in zip(displayed, bundles, strict=True)
            if shown["bundle_sha256"] == choice["bundle_sha256"]
        ]
    if "transaction" in choice:
        bundles = [
            b for b in bundles if {k: b[k] for k in choice["transaction"]} == choice["transaction"]
        ]
    if len(bundles) != 1:
        raise Problem("case_selection", "bundle", "select_one_transaction")
    bundle = bundles[0]
    files["bundle.json"] = canonical(bundle)
    ids = choice.get("citations")
    chosen = closure.cited_records(bundle, ids) if mode == "selected_records" else None
    originals = {} if mode == "references_only" else records.collect(data, manifest, chosen)
    files.update(casefile.pack(originals))
    if mode == "self_contained":
        files["session.pcapng"] = _file(out / "session.pcapng")
        files["replay.json"] = canonical(drilldown.replay(workspace.native, out, pin))
    extensions = {}
    if snapshot["analysis"]["annotation_revision"] != "0" and mode == "self_contained":
        from . import topology

        doc = topology.load(workspace.repo, snapshot)
        sha = digest(doc)
        files["attachments/" + sha] = canonical(doc)
        extensions["annotations"] = [sha]
    attachments = choice.get("attachments", {})
    if (
        not isinstance(attachments, dict)
        or not attachments.keys() <= closure.EXTENSIONS - {"coverage", "correlation", "baseline"}
        or (mode != "self_contained" and attachments)
    ):
        raise Problem("invalid_request", "attachments", "check_request")
    for kind, paths in attachments.items():
        if not isinstance(paths, list) or not 1 <= len(paths) <= 32:
            raise Problem("invalid_request", "attachments", "check_request")
        for path in paths:
            raw = _file(confined(workspace.capture_root, path), 1 << 20)
            sha = checksum(raw)
            extensions.setdefault(kind, []).append(sha)
            files["attachments/" + sha] = raw
    if "baseline" in choice:
        from . import baseline

        if mode != "self_contained":
            raise Problem("invalid_request", "baseline", "check_request")
        docs = baseline.citation(workspace.repo, link, choice["baseline"], bundle)
        extensions["baseline"] = sorted(docs)
        files.update({"attachments/" + sha: raw for sha, raw in docs.items()})
    if "correlation" in choice:
        from . import sensors

        if mode != "self_contained":
            raise Problem("invalid_request", "correlation", "check_request")
        docs = sensors.citation(workspace.repo, link, choice["correlation"], bundle)
        extensions["correlation"] = sorted(docs)
        files.update({"attachments/" + sha: raw for sha, raw in docs.items()})
    if "quality" in choice:
        from . import quality

        if mode != "self_contained":
            raise Problem("invalid_request", "quality", "check_request")
        raw = quality.citation(workspace, snapshot, data, link["session"], choice["quality"])
        sha = checksum(raw)
        extensions["coverage"] = [sha]
        files["attachments/" + sha] = raw
    included = set()
    if mode != "references_only":
        cited = {member for member, _ in closure.cited_records(bundle, ids)}
        sizes = {n: path.stat().st_size for n, path in indexes.items()}
        limit = request.get("index_limit", INDEX_LIMIT)
        included.update(_fitting(files, indexes, sizes, cited, limit, room))
        files.update({f"indexes/{n}": _file(indexes[n]) for n in included})
    claim = closure.build(
        bundle,
        manifest,
        snapshot,
        mode=mode,
        records=originals,
        indexes=included,
        citations=ids,
        maps=[map_hash] if map_hash else [],
        extensions=extensions,
        members=[sha for group in extensions.values() for sha in group],
    )
    claim.update(
        link=link,
        query=query,
        query_sha256=query and digest(query),
        result_sha256=digest(link),
        input_entry=data["entry"],
        manifest_sha256=checksum(files["manifest.json"]),
        bundle_sha256=bundle["bundle_sha256"],
        bundle_document_sha256=checksum(files["bundle.json"]),
        references=[r["sha256"] for r in bundle["references"]],
        replay_sha256=checksum(files["replay.json"]) if "replay.json" in files else None,
        map_sha256=map_hash,
    )
    return claim, files


def create(workspace, snapshot, inputs, request):
    if request.keys() - {
        "snapshot",
        "selections",
        "mode",
        "full_sources",
        "include_raw_bytes",
        "index_limit",
        "external",
        "acknowledge_sharing",
        "note",
    }:
        raise Problem("invalid_request", "case", "check_request")
    for key in ("full_sources", "include_raw_bytes", "external", "acknowledge_sharing"):
        if key in request and type(request[key]) is not bool:
            raise Problem("invalid_request", key, "check_request")
    selections = request["selections"]
    mode = request.get("mode", "self_contained")
    if not isinstance(selections, list) or not 1 <= len(selections) <= casefile.MAX_FINDINGS:
        raise Problem("case_selection", "selections", "reduce_input")
    if (
        mode not in casefile.MODES
        or request.get("full_sources", False)
        and mode != "self_contained"
    ):
        raise Problem("invalid_request", "mode", "check_request")
    if mode != "references_only" and request.get("include_raw_bytes") is not True:
        raise Problem("raw_bytes_acknowledgement", "records", "acknowledge_sensitive_data")
    if request.get("external") and request.get("acknowledge_sharing") is not True:
        raise Problem("sharing_acknowledgement", "case", "acknowledge_sensitive_data")
    limit = request.get("index_limit", INDEX_LIMIT)
    if type(limit) is not int or not 0 <= limit <= INDEX_LIMIT:
        raise Problem("invalid_request", "index_limit", "check_request")
    pin = digest(snapshot)
    for item in selections:
        if item.keys() - {
            "link",
            "query",
            "bundle_sha256",
            "transaction",
            "register_map",
            "citations",
            "correlation",
            "baseline",
            "quality",
            "attachments",
        }:
            raise Problem("invalid_request", "selection", "check_request")
        link = item["link"]
        snapshots.require_snapshot(pin, link["snapshot"], "link")
        snapshots.require_snapshot(pin, item.get("query", link)["snapshot"], "query")
        if (
            link.keys() - {"part"} != {"snapshot", "session", "input"}
            or checked(link["input"]) not in inputs
        ):
            raise Problem("snapshot_mismatch", "input", "reopen_under_snapshot")
    notes = casefile.note_bytes(request.get("note", ""))
    files = {"snapshot.json": canonical(snapshot), "note.txt": notes}
    claims = []
    for i, item in enumerate(selections):
        room = archive.MAX_PACKAGE - sum(map(len, files.values()))
        with TemporaryDirectory(dir=workspace.repo.path) as tmp:
            claim, parts = _finding(
                workspace, snapshot, inputs[item["link"]["input"]], item, request, Path(tmp), room
            )
        claims.append(claim)
        files.update({f"findings/{i}/{key}": raw for key, raw in parts.items()})
        if len(files) >= archive.MAX_MEMBERS or sum(map(len, files.values())) > archive.MAX_PACKAGE:
            raise Problem("case_limit", "case", "reduce_input")
    return casefile.encode(
        dict(
            schema=casefile.SCHEMA,
            workspace=digest(workspace.repo.load()),
            snapshot=pin,
            mode=mode,
            previous=None,
            note_sha256=checksum(notes),
            payload_bytes_omitted=mode == "references_only",
            warning=casefile.WARNING,
            findings=claims,
        ),
        files,
    )
