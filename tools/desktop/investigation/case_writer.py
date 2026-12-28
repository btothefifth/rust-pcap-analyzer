"""Assemble a case from native exports under one immutable investigation snapshot."""

from pathlib import Path
from tempfile import TemporaryDirectory

from . import (
    archive,
    basis,
    case_contents,
    casefile,
    closure,
    drilldown,
    health,
    job_key,
    parts,
    records,
    snapshots,
    views,
)
from .casefile import checksum
from .common import MIB, Problem, canonical, checked, digest, incoming, opened

INDEX_LIMIT = 64 << 20
QUERY_LIMIT = 64 << 10
# Which names of devices a complete case has: those of its own devices, none, or all.
ANNOTATIONS = ("related", "none", "all")
_MARGIN = 4 * MIB  # The manifest, and a header for each member.


def folder(repo):
    """Where the cases of a workspace are, for a person who looks for the file."""
    return (repo.path / "cases").relative_to(repo.path.parent).as_posix()


def _file(path, limit=archive.MAX_MEMBER):
    if not path.is_file():
        raise Problem("file_missing", path.name, "check_request")
    with opened(path) as src:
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


def _flags(model, omit, point):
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
    return flags


def build(call, out, pin, indexes, model=None, omit=False, point="local"):
    flags = _flags(model, omit, point)
    return drilldown.bundle(call, "build", out, pin, indexes, *flags)["bundles"]


def rows(call, out, pin, indexes, model, omit, point, base):
    """What a search keeps of these bundles, without them."""
    path = out.parent / "base.json"
    path.write_bytes(canonical(base))
    flags = "--base", path, *_flags(model, omit, point)
    try:
        return drilldown.bundle(call, "rows", out, pin, indexes, *flags)
    finally:
        path.unlink()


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


def _member(workspace, snapshot, data, link):
    """The part of the session, if one is named, and the packets of the whole session. Both
    have to be in the pinned index, and what the part says of those before it as well."""
    held = basis.packets(data, checked(link["session"]))
    if held is None:
        raise Problem("case_selection", "session", "repeat_query")
    # The envelope checks the part before any of it reaches a command line.
    job = job_key.envelope(snapshot, data, link["session"], part=link.get("part"))
    part = job["inputs"].get("part")
    if part and int(part["last"]) > held:
        raise Problem("case_selection", "part", "repeat_query", packets=str(held))
    parts.vouch(workspace, data, job)
    return part, held


def _annotations(workspace, snapshot, export, replayed, point, choice):
    """All names of the snapshot, the document that a case gets, and which concern it."""
    from . import topology

    doc = topology.load(workspace.repo, snapshot)
    concerned = topology.Concerned(export, replayed, point)
    if doc is None or choice is None:
        return doc, None, concerned
    if choice == "all":
        return doc, doc, concerned
    wanted = concerned if choice == "related" else lambda item: False
    part = topology.excerpt(doc, wanted)
    # All of it is better evidence, where that has no other names.
    return doc, part if any(part["left_out"].values()) else doc, concerned


def _finding(workspace, snapshot, data, choice, request, folder, room):
    pin = digest(snapshot)
    mode = request.get("mode", "self_contained")
    link = choice["link"]
    if not views.matches_projection(workspace.native, snapshot, data):
        raise Problem("projection_pending", "session_search", "rebuild")
    part, held = _member(workspace, snapshot, data, link)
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
            incoming(workspace.capture_root, choice["register_map"]), 1 << 20
        )
        map_hash = checksum(files["model.json"])
        model.write_bytes(files["model.json"])
    # The point that the rows and the open session have. The export of a capture without one
    # has a digest instead, which no register map can name.
    point = data["entry"]["capture_point"]
    if not isinstance(point, str):
        point = "local"
    everything = bundles = build(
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
    (bundle,) = bundles
    files["bundle.json"] = canonical(bundle)
    ids = choice.get("citations")
    chosen = closure.cited_records(bundle, ids) if mode == "selected_records" else None
    originals = {} if mode == "references_only" else records.collect(data, manifest, chosen)
    files.update(casefile.pack(originals))
    replayed = drilldown.replay(workspace.native, out, pin)
    if mode == "self_contained":
        files["session.pcapng"] = _file(out / "session.pcapng")
        files["replay.json"] = canonical(replayed)
    extensions = {}
    names = _annotations(
        workspace,
        snapshot,
        manifest,
        replayed,
        data["entry"]["capture_point"],
        request.get("annotations", "related") if mode == "self_contained" else None,
    )
    if names[1]:
        sha = digest(names[1])
        files["attachments/" + sha] = canonical(names[1])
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
            raw = _file(incoming(workspace.capture_root, path), 1 << 20)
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
        pairing=case_contents.certainty(bundle),
        references=[r["sha256"] for r in bundle["references"]],
        replay_sha256=checksum(files["replay.json"]) if "replay.json" in files else None,
        map_sha256=map_hash,
    )
    return (
        claim,
        files,
        case_contents.finding(
            claim, files, manifest, everything, bundle, originals, indexes, held, names
        ),
    )


def create(workspace, snapshot, inputs, request, *, preview=False):
    """The identity and the bytes of a case, and what it holds. A preview differs only in that
    it needs no consent, because nobody stores or gives away what it makes."""
    if request.keys() - {
        "snapshot",
        "selections",
        "mode",
        "full_sources",
        "include_raw_bytes",
        "index_limit",
        "external",
        "acknowledge_sharing",
        "annotations",
        "contents_sha256",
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
    names = request.get("annotations", "related")
    if names not in ANNOTATIONS or names == "all" and mode != "self_contained":
        raise Problem("invalid_request", "annotations", "check_request")
    if not preview:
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
        if link.keys() - {"part"} != {"snapshot", "session", "input"}:
            raise Problem("snapshot_mismatch", "input", "reopen_under_snapshot")
        health.chosen(inputs, link["input"])
    notes = casefile.note_bytes(request.get("note", ""))
    files = {"snapshot.json": canonical(snapshot)}
    claims, contents = [], []
    for i, item in enumerate(selections):
        # The note changes nothing else, however long it is.
        room = archive.MAX_PACKAGE - casefile.MAX_NOTE - sum(map(len, files.values()))
        with TemporaryDirectory(dir=workspace.repo.path) as tmp:
            claim, members, held = _finding(
                workspace, snapshot, inputs[item["link"]["input"]], item, request, Path(tmp), room
            )
        claims.append(claim)
        contents.append(held)
        files.update({f"findings/{i}/{key}": raw for key, raw in members.items()})
        size = sum(map(len, files.values())) + casefile.MAX_NOTE
        if len(files) + 1 >= archive.MAX_MEMBERS or size > archive.MAX_PACKAGE:
            raise Problem("case_limit", "case", "reduce_input")
    summary = case_contents.summary(
        snapshot, mode, claims, casefile.inventory(files), contents, folder(workspace.repo)
    )
    if request.get("contents_sha256", summary["contents_sha256"]) != summary["contents_sha256"]:
        raise Problem("case_changed", "contents_sha256", "preview_again")
    identity, package = casefile.encode(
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
            **health.unread(inputs, [item["link"]["input"] for item in selections]),
        ),
        {**files, "note.txt": notes},
    )
    return identity, package, dict(summary, bytes=len(package))
