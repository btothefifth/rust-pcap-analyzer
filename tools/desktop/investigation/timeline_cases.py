"""Portable process timelines inside self-contained cases.

A finding owns one complete replay, of a session or of a part of a long one.
Further transactions in that replay carry their own finding claims and
bundles, sharing the records and indexes. The versioned query distinguishes
an investigation link from the producer's analysis key. Never re-export
under another key to make a case.
"""

from . import (
    archive,
    case_contents,
    case_operations,
    case_reader,
    case_writer,
    casefile,
    closure,
    drilldown,
    health,
    job_key,
    quality,
    records,
    replay,
    timeline,
)
from .casefile import checksum, document, require
from .common import Problem, canonical, check_cancel, checked, digest


def _check(ok, category):
    if not ok:
        closure._unsupported({category})


def _query(link, key, report_sha, index):
    return dict(
        snapshot=link["snapshot"],
        input=link["input"],
        timeline=dict(version=1, sha256=report_sha, analysis_key=key, ordinal=index),
    )


def _selected(report, views):
    jobs = {}
    for name, view in views.items():
        for item in view["replay"]["manifests"]:
            key = checked(item["analysis_key"])
            _check(key not in jobs, "analysis")
            jobs[key] = (name, item)
    requested = report["jobs"]
    _check(
        requested and requested == sorted(set(requested)) and set(requested) <= jobs.keys(),
        "analysis",
    )
    if len(requested) > casefile.MAX_FINDINGS:
        raise Problem("case_limit", "findings", "reduce_input")
    for key in requested:
        yield key, *jobs[key]


def _receipts(view):
    return [
        {k: member[k] for k in ("member", "status", "receipt_sha256")}
        for member in view["receipt"]["members"]
    ]


def _write_session(folder, data, job, view, files):
    """Read only fixed job filenames and receipt-verified record coordinates."""
    export = folder / "export"
    for name in ("manifest.json", "session.pcapng"):
        files[name] = case_writer._file(export / name)
    for name in ("analysis-manifest.json", "replay.json"):
        files[name] = case_writer._file(folder / name)
    if job["inputs"]["maps"]:
        files["model.json"] = case_writer._file(folder / "map.json", 1 << 20)
    manifest = document(files, "manifest.json")
    files["receipts.json"] = canonical(_receipts(view))
    indexes = set()
    for receipt in manifest["pins"]["receipts"]:
        n = receipt["member"]
        run = data["directory"] / data["runs"][str(n)]
        files[f"receipts/{n}"] = case_writer._file(run / ("member.json" if n else "receipt.json"))
        if receipt["source_sha256"] is not None:
            indexes.add(n)
            files[f"indexes/{n}"] = case_writer._file(run / "range-index.bin")
        _budget(files)
    originals = records.collect(data, manifest)
    for (member, frame), raw in originals.items():
        files[f"records/{member}/{frame}"] = raw
    return manifest, indexes, originals


def _budget(files):
    if len(files) >= archive.MAX_MEMBERS or sum(map(len, files.values())) > archive.MAX_PACKAGE:
        raise Problem("case_limit", "timeline", "reduce_input")


def _pack(workspace, snapshot, data, view, link, job, report_sha):
    service = workspace.replays or replay.Replay(workspace)
    service.jobs.load(job)
    folder = service.jobs.results / job["key"]
    parts = {}
    manifest, indexes, originals = _write_session(folder, data, job, view, parts)
    bundles = casefile.document(
        {"bundles.json": case_writer._file(folder / "bundles.json")}, "bundles.json"
    )
    if not bundles:
        raise Problem(
            "closure_claim_unsupported",
            "unclassified_session",
            "select_transaction",
            categories=["cited_records"],
            session=link["session"],
        )
    extensions = {"coverage": [digest(view)]}
    if snapshot["analysis"]["annotation_revision"] != "0":
        from . import topology

        annotations = topology.load(workspace.repo, snapshot)
        sha = digest(annotations)
        parts["attachments/" + sha] = canonical(annotations)
        extensions["annotations"] = [sha]
    model = checksum(parts["model.json"]) if "model.json" in parts else None
    claims = []
    for index, bundle in enumerate(bundles):
        check_cancel(workspace.native.flag)
        refs = [r["sha256"] for r in bundle["references"]]
        claim = closure.build(
            bundle,
            manifest,
            snapshot,
            mode="self_contained",
            records=originals,
            indexes=indexes,
            citations=refs,
            maps=[model] if model else [],
            extensions=extensions,
            members=[sha for values in extensions.values() for sha in values],
        )
        query = _query(link, job["key"], report_sha, index)
        claim.update(
            link=link,
            query=query,
            query_sha256=digest(query),
            result_sha256=digest(link),
            input_entry=data["entry"],
            manifest_sha256=checksum(parts["manifest.json"]),
            bundle_sha256=bundle["bundle_sha256"],
            bundle_document_sha256=digest(bundle),
            pairing=case_contents.certainty(bundle),
            references=refs,
            replay_sha256=checksum(parts["replay.json"]),
            map_sha256=model,
        )
        claims.append(claim)
        prefix = f"transactions/{index}/" if index else ""
        parts[prefix + "bundle.json"] = canonical(bundle)
        if index:
            parts[prefix + "claim.json"] = canonical(claim)
        _budget(parts)
    return claims[0], parts


def _link(pin, name, item):
    """An item of the quality view names a session, or a part of a long one."""
    part = {"part": item["part"]} if "part" in item else {}
    return dict(part, input=name, session=item["session"], snapshot=pin)


def export(workspace, snapshot, inputs, result, coverage):
    """Freeze the complete, unpaged result and its builder inputs before publication."""
    pin = digest(snapshot)
    require(result["snapshot"] == pin and result["schema"] == timeline.SCHEMA, "timeline.json")
    files = {
        "timeline.json": canonical(result),
        "snapshot.json": canonical(snapshot),
        "note.txt": b"",
    }
    report_sha = checksum(files["timeline.json"])
    views = {}
    for binding in result["inputs"]:
        name = checked(binding["input"])
        view = coverage[name]
        if digest(view) != binding["view_sha256"]:
            raise Problem("quality_view_changed", "coverage", "review_citations")
        views[name] = view
        files[f"coverage/{name}.json"] = canonical(view)
        _budget(files)
    findings, results = [], []
    for i, (key, name, item) in enumerate(_selected(result, views)):
        link = _link(pin, name, item)
        job = job_key.envelope(snapshot, inputs[name], link["session"], part=link.get("part"))
        _check(job["key"] == key, "analysis")
        claim, parts = _pack(workspace, snapshot, inputs[name], views[name], link, job, report_sha)
        findings.append(claim)
        results.append(dict(kind="replay_result", key=key, sha256=item["manifest_sha256"]))
        files.update({f"findings/{i}/{path}": raw for path, raw in parts.items()})
        _budget(files)
    identity, raw = casefile.encode(
        dict(
            schema=casefile.SCHEMA,
            workspace=digest(workspace.repo.load()),
            snapshot=pin,
            mode="self_contained",
            previous=None,
            note_sha256=checksum(b""),
            payload_bytes_omitted=False,
            warning=casefile.WARNING,
            findings=findings,
            **health.unread(inputs, views),
        ),
        files,
    )
    case_reader.verify(raw, identity)
    return case_operations._store(workspace, raw, identity, True, results)


def _dataset(view):
    """Reconstruct only the #20 key inputs from portable, ordered receipt hashes."""
    entry = view["entry"]
    members = _receipts(view)
    _check(digest(members) == entry["receipts_sha256"], "coverage")
    runs = {}
    dependencies = {}
    for m in members:
        n = str(m["member"])
        runs[n] = n
        dependencies[n + ("/receipt.json" if n == "0" else "/member.json")] = m["receipt_sha256"]
        if m["status"] == "gap":
            m["reason"] = "chain_gap"
    projection = None
    if entry["header_sha256"] is not None:
        projection = dict(
            schema="pcap-evidence.projection-manifest.v1",
            capture_point=entry["capture_point"],
            epoch=entry["epoch"],
            revision=entry["revision"],
            members=members,
        )
    return dict(entry=entry, runs=runs, dependencies=dependencies, projection=projection)


def _maps(snapshot, parts):
    models = snapshot["analysis"]["maps"]
    if not models:
        _check("model.json" not in parts, "map")
        return None
    raw = parts.get("model.json")
    _check(raw and {m["sha256"] for m in models} == {checksum(raw)}, "map")
    actual = document(parts, "model.json")["maps"]
    _check(
        sorted((m["identifier"], m["version"]) for m in actual)
        == sorted((m["id"], m["version"]) for m in models),
        "map",
    )
    return checksum(raw)


def _analysis(parts, item, manifest, bundles):
    """Reconstruct the exact manifest inventory, including omitted or added transactions."""
    files = {"export/" + n: parts[n] for n in ("session.pcapng", "manifest.json")}
    files.update({"replay.json": parts["replay.json"], "bundles.json": canonical(bundles)})
    if "model.json" in parts:
        files["map.json"] = parts["model.json"]
    expected = dict(
        schema="pcap-evidence.analysis-manifest.v1",
        key=item["analysis_key"],
        boundaries=manifest["boundaries"],
        export_manifest_sha256=checksum(parts["manifest.json"]),
        files=casefile.inventory(files),
    )
    _check(
        parts.pop("analysis-manifest.json", None) == canonical(expected)
        and item["manifest_sha256"] == digest(expected),
        "analysis",
    )


def _verify_session(snapshot, view, name, item, primary, parts, prefix, report_sha, call, root):
    key = item["analysis_key"]
    _check({"manifest.json", "replay.json", "session.pcapng"} <= parts.keys(), "session_records")
    _check(casefile.RECORDS not in parts, "session_records")
    _check("receipts.json" in parts, "coverage")
    _check("bundle.json" in parts, "cited_records")
    model = _maps(snapshot, parts)
    manifest = document(parts, "manifest.json")
    data = _dataset(view)
    read = [receipt["member"] for receipt in manifest["pins"]["receipts"]]
    job = job_key.envelope(
        snapshot,
        data,
        item["session"],
        part=item.get("part"),
        members=(min(read), max(read)),
    )
    _check(key == job["key"] and drilldown.owned(manifest) == item.get("part"), "analysis")
    link = _link(job["snapshot"], name, item)
    claims = [primary]
    bundles = [document(parts, "bundle.json")]
    require(parts["bundle.json"] == canonical(bundles[0]), "bundle.json", "derived")
    while True:
        path = f"transactions/{len(bundles)}/"
        if path + "claim.json" not in parts:
            break
        for filename, items in (("claim.json", claims), ("bundle.json", bundles)):
            _check(path + filename in parts, "cited_records")
            items.append(document(parts, path + filename))
            require(canonical(items[-1]) == parts[path + filename], path + filename, "derived")
            del parts[path + filename]
    _analysis(parts, item, manifest, bundles)
    view_sha = digest(view)
    extensions = {"coverage": [view_sha]}
    revision = snapshot["analysis"]["annotation_revision"]
    if revision != "0":
        from . import topology

        names = [name for name in parts if name.startswith("attachments/")]
        _check(len(names) == 1, "annotations")
        annotations = topology.validate(document(parts, names[0], "derived"))
        _check(
            annotations["revision"] == revision
            and topology.binding(annotations)
            == snapshot["projections"]["derived"].get("annotations"),
            "annotations",
        )
        extensions["annotations"] = [digest(annotations)]
    results = []
    for index, (claim, bundle) in enumerate(zip(claims, bundles, strict=True)):
        require(claim["pairing"] == case_contents.certainty(bundle), "pairing", "derived")
        require(
            claim["link"] == link
            and claim["input_entry"] == view["entry"]
            and claim["query"] == _query(link, key, report_sha, index),
            "timeline.json",
            "derived",
        )
        _check(claim["closure"] == closure.OFFLINE, "session_records")
        _check(
            claim["extensions"].get("annotations") == extensions.get("annotations"), "annotations"
        )
        _check(claim["extensions"] == extensions, "coverage")
        _check(claim["map_sha256"] == model, "map")
        _check(
            claim["citations"] == sorted(r["sha256"] for r in bundle["references"]), "cited_records"
        )
        material = dict(parts)
        material["bundle.json"] = canonical(bundle)
        result = case_reader._finding(
            snapshot,
            "self_contained",
            claim,
            material,
            None,
            root,
            None,
            job=job,
            quality_sha=view_sha,
        )
        for coordinate in result["coordinates"]:
            origin = coordinate["origin"]
            coordinate["member_path"] = prefix + f"records/{origin['member']}/{origin['frame']}"
        results.append(result)
    indexes = {int(n.split("/")[1]): v for n, v in parts.items() if n.startswith("indexes/")}
    point = data["entry"]["capture_point"]
    replayed = document(parts, "replay.json")
    _check(replayed["applied_boundaries"] == manifest["boundaries"], "coverage")
    reproduction = case_reader._reproduce(
        call,
        root,
        parts,
        indexes,
        snapshot["analysis"],
        point if isinstance(point, str) else "local",
        bundles[0],
        replayed,
        all_bundles=bundles,
    )
    for result in results:
        result["reproduction"] = reproduction
    finding = dict(results[0], transactions=results[1:])
    verified = dict(
        snapshot=job["snapshot"],
        key=key,
        inputs=job["inputs"],
        export=manifest,
        replay=replayed,
        bundles=bundles,
    )
    return finding, data, verified


def _facts(report):
    """All of a report but the words for why a row is what it is, and what hangs on those words:
    the order of rows that nothing else tells apart."""

    def bare(row):
        row = {k: v for k, v in row.items() if k != "reason"}
        if "before" in row:
            row["before"] = dict(row["before"], row=bare(row["before"]["row"]))
        return row

    lists = {name: sorted(map(bare, report[name]), key=canonical) for name in ("rows", "wire")}
    return dict(report, **lists)


def verify(snapshot, manifest, files, call, root):
    """Validate every dependent finding, then derive the complete report independently. Say whether
    it is the same in every word. The reasons in a report of another version need not be."""
    _check(manifest["mode"] == "self_contained", "session_records")
    report = document(files, "timeline.json")
    report_sha = digest(report)
    require(
        files["timeline.json"] == canonical(report) and report["snapshot"] == digest(snapshot),
        "timeline.json",
    )
    remaining = set(files) - {"timeline.json", "snapshot.json", "note.txt"}
    views, inputs = {}, {}
    for binding in report["inputs"]:
        name = checked(binding["input"])
        path = f"coverage/{name}.json"
        _check(path in remaining and checksum(files[path]) == binding["view_sha256"], "coverage")
        remaining.remove(path)
        view = document(files, path)
        _check(
            view["schema"] == quality.SCHEMA
            and view["projection"] == snapshot["projections"]["derived"]["quality"]
            and view["entry"] == binding["entry"]
            and view["entry"] in snapshot["inputs"]
            and digest(view) == binding["view_sha256"],
            "coverage",
        )
        views[name] = view
        inputs[name] = dict(entry=view["entry"])
    selected = list(_selected(report, views))
    _check(len(selected) == len(manifest["findings"]), "analysis")
    findings, results = [], []
    for i, (_, name, item) in enumerate(selected):
        prefix = f"findings/{i}/"
        parts = {n[len(prefix) :]: files[n] for n in remaining if n.startswith(prefix)}
        remaining.difference_update(prefix + n for n in parts)
        finding, data, result = _verify_session(
            snapshot,
            views[name],
            name,
            item,
            manifest["findings"][i],
            parts,
            prefix,
            report_sha,
            call,
            root,
        )
        findings.append(finding)
        results.append((name, result))
        inputs[name] = data
    require(not remaining, "inventory", "inventory")
    # The findings are in the order of their keys.
    results.sort(key=lambda r: int(r[1]["inputs"].get("part", {"first": "1"})["first"]))
    request = report["request"]
    projection = snapshot["projections"]["derived"].get("timeline")
    rebuilt = timeline.build(
        snapshot,
        inputs,
        results,
        views,
        selector=request["selector"],
        filters=request["filters"],
        bin_ns=request["bin_ns"],
        candidates=request["candidates"],
        limits=dict.fromkeys(timeline.DEFAULTS, 16384),
        omitted=report["omitted"],
        projection=projection,
    )
    if canonical(rebuilt) == files["timeline.json"]:
        return findings, report, True
    # Another version of this program can have other words for the reasons. All else is compared.
    require(
        projection != timeline.identity()
        and canonical(_facts(rebuilt)) == canonical(_facts(report)),
        "timeline.json",
        "derived",
    )
    return findings, report, False
