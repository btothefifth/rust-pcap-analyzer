"""Workspace ownership and retention for portable evidence.

Only the workspace owner may publish, release pins or remove objects. Package
verification reads stored members independently of the search projection.
"""

from pathlib import Path

from . import archive, case_reader, case_writer, casefile, retention
from .common import MIB, Problem, check_cancel, checked, confined, digest, sync
from .repository import file_hash

OPERATIONS = {"case-export", "case-import", "case-revise", "case-verify", "pin", "release"}
PEAK = archive.MAX_PACKAGE + 128 * MIB
KINDS = {
    "range-index.bin": "range_index",
    "session-frames.bin": "session_frames",
    "sessions.ndjson": "sessions",
    "unassigned-frames.ndjson": "unassigned",
    "checkpoint.bin": "checkpoint",
    "chain.json": "declaration",
    "member.json": "receipt",
    "receipt.json": "receipt",
}


def dependencies(repo, snapshot_id):
    """Resolve the exact ledger files behind a snapshot, never search files."""
    versions = repo.load()["snapshots"].get(snapshot_id)
    if not versions:
        raise Problem("snapshot_dependency_missing", "snapshot", "restore_dependency")
    from . import topology

    doc = topology.load(repo, repo.record("snapshots", snapshot_id))
    if doc:
        sha = digest(doc)
        yield "annotation_revision", sha, sha, topology.revision_path(repo, doc["revision"])
    for version in versions.values():
        data = repo.dataset(version)
        folder = data["directory"]
        yield (
            "version_binding",
            version,
            version,
            repo.path / "datasets" / version / "descriptor.json",
        )
        for item in data["objects"]:
            if item["sha256"]:
                path = folder / "sources" / f"{item['member']}.pcap"
                yield "object_version", digest(item["object"]), item["sha256"], path
        for name, sha in data["dependencies"].items():
            kind = KINDS.get(Path(name).name, "history_page")
            yield kind, digest([version, name]), sha, folder / name


EXTENSION_KINDS = {
    "annotations": "annotation_revision",
    "correlation": "correlation_result",
    "baseline": "anomaly_run",
}


def _pin(repo, snapshot, identity=None, files=None, findings=(), results=()):
    deps = [
        dict(kind=kind, key=key, sha256=sha) for kind, key, sha, _ in dependencies(repo, snapshot)
    ]
    deps.extend(results)
    for index, finding in enumerate(findings):
        for category, ids in finding["extensions"].items():
            if category == "coverage":
                # The package embeds the cited rows. Its inputs already have pins.
                continue
            for sha in ids:
                kind = EXTENSION_KINDS[category]
                if category == "baseline":
                    doc = casefile.document(files, f"findings/{index}/attachments/{sha}")
                    if doc.get("schema") == "pcap-evidence.baseline-rules.v1":
                        kind = "rule_set"
                if category == "correlation":
                    from . import sensors

                    doc = casefile.document(files, f"findings/{index}/attachments/{sha}")
                    if "schema" not in doc:
                        continue
                    kind = sensors.KINDS[doc["schema"]]
                deps.append(dict(kind=kind, key=sha, sha256=sha))
    for path, raw in (files or {}).items():
        if path == "answer.json":
            sha = casefile.checksum(raw)
            deps.append(dict(kind="case_note", key=sha, sha256=sha))
        if not path.startswith("findings/"):
            continue
        kind = {
            "bundle.json": "bundle",
            "manifest.json": "export_manifest",
            "session.pcapng": "export",
            "replay.json": "replay_result",
            "model.json": "map",
        }.get(path.split("/")[-1])
        if kind:
            sha = casefile.checksum(raw)
            deps.append(dict(kind=kind, key=sha, sha256=sha))
    return retention.pin(repo.path, snapshot, deps, case_revision=identity)


def remove_source(repo, object_id):
    """Exclusive maintenance API. Called only for an explicitly selected object."""
    retention.guard(repo.path, "object_version", checked(object_id))
    removed = set()
    state = repo.load()
    versions = set(state["inputs"].values())
    for inputs in state["snapshots"].values():
        versions.update(inputs.values())
    for version in versions:
        data = repo.dataset(version)
        for item in data["objects"]:
            if item["sha256"] and digest(item["object"]) == object_id:
                path = data["directory"] / "sources" / f"{item['member']}.pcap"
                if path.is_file():
                    if file_hash(path) != item["sha256"]:
                        raise Problem("source_mismatch", "source", "restore_dependency")
                    removed.add(path)
    for path in sorted(removed):
        path.unlink()
        sync(path.parent)
    return len(removed)


def _impact(repo, pin_id, identity, snapshot, files):
    available = {("case_revision", identity): identity}
    path = repo.path / "snapshots" / snapshot
    if path.is_file():
        available["snapshot", snapshot] = file_hash(path)
    for kind, key, _, path in dependencies(repo, snapshot):
        if path.is_file():
            available[kind, key] = file_hash(path)
    included = {casefile.checksum(raw) for raw in files.values()}

    def lookup(kind, key):
        if kind == "replay_result" and key not in included:
            path = repo.path / "results" / checked(key) / "analysis-manifest.json"
            if not path.is_file():
                return None
            doc = casefile.document(
                {"analysis-manifest.json": path.read_bytes()}, "analysis-manifest.json"
            )
            for item in doc["files"]:
                member = confined(path.parent, item["path"])
                if not member.is_file():
                    return None
                if file_hash(member) != item["sha256"]:
                    return "invalid"
            return file_hash(path)
        if (
            kind
            in (
                "export_manifest",
                "case_note",
                "bundle",
                "replay_result",
                "map",
                "export",
                "clock_model",
                "rule_set",
                "correlation_profile",
                *EXTENSION_KINDS.values(),
            )
            and key in included
        ):
            return key
        return available.get((kind, key))

    return retention.impact(repo.path, pin_id, lookup)


def _store(workspace, raw, identity, local, results=()):
    repo = workspace.repo
    directory = repo.path / "cases"
    directory.mkdir(exist_ok=True)
    path = directory / (identity + ".zip")
    if path.exists() and case_writer._file(path, archive.MAX_PACKAGE) != raw:
        raise Problem("identity_mismatch", "case", "inspect_workspace")
    check_cancel(workspace.native.flag)
    pin_id = None
    if local:
        _, manifest, files = casefile.unpack(raw, identity)
        pin_id = _pin(repo, manifest["snapshot"], identity, files, manifest["findings"], results)
    if not path.exists():
        try:
            check_cancel(workspace.native.flag)
            archive.publish(path, raw)
        except BaseException:
            if pin_id and not path.exists():
                retention.release(repo.path, pin_id)
            raise
    return dict(
        manifest_sha256=identity,
        archive_sha256=casefile.checksum(raw),
        pin=pin_id,
        file=path.relative_to(repo.path.parent).as_posix(),
        warning=casefile.WARNING,
    )


def _sources(root, bindings):
    if not isinstance(bindings, dict) or len(bindings) > 64:
        raise Problem("invalid_request", "sources", "check_request")

    def resolve(obj):
        name = bindings.get(digest(obj))
        if name is None:
            return None
        path = confined(root, name)
        return case_writer._file(path, 16 * MIB) if path.is_file() else None

    return resolve


def operate(workspace, op, request, current=None):
    repo = workspace.repo
    repo.prepare()
    if op == "release":
        return retention.release(repo.path, request["pin"])
    if op == "pin":
        return dict(pin=_pin(repo, request["snapshot"]))
    if op == "case-export":
        # Keep the optional local replay cache pin outside the portable format.
        from . import replay

        selections = []
        results = []
        for original in request["selections"]:
            item = dict(original)
            if "analysis_key" in item:
                key = checked(item.pop("analysis_key"))
                engine = replay.Replay(workspace)
                job = engine.jobs.envelope(key, request["snapshot"])
                _, data = engine.selection(job)
                link = item["link"]
                if (
                    data != current[1].get(link["input"])
                    or job["inputs"]["session"] != link["session"]
                    or job["inputs"]["with_predecessors"]
                    or job["inputs"]["include_ambiguous"]
                ):
                    raise Problem("snapshot_mismatch", "analysis_key", "check_request")
                manifest = engine.jobs.load(job)
                results.append(dict(kind="replay_result", key=key, sha256=digest(manifest)))
            selections.append(item)
        identity, raw = case_writer.create(
            workspace, *current, dict(request, selections=selections)
        )
        case_reader.verify(raw, identity)
        return _store(workspace, raw, identity, True, results)
    if op == "case-import":
        path = confined(workspace.capture_root, request["path"])
        expected = request.get("expected_manifest_sha256")
    else:
        identity = checked(request["manifest_sha256"])
        path = repo.path / "cases" / (identity + ".zip")
        expected = identity
    raw = case_writer._file(path, archive.MAX_PACKAGE)
    external = _sources(workspace.capture_root, request.get("sources", {}))
    result = case_reader.verify(
        raw,
        expected,
        call=workspace.native if request.get("reproduce", True) else None,
        root=repo.path,
        external=external,
    )
    if op == "case-import":
        return dict(result, stored=_store(workspace, raw, result["manifest_sha256"], False))
    if op == "case-revise":
        if "answer" in request:
            from . import question_notes

            if "note" in request:
                raise Problem("invalid_request", "note", "check_request")
            updated, raw = question_notes.revise(raw, identity, request["answer"])
        else:
            updated, raw = casefile.revise(raw, identity, request["note"])
        return _store(
            workspace,
            raw,
            updated,
            result["snapshot"] in repo.load()["snapshots"],
            retention.held_results(repo.path, identity),
        )
    if "pin" in request:
        _, _, files = casefile.unpack(raw, identity)
        pin_id = request["pin"]
        holder = retention.record(repo.path, pin_id)["holder"]
        if holder != dict(kind="case_revision", sha256=identity):
            raise Problem("pin_mismatch", "retention", "check_request")
        impact = _impact(repo, pin_id, identity, result["snapshot"], files)
        result["workspace"] = impact
        for finding in result["findings"]:
            finding["workspace_closure"] = (
                finding["closure"] if impact["outcome"] == "available" else impact["outcome"]
            )
    return result
