"""Workspace ownership and retention for portable evidence.

Only the workspace owner may publish, release pins or remove objects. Package
verification reads stored members independently of the search projection.
"""

import struct
import zipfile
import zlib
from pathlib import Path

from . import (
    archive,
    case_reader,
    case_writer,
    casefile,
    closure,
    health,
    retention,
    rotation,
)
from .common import MAX_DOC, MIB, Problem, check_cancel, checked, confined, digest, incoming
from .repository import file_hash

OPERATIONS = {
    "case-export",
    "case-import",
    "case-list",
    "case-preview",
    "case-revise",
    "case-verify",
    "pin",
    "release",
}
LISTED = 50
NOTE = 20000
# What a damaged file or directory of files can raise.
_UNREADABLE = (
    Problem,
    zipfile.BadZipFile,
    zlib.error,
    struct.error,
    OSError,
    EOFError,
    RuntimeError,
    ValueError,
    LookupError,
    TypeError,
    AttributeError,
)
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


def dependencies(repo, snapshot_id, *, every=False):
    """Resolve the exact ledger files behind a snapshot, never search files.

    Of a rotation this names only the last step, which has the digest of the one before it
    and so of every file. All of them would exceed the limit of a pin after 800 captures."""
    versions = repo.load()["snapshots"].get(snapshot_id)
    if not versions:
        raise Problem("snapshot_dependency_missing", "snapshot", "restore_dependency")
    from . import topology

    doc = topology.load(repo, repo.record("snapshots", snapshot_id))
    if doc:
        sha = digest(doc)
        yield "annotation_revision", sha, sha, topology.revision_path(repo, doc["revision"])
    for key, version in versions.items():
        yield (
            "version_binding",
            version,
            version,
            repo.path / "datasets" / version / "descriptor.json",
        )
        data, _ = repo.examined(key, version)
        if data is None:
            continue  # Its digest stands for all that it names, also while nobody can read it.
        folder = data["directory"]
        if "step" in data and not (every and "objects" in data):
            name, sha = rotation.head(data)
            yield "declaration", digest([version, name]), sha, folder / name
            continue
        for item in data["objects"]:
            if item["sha256"]:
                path = folder / "sources" / f"{item['member']}.pcap"
                yield "object_version", digest(item["object"]), item["sha256"], path
        for name, sha in data["dependencies"].items():
            kind = KINDS.get(Path(name).name, "history_page")
            if name.startswith("steps/"):
                kind = "declaration"  # A step holds the declared members that it added.
            yield kind, digest([version, name]), sha, folder / name


EXTENSION_KINDS = {
    "annotations": "annotation_revision",
    "correlation": "correlation_result",
    "baseline": "anomaly_run",
}


def _attachment_kind(category, files, index, sha):
    if category in ("baseline", "correlation"):
        from . import baseline_rules, sensors

        doc = casefile.document(files, f"findings/{index}/attachments/{sha}")
        if category == "correlation":
            return sensors.KINDS[doc["schema"]] if "schema" in doc else None
        if doc.get("schema") == baseline_rules.RULES:
            return "rule_set"
    if category == "annotations":
        from . import topology

        doc = casefile.document(files, f"findings/{index}/attachments/{sha}")
        if isinstance(doc, dict) and doc.get("schema") == topology.EXCERPT:
            # It is only in the case. The revision behind it has a pin from the snapshot.
            return None
    return EXTENSION_KINDS[category]


def _pin(repo, snapshot, identity=None, files=None, findings=(), results=()):
    # A pin stays what it is, whatever happens to the files. But a new one would not name the files
    # of an input without a record, and nothing in it would say so.
    if unnamed := _unnamed(repo, snapshot):
        raise health.refusal(unnamed)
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
                kind = _attachment_kind(category, files, index, sha)
                if kind is None:
                    continue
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


def _impact(repo, pin_id, identity, snapshot, files):
    available = {("case_revision", identity): identity}
    behind = {}
    path = repo.path / "snapshots" / snapshot
    if path.is_file():
        available["snapshot", snapshot] = file_hash(path)
    # A discarded snapshot leaves its released dependencies to be listed as missing.
    if snapshot in repo.load()["snapshots"]:
        for kind, key, sha, path in dependencies(repo, snapshot, every=True):
            if path.is_file():
                available[kind, key] = file_hash(path)
            behind[kind, key] = sha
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

    # Name each file that is gone, and not only the step that the pin names for all of them.
    return retention.impact(repo.path, pin_id, lookup, behind)


def _reading(repo, manifest, files):
    """What this workspace says now of the captures that a case was made from."""
    state, pin = repo.load(), manifest["snapshot"]
    if pin not in state["snapshots"]:
        return {}
    _, inputs = repo.open_snapshot(state, pin, partial=True)
    names = {row["link"]["input"] for row in manifest["findings"]}
    # A timeline rests on these too.
    names |= {Path(name).stem for name in files if name.startswith("coverage/")}
    return health.unread(inputs, names)


def _unnamed(repo, snapshot):
    """The reports on the inputs whose record does not say which files belong to them."""
    state = repo.load()
    versions = state["snapshots"].get(snapshot, {})
    lost = {key: v for key, v in versions.items() if repo.examined(key, v)[0] is None}
    return repo.health(state, lost)


def _held(repo, kind="case_revision"):
    """The pin in force of each case, or of each snapshot that has one of its own."""
    return {
        record["holder"]["sha256"]: pin_id
        for pin_id, record in retention.active(repo.path)
        if record["holder"]["kind"] == kind
    }


def _store(workspace, raw, identity, local, results=()):
    repo = workspace.repo
    directory = repo.path / "cases"
    directory.mkdir(exist_ok=True)
    path = directory / (identity + ".zip")
    if path.exists() and case_writer._file(path, archive.MAX_PACKAGE) != raw:
        raise Problem("identity_mismatch", "case", "inspect_workspace")
    check_cancel(workspace.native.flag)
    pin_id, said = None, {}
    if local:
        _, manifest, files = casefile.unpack(raw, identity)
        said = casefile.unread(manifest)
        # The same case can come from a session and from a search. One pin is enough, and
        # another one with other results would be refused.
        pin_id = _held(repo).get(identity) or _pin(
            repo, manifest["snapshot"], identity, files, manifest["findings"], results
        )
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
        **said,
    )


def _read(path, name):
    """The manifest of a stored case and one other member, both checked. The rest is not read."""
    casefile.require(path.is_file() and not path.is_symlink(), path.name)
    with zipfile.ZipFile(path) as package:
        found = [package.getinfo(name) for name in (casefile.MANIFEST, name)]
        casefile.require(
            all(item.compress_type == 0 and item.file_size <= MAX_DOC for item in found), path.name
        )
        files = {item.filename: package.read(item) for item in found}
    casefile.require(casefile.checksum(files[casefile.MANIFEST]) == path.stem, path.name)
    return casefile.document(files, casefile.MANIFEST), files


def snapshots_of(repo):
    """The saved cases by name, each with the snapshot that it was made from, or None if nobody
    can read which."""
    for path in sorted((repo.path / "cases").glob("*.zip")):
        try:
            manifest, files = _read(path, "snapshot.json")
            snapshot = casefile.document(files, "snapshot.json")
            casefile.require(digest(snapshot) == manifest["snapshot"], path.name)
        except _UNREADABLE:
            snapshot = None
        yield path.relative_to(repo.path).as_posix(), snapshot


def _saved(path, kept):
    """What a stored case says it holds. Only its manifest and note are read and checked."""
    manifest, files = _read(path, "note.txt")
    casefile.check(manifest, files["note.txt"])
    note = files["note.txt"].decode()
    return dict(
        previous=manifest["previous"],
        snapshot=manifest["snapshot"],
        snapshot_kept=manifest["snapshot"] in kept,
        mode=manifest["mode"],
        note=note[:NOTE],
        note_cut=len(note) > NOTE,
        findings=[
            dict(
                link=item["link"],
                bundle_sha256=item["bundle_sha256"],
                pairing=item["pairing"],
                closure=item["closure"],
                cites=sorted(closure.EXTENSIONS & item["extensions"].keys()),
            )
            for item in manifest["findings"]
        ],
    )


def listed(workspace, request):
    """The saved cases, the latest first. `case-verify` checks one of them."""
    repo, offset = workspace.repo, request.get("offset", 0)
    if request.keys() - {"offset"} or type(offset) is not int or offset < 0:
        raise Problem("invalid_request", "case-list", "check_request")
    found = [(p.lstat().st_mtime_ns, p.name, p) for p in (repo.path / "cases").glob("*.zip")]
    kept, pins = repo.load()["snapshots"], _held(repo)
    rows = []
    for saved, _, path in sorted(found, reverse=True)[offset : offset + LISTED]:
        check_cancel(workspace.native.flag)
        row = dict(
            manifest_sha256=path.stem,
            file=path.relative_to(repo.path.parent).as_posix(),
            bytes=path.lstat().st_size,
            saved_ns=str(saved),
            pin=pins.get(path.stem),
        )
        try:
            row.update(_saved(path, kept))
        except _UNREADABLE as exc:
            # The others can still be used.
            code = exc.code if isinstance(exc, Problem) else "invalid_case"
            row |= dict(older=True) if code == "case_older_format" else dict(damaged=code)
        rows.append(row)
    following = offset + len(rows)
    return dict(
        cases=rows, total=len(found), next_offset=following if following < len(found) else None
    )


def _sources(root, bindings):
    if not isinstance(bindings, dict) or len(bindings) > 64:
        raise Problem("invalid_request", "sources", "check_request")

    def resolve(obj):
        name = bindings.get(digest(obj))
        if name is None:
            return None
        path = incoming(root, name)
        return case_writer._file(path, 16 * MIB) if path.is_file() else None

    return resolve


def searched(request):
    """Whether an export is from a search. Its result can be gone, and then it is made again."""
    items = request.get("selections")
    return isinstance(items, list) and any(
        isinstance(item, dict) and "analysis_key" in item for item in items
    )


def operate(workspace, op, request, current=None):
    repo = workspace.repo
    repo.prepare()
    if op == "case-list":
        return listed(workspace, request)
    if op == "release":
        return retention.release(repo.path, request["pin"])
    if op == "pin":
        held = _held(repo, "snapshot").get(checked(request["snapshot"]))
        found = dict(pin=held or _pin(repo, request["snapshot"]))
        return health.told(found, current[1])
    if op in ("case-export", "case-preview"):
        # Keep the optional local replay cache pin outside the portable format.
        from . import replay

        selections = []
        results = []
        for original in request["selections"]:
            item = dict(original)
            if "analysis_key" in item:
                key, link = checked(item.pop("analysis_key")), item["link"]
                if workspace.replays is None:
                    workspace.replays = replay.Replay(workspace)
                engine = workspace.replays
                named = {k: link[k] for k in ("session", "part") if k in link}
                job = engine.envelope(dict(named, key=key, snapshot=request["snapshot"]))
                _, data = engine.selection(job)
                if (
                    data != current[1].get(link["input"])
                    or job["inputs"]["with_predecessors"]
                    or job["inputs"]["include_ambiguous"]
                ):
                    raise Problem("snapshot_mismatch", "analysis_key", "check_request")
                # The result can be gone since the search showed it. Then it is made again.
                made = engine.run(job)
                if made["state"] != "complete":
                    raise Problem("case_selection", "analysis_key", "repeat_query", replay=made)
                # What a case holds is what the search showed, or there is no case.
                manifest, _ = engine.opened(job, item.get("bundle_sha256"))
                # The same transaction has another digest in a result than in the snapshot.
                shown = engine.shown(job, item.get("bundle_sha256"))
                if shown:
                    del item["bundle_sha256"]
                    item["transaction"] = shown
                results.append(dict(kind="replay_result", key=key, sha256=digest(manifest)))
            selections.append(item)
        request = dict(request, selections=selections)
        if op == "case-preview":
            # The same code makes the case, and nothing of it stays here.
            _, _, contents = case_writer.create(workspace, *current, request, preview=True)
            names = [item["link"]["input"] for item in selections]
            return contents | dict(snapshot=request["snapshot"], **health.unread(current[1], names))
        identity, raw, contents = case_writer.create(workspace, *current, request)
        findings = case_reader.verify(raw, identity)["findings"]
        stored = _store(workspace, raw, identity, True, results)
        stored |= dict(closures=[item["closure"] for item in findings], contents=contents)
        return stored
    if op == "case-import":
        path = incoming(workspace.capture_root, request["path"])
        expected = request.get("expected_manifest_sha256")
    else:
        identity = checked(request["manifest_sha256"])
        path = repo.path / "cases" / (identity + ".zip")
        expected = identity
    if not path.is_file():
        raise Problem("case_missing", path.name, "check_request")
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
            updated, raw = question_notes.revise(workspace, raw, identity, request["answer"])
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
        _, manifest, files = casefile.unpack(raw, identity)
        pin_id = request["pin"]
        holder = retention.record(repo.path, pin_id)["holder"]
        if holder != dict(kind="case_revision", sha256=identity):
            raise Problem("pin_mismatch", "retention", "check_request")
        impact = _impact(repo, pin_id, identity, result["snapshot"], files)
        result["workspace"] = impact | _reading(repo, manifest, files)
        for finding in result["findings"]:
            finding["workspace_closure"] = (
                finding["closure"] if impact["outcome"] == "available" else impact["outcome"]
            )
    return result
