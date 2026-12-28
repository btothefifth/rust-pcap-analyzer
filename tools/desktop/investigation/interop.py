"""Snapshot-bound pivots. No imported value supplies a file, executable or network address."""

import hashlib
import os
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from . import (
    drilldown,
    job_key,
    parts,
    recordings,
    replay,
    service_ports,
    session_rows,
    snapshots,
    transaction_rows,
)
from .common import MAX_DOC, Problem, canonical, check_cancel, checked, digest, need, sync
from .repository import file_hash

LINK = "pcap-evidence.evidence-link.v1"
OPERATIONS = {
    "import-observations",
    "list-observations",
    "read-observations",
    "resolve-evidence-link",
    "evidence-export",
    "read-evidence-export",
}
MAXIMA = dict(
    file_bytes=8 << 20,
    records=4096,
    candidates=256,
    rows=8192,
    output_bytes=MAX_DOC,
)


class Limits:
    def __init__(self, request, flag):
        limits = request.get("limits", {})
        need(isinstance(limits, dict) and limits.keys() <= MAXIMA.keys(), "limits")
        self.max = MAXIMA | limits
        for k, n in self.max.items():
            need(type(n) is int and 0 <= n <= MAXIMA[k], k)
        self.flag = flag
        self.size = 0

    def check(self, key, n):
        check_cancel(self.flag)
        if n > self.max[key]:
            raise Problem("interop_limit", key, "reduce_input", limit=self.max[key])

    def charge(self, row):
        self.size += len(canonical(row))
        self.check("output_bytes", self.size)


def publish(workspace, folder, suffix, raw, limits):
    limits.check("output_bytes", len(raw))
    sha = hashlib.sha256(raw).hexdigest()
    directory = workspace.repo.path / folder
    directory.mkdir(exist_ok=True)
    path = directory / (sha + suffix)
    if path.exists():
        if file_hash(path) != sha:
            raise Problem("identity_mismatch", "publication", "restore_dependency")
    else:
        with TemporaryDirectory(dir=workspace.repo.path) as tmp:
            stage = Path(tmp) / "output"
            with stage.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            workspace.native.check_space()
            check_cancel(limits.flag)
            os.rename(stage, path)
            sync(directory)
    return dict(file=path.relative_to(workspace.repo.path.parent).as_posix(), sha256=sha)


def link(
    workspace, pin, key, data, row, *, target="session", identifier=None, manifest=None, part=None
):
    body = dict(
        schema=LINK,
        workspace=digest(["local-workspace", str(workspace.repo.path)]),
        snapshot=pin,
        input=key,
        session=row["identity"],
        entry=data["entry"],
        record_sha256=digest(service_ports.without(row)),
        target=target,
        identifier=identifier,
        analysis_manifest_sha256=manifest,
    )
    if part is not None:
        body["part"] = part
    return dict(body, id=digest(body))


def projected(workspace, snapshot, data, session, manifest=None, *, part=None):
    """The rows of a connection that was decoded whole, or of a part of a long one. `manifest`
    is the digest of its result as a link names it, in case the workspace no longer has a
    record of it."""
    if snapshot["projections"]["derived"].get("transaction") != transaction_rows.identity():
        raise Problem("projection_mismatch", "transaction", "refresh")
    job = job_key.envelope(snapshot, data, session, part=part)
    parts.vouch(workspace, data, job)
    service = replay.Replay(workspace, read_only=True)
    manifest = service.jobs.expected(job["key"]) or manifest
    if manifest is None:
        return job, None, None, None
    # It may have made room for others since.
    result = service.reopen(job, manifest)
    return job, manifest, transaction_rows.build(result, data), result["bundles"]


@contextmanager
def exported(workspace, snapshot, data, session):
    """A fresh export of one session, checked record by record. It lasts as long as the block."""
    if (
        file_hash(workspace.native.paths["pcap-session"])
        != snapshot["analysis"]["executables"]["pcap-session"]
    ):
        raise Problem("pinned_executable_mismatch", "pcap-session", "register_executable")
    with TemporaryDirectory(dir=workspace.repo.path) as tmp:
        out = Path(tmp) / "export"
        out.mkdir()
        yield drilldown.export(workspace.native, data, session, digest(snapshot), out), out


def resolve(workspace, snapshot, inputs, request):
    need(request.keys() == {"snapshot", "link"}, "link")
    token = request["link"]
    need(isinstance(token, dict) and token.get("schema") == LINK, "link")
    pin = request["snapshot"]
    snapshots.require_snapshot(pin, token["snapshot"], "link")
    key = checked(token["input"])
    if key not in inputs:
        raise Problem("snapshot_mismatch", "input", "reopen_under_snapshot")
    data = inputs[key]
    session = checked(token["session"])
    row = session_rows.session(data, session)
    if row is None:
        raise Problem("unknown_session", "link", "check_request")
    target = token["target"]
    need(target in ("session", "transaction", "reference"), "target")
    uid = None if target == "session" else checked(token["identifier"])
    manifest = None if uid is None else checked(token["analysis_manifest_sha256"])
    part = None if uid is None else token.get("part")
    expected = link(
        workspace, pin, key, data, row, target=target, identifier=uid, manifest=manifest, part=part
    )
    if canonical(expected) != canonical(token):
        raise Problem("identity_mismatch", "evidence_link", "reopen_under_snapshot")
    base = dict(snapshot=pin, entry=data["entry"], session=service_ports.without(row), link=token)
    if target == "session":
        with exported(workspace, snapshot, data, session) as (export, out):
            return dict(base, export=export, manifest_sha256=file_hash(out / "manifest.json"))
    job, actual, projection, bundles = projected(
        workspace, snapshot, data, session, manifest, part=part
    )
    if actual != manifest:
        raise Problem("analysis_manifest_mismatch", "evidence_link", "restore_dependency")
    if target == "transaction":
        whole = recordings.Recordings(workspace.repo.path, inputs)
        projection = whole.adjust(key, session, projection)
        found = [r for r in projection["rows"] if r["id"] == uid]
    else:
        found = [r for b in bundles for r in b["references"] if r["sha256"] == uid]
    if not found or any(r != found[0] for r in found):
        raise Problem("identity_mismatch", "evidence_link", "reopen_under_snapshot")
    return dict(base, analysis_key=job["key"], analysis_manifest_sha256=actual, value=found[0])


def operate(workspace, op, request):
    from . import interop_export, interop_import

    if op == "list-observations":
        return interop_import.listing(workspace, request)
    if op == "read-observations":
        return interop_import.reopen(workspace, request)
    limits = Limits(request, workspace.native.flag)
    if op == "read-evidence-export":
        return interop_export.read_export(workspace, request, limits)
    pin = checked(request["snapshot"])
    snapshot, inputs = workspace.repo.open_snapshot(workspace.repo.load(), pin, partial=True)
    if op == "resolve-evidence-link":
        result = resolve(workspace, snapshot, inputs, request)
        limits.charge(result)
        return result
    if op == "import-observations":
        return interop_import.ingest(workspace, inputs, request, limits)
    need(op == "evidence-export", "operation")
    return interop_export.write_export(workspace, snapshot, inputs, request, limits)
