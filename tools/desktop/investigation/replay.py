"""Replay only inputs fixed by an existing workspace snapshot and verified job envelope."""

import os
import shutil
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from . import (
    case_writer,
    derivations,
    diff,
    drilldown,
    health,
    helpers,
    job_key,
    job_store,
    jobs,
    parts,
    records,
    renewal,
    row_outline,
    snapshots,
    transaction_rows,
    transaction_store,
)
from .common import (
    MAX_RESULT,
    Problem,
    canonical,
    checked,
    digest,
    incoming,
    read,
    read_sealed,
    seal,
    sync,
)
from .repository import file_hash, set_aside

OPERATIONS = {
    "run-job",
    "submit-job",
    "open-job",
    "verify-job",
    "job-status",
    "cancel-job",
    "evict-job",
    "recover-jobs",
    "diff-jobs",
}


def select_maps(workspace, request):
    """Copy validated, immutable map bytes into the workspace before snapshot publication."""
    if not request:
        return None
    if request == {"register_map": None}:
        return []
    if request.keys() != {"register_map"}:
        raise Problem("invalid_request", "register_map", "check_request")
    path = incoming(workspace.capture_root, request["register_map"])
    maps = workspace.repo.path / "maps"
    maps.mkdir(exist_ok=True)
    raw = case_writer._file(path, 1 << 20)
    from .casefile import checksum

    sha = checksum(raw)
    target = maps / sha
    with TemporaryDirectory(dir=maps) as temp:
        staged = Path(temp) / "candidate"
        staged.write_bytes(raw)
        workspace.native("pcap-bundle", "validate-map", staged)
        doc = read(staged)
        whole = target.is_file() and not target.is_symlink() and file_hash(target) == sha
        if not whole:
            if os.path.lexists(target):
                # The stored copy is damaged, and this is the same map.
                set_aside(workspace.repo, target)
            with staged.open("rb") as file:
                os.fsync(file.fileno())
            os.link(staged, target)
            sync(maps)
    return [dict(id=m["identifier"], version=m["version"], sha256=sha) for m in doc["maps"]]


def model(repo, snapshot):
    maps = snapshot["analysis"]["maps"]
    if not maps:
        return None
    sha = checked(maps[0]["sha256"])
    path = repo.path / "maps" / sha
    whole = path.is_file() and not path.is_symlink() and file_hash(path) == sha
    if not whole or any(m["sha256"] != sha for m in maps):
        raise Problem(
            "snapshot_dependency_missing", "register_map", "restore_dependency", missing=[sha]
        )
    return path


def _mismatch(job):
    return Problem("reproduction_mismatch", job["key"], "inspect_worker")


def _request(snapshot, datasets, request):
    link = request["link"]
    snapshots.require_snapshot(digest(snapshot), link["snapshot"], "link")
    data = health.chosen(datasets, link["input"])
    if link.keys() - {"part"} != {"snapshot", "session", "input"}:
        raise Problem("snapshot_mismatch", "input", "reopen_under_snapshot")
    options = {k: v for k, v in request.items() if k not in ("link", "snapshot")}
    if options.keys() - set(job_key.FLAGS) - {"limits"}:
        raise Problem("invalid_request", "options", "check_request")
    job = job_key.envelope(snapshot, data, link["session"], part=link.get("part"), **options)
    limits = job["limits"]
    if limits["max_bytes"] > MAX_RESULT or limits["timeout_ms"] > 120000:
        raise Problem("invalid_request", "limits", "reduce_input")
    return job


class Replay:
    def __init__(self, workspace, *, read_only=False):
        self.workspace = workspace
        self.opening_proofs = {}
        # What helpers make for the search that is running.
        self.ahead = None
        self.repo = workspace.repo
        self.jobs = jobs.Jobs(self.repo.path, self._worker, read_only=read_only)
        self.jobs.mended = lambda: renewal.note(self.repo, renewal.JOBS, "content_changed")

    def selection(self, job):
        job_key.validate(job)
        snapshot, inputs = self.repo.open_snapshot(self.repo.load(), job["snapshot"], partial=True)
        options = job["inputs"]
        for data in inputs.values():
            if data["entry"]["header_sha256"] != options["header_sha256"]:
                continue
            current = job_key.envelope(
                snapshot,
                data,
                options["session"],
                part=options.get("part"),
                limits=job["limits"],
                **{flag: options[flag] for flag in job_key.FLAGS},
            )
            if current == job:
                return snapshot, data
        problem = Problem("snapshot_mismatch", "replay-job", "reopen_under_snapshot")
        raise health.otherwise(inputs, problem)

    @contextmanager
    def exported(self, job, stage, checkpoint):
        """Write the packets of a job into a directory, with the maps, under the programs that it
        names. Yield the manifest, and what else the evidence is made from."""
        native = self.workspace.native
        options = job["inputs"]
        for role, sha in options["executables"].items():
            path = native.paths[role]
            if not path.is_file():
                raise Problem("pinned_executable_missing", role, "register_executable")
            if file_hash(path) != sha:
                raise Problem("pinned_executable_mismatch", role, "register_executable")
        snapshot, data = self.selection(job)
        path = model(self.repo, snapshot)
        point = data["entry"]["capture_point"]
        if path:
            shutil.copyfile(path, stage / "map.json")
        out = stage / "export"
        out.mkdir()
        before = native.check_space

        def poll():
            before()
            checkpoint()

        native.check_space = poll
        try:
            # The shared result carries a stable key. Each envelope separately
            # binds that result to the investigation which requested it.
            key = job["key"]
            export = drilldown.export(
                native,
                data,
                options["session"],
                key,
                out,
                part=options.get("part"),
                linked=options["with_predecessors"],
                ambiguous=options["include_ambiguous"],
            )
            checkpoint("export")
            with_maps = (
                case_writer.export_indexes(data, export),
                path,
                options["payload_bytes_omitted"],
                point if isinstance(point, str) else "local",
            )
            yield SimpleNamespace(
                snapshot=snapshot, data=data, manifest=export, folder=out, with_maps=with_maps
            )
        finally:
            native.check_space = before

    def make(self, job, stage, checkpoint):
        """Write the evidence of a job into a directory."""
        with self.exported(job, stage, checkpoint) as made:
            native, out = self.workspace.native, made.folder
            result = drilldown.replay(native, out, job["key"])
            seal(stage / "replay.json", result, native=True)
            bundles = case_writer.build(native, out, job["key"], *made.with_maps)
            seal(stage / "bundles.json", bundles, native=True)
            checkpoint("output")
            return dict(
                boundaries=result["applied_boundaries"],
                export_manifest_sha256=file_hash(out / "manifest.json"),
            )

    @contextmanager
    def packets(self, job):
        """A directory with the packets of a result, and the manifest that names their origin.
        If the result is not there, only they are written again."""
        try:
            self.jobs.load(job)
        except Problem as problem:
            if problem.code != "cache_entry_missing":
                raise
        else:
            yield self.jobs.results / job["key"] / "export"
            return
        with (
            self._scratch(job) as (stage, checkpoint),
            self.exported(job, stage, checkpoint) as made,
        ):
            yield made.folder

    @contextmanager
    def _scratch(self, job):
        """A directory for a result that is not kept, and what stops its programs in time."""
        deadline = time.monotonic_ns() + job["limits"]["timeout_ms"] * 1_000_000

        def checkpoint(_=None):
            if time.monotonic_ns() > deadline:
                raise Problem("job_time_budget", job["key"], "raise_budget")

        with TemporaryDirectory(dir=self.repo.path) as tmp:
            stage = Path(tmp) / "result"
            stage.mkdir()
            yield stage, checkpoint

    def _worker(self, job, stage, checkpoint):
        made = self.ahead.fetch(job, stage) if self.ahead else None
        return made or self.make(job, stage, checkpoint)

    def run(self, job, limits=None):
        """Make a result unless it is there. If a search named it with another digest, it is
        refused before anything is kept of it, so that the rows stay in use."""
        with self._kept(job) as rows:
            expected = rows.source(job) if rows else None
        state = self.jobs.run(job, limits=limits, expected=expected)
        if state.get("error") == "reproduction_mismatch":
            raise _mismatch(job)
        return self._sound(job, state)

    def _sound(self, job, state):
        """The state of a job, unless it failed because the files of its input are damaged."""
        if state["state"] != "failed" or state["error"] not in job_store.DAMAGE:
            return state
        name, _ = self._input(job)
        self.repo.doubt({name}, digest([job["key"], state["error"]]))
        return state

    def _input(self, job):
        """The name of the input of a job, and all inputs of its snapshot."""
        _, chosen = self.selection(job)
        _, inputs = self.repo.open_snapshot(self.repo.load(), job["snapshot"], partial=True)
        (name,) = [k for k, data in inputs.items() if data["generation"] == chosen["generation"]]
        return name, inputs

    def _told(self, result, *made):
        """An answer that rests on the inputs of some jobs."""
        return health.resting(result, *(self._input(job)[::-1] for job in made))

    def opened(self, job, wanted=None):
        """A result that is there, compared with what searches show of it."""
        manifest, result = self.read_verified(job, wanted)
        self._compare(job, manifest, result, self.jobs.results / job["key"], wanted)
        return manifest, result

    def read_verified(self, job, wanted=None):
        manifest = self.jobs.load(job)
        return manifest, self.contents(job, self.jobs.results / job["key"], wanted)

    def reopen(self, job, manifest=None):
        """Read a result. Make it again in a scratch directory if it is gone by now. Without
        a record of it, `manifest` is the digest that it had."""
        try:
            return self.opened(job)[1]
        except Problem as problem:
            if problem.code not in ("cache_entry_missing", "job_missing"):
                raise
            return self._remake(job, manifest, problem)

    def agree(self, job):
        """Read a result a second time, packet by packet, and compare it with all rows that
        searches have of it. That they have some is part of it."""
        self.reopen(job)
        with self._kept(job) as rows:
            if not rows or rows.source(job) is None:
                raise _mismatch(job)

    def _remake(self, job, manifest, problem):
        with self._kept(job) as rows:
            manifest = self.jobs.expected(job["key"]) or manifest or rows and rows.source(job)
        if manifest is None:
            raise problem
        with self._scratch(job) as (stage, checkpoint):
            made = job_store.finish(stage, job, self.make(job, stage, checkpoint))
            if not job_store.alike(digest(made), manifest):
                raise _mismatch(job)
            result = self.contents(job, stage)
            self._compare(job, made, result, stage)
            return result

    def _kept(self, job):
        """What searches keep, to look for the rows of this job. Of a result that no job made
        nothing else is known."""
        snapshot, _ = self.selection(job)
        return self._rows(snapshot, {flag: job["inputs"][flag] for flag in job_key.FLAGS})

    def _rows(self, snapshot, options):
        return transaction_store.Store(self.repo.path, snapshot, options).reader()

    def some(self, pin, most):
        """The jobs of some of the results that the searches of a snapshot keep the rows of, chosen
        at random. There are none if the rows are of another version of this program."""
        snapshot, _ = self.repo.open_snapshot(self.repo.load(), pin, partial=True)
        if snapshot["projections"]["derived"].get("transaction") != transaction_rows.identity():
            return []
        with self._rows(snapshot, dict.fromkeys(job_key.FLAGS, False)) as rows:
            keys = rows.some(most) if rows else []
        return [self.envelope(dict(snapshot=pin, key=key)) for key in keys]

    def _compare(self, job, manifest, result, folder, wanted=None):
        """Refuse a result of which searches keep something else: other rows, another word about
        lost bytes, or an outline that hides rows. One native program makes all of that, and this
        is the independent reading of the same packets, which lie in `folder`. If one bundle was
        `wanted`, only its rows are compared. What another version of this program keeps is no
        concern here."""
        snapshot, data = self.selection(job)
        if snapshot["projections"]["derived"].get("transaction") != transaction_rows.identity():
            return
        with self._kept(job) as rows:
            kept = rows and rows.get(job, data)
            if not kept:
                return
            beside = [rows.findings(job), rows.outline(job)]
        shown, source = kept
        if wanted is None:
            made, *others = helpers.rows(self, job, result, folder)
        else:
            shown = {
                name: [row for row in shown[name] if row["bundle_sha256"] == wanted]
                for name in ("rows", "exchanges", "replied", "points")
            } | dict(maps=shown["maps"])
            ids = {row["id"] for row in shown["rows"]}
            shown["maps"] = [item for item in shown["maps"] if item["row_id"] in ids]
            if not result["bundles"] and not any(shown.values()):
                return  # Nobody named this one, so it is no mismatch.
            made = transaction_rows.build(result, data)
            others = [None, row_outline.build(kept[0])]
            beside[0] = None
        same = job_store.alike(source, digest(manifest))
        same = same and canonical(shown) == canonical({name: made[name] for name in shown})
        # Another version of the program can have made these two. Then they are not used.
        for known, item in zip(beside, others, strict=True):
            same = same and (known is None or canonical(known[1]) == canonical(item))
        if not same:
            raise _mismatch(job)

    def contents(self, job, path, wanted=None):
        """The packets of a result are always verified. If one bundle is wanted, only that one
        is derived again and returned. A connection can have two thousand."""
        snapshot, data = self.selection(job)
        export = read(path / "export/manifest.json")
        origins = records.collect(data, export)
        indexes = {}
        receipts = {}
        for row in export["pins"]["receipts"]:
            n = row["member"]
            run = data["directory"] / data["runs"][str(n)]
            receipts[n] = read(run / ("member.json" if n else "receipt.json"))
            if row["source_sha256"]:
                indexes[n] = records.index(data, n)
        verification = records.verify(
            export,
            origins,
            indexes,
            receipts,
            {},
            mode="self_contained",
            session=(path / "export/session.pcapng").read_bytes(),
        )
        bundles = read_sealed(path / "bundles.json")
        if wanted is not None:
            bundles = [bundle for bundle in bundles if bundle["bundle_sha256"] == wanted]
        point = data["entry"]["capture_point"]
        mapped = model(self.repo, snapshot)
        sha = file_hash(mapped) if mapped else None
        declared = read(mapped) if mapped else None
        for bundle in bundles:
            derivations.verify(
                bundle,
                origins,
                capture_point=point if isinstance(point, str) else "local",
                map_sha256=sha,
                register_map=declared,
            )
        return dict(
            snapshot=job["snapshot"],
            key=job["key"],
            inputs=job["inputs"],
            export=export,
            replay=read_sealed(path / "replay.json"),
            bundles=bundles,
            records=verification["records"],
            digests="digests_consistent",
        )

    def shown(self, job, wanted):
        """Which transaction of its session a result shows under this digest."""
        for bundle in read_sealed(self.jobs.results / job["key"] / "bundles.json"):
            if bundle["bundle_sha256"] == wanted:
                return {k: bundle[k] for k in ("flow", "transaction")}
        return None

    def _transaction(self, job, result):
        """One transaction stays small enough to show, however busy its connection."""
        if not result["bundles"]:
            raise Problem("invalid_request", "bundle_sha256", "restart_query")
        name, _ = self._input(job)
        link = dict(snapshot=job["snapshot"], input=name, session=job["inputs"]["session"])
        if "part" in job["inputs"]:
            link["part"] = job["inputs"]["part"]
        return dict(
            {k: result[k] for k in ("state", "snapshot", "key")},
            link=link,
            verification=result["export"]["verification"],
            bundles=result["bundles"],
        )

    def envelope(self, request):
        """The recipe of a result under a snapshot. A search of a newer snapshot reuses the
        results of an older one without another record. A request that names the session, as
        each row does, works even after the record was removed to make room. It must name
        the session, and the part of it, that the key stands for."""
        key, pin = checked(request["key"]), checked(request["snapshot"])
        job = self._envelope(key, pin, request)
        if "session" in request:
            inputs = job["inputs"]
            if (inputs["session"], inputs.get("part")) != (request["session"], request.get("part")):
                raise Problem("snapshot_mismatch", "replay-job", "reopen_under_snapshot")
        return job

    def _envelope(self, key, pin, request):
        try:
            return self.jobs.envelope(key, pin)
        except Problem as problem:
            if problem.code == "job_missing":
                if "session" in request:
                    return self._rewrite(key, pin, checked(request["session"]), request.get("part"))
                snapshot, _ = self.repo.open_snapshot(self.repo.load(), pin, partial=True)
                with self._rows(snapshot, dict.fromkeys(job_key.FLAGS, False)) as rows:
                    place = rows and rows.place(key)
                if place:
                    return self._rewrite(key, pin, *place)
            if problem.code != "snapshot_mismatch":
                raise
        job = dict(self.jobs.recipe(key), snapshot=pin)
        self.selection(job)
        return job

    def _rewrite(self, key, pin, session, part):
        snapshot, inputs = self.repo.open_snapshot(self.repo.load(), pin, partial=True)
        for data in inputs.values():
            try:
                job = job_key.envelope(snapshot, data, session, part=part)
            except Problem as problem:
                if problem.code != "invalid_request":
                    raise
                continue  # Another rotation has the session.
            if job["key"] == key:
                parts.vouch(self.workspace, data, job)
                return job
        problem = Problem("snapshot_mismatch", "replay-job", "reopen_under_snapshot")
        raise health.otherwise(inputs, problem)

    def operate(self, op, request):
        if op == "job-status":
            return self.jobs.state(checked(request["key"]))
        if op == "evict-job":
            return self.jobs.evict(checked(request["key"]))
        if op == "cancel-job":
            return self.jobs.cancel(checked(request["key"]))
        if op == "recover-jobs":
            return dict(recovered=self.jobs.recover(retry=self.jobs.run))
        if op == "diff-jobs":
            old, new = (self.envelope(request[k]) for k in ("old", "new"))
            found = diff.compare(self.reopen(old), self.reopen(new))
            return self._told(found, old, new)
        if op in ("run-job", "submit-job"):
            manifest = self.repo.load()
            current = self.repo.open_snapshot(manifest, request["snapshot"], partial=True)
            job = _request(*current, request)
            parts.vouch(self.workspace, current[1][request["link"]["input"]], job)
            result = self.run(job) if op == "run-job" else self.jobs.submit(job)
            return self._told(dict(result, snapshot=job["snapshot"]), job)
        job = self.envelope(request)
        if op == "open-job":
            wanted = checked(request["bundle_sha256"]) if "bundle_sha256" in request else None
            result = self.run(job)
            if result["state"] == "complete":
                result.update(self.opened(job, wanted)[1])
                if wanted is not None:
                    result = self._transaction(job, result)
            return self._told(result, job)
        result = self._sound(job, self.jobs.verify(job))
        if result["state"] == "complete":
            checked_result = self.opened(job)[1]
            result.update(records=checked_result["records"], digests=checked_result["digests"])
        return self._told(dict(result, snapshot=job["snapshot"]), job)
