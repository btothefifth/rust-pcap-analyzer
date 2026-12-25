"""Quality evidence from committed default replays. This module never submits a job."""

from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple

from tools.evidence import process
from tools.evidence.index import ChainReader

from . import job_key, parts, quality_evidence, replay, transaction_rows
from .common import MAX_BYTES, MAX_DOC, Problem, canonical, check_cancel, digest, read
from .quality_evidence import require
from .quality_frames import row
from .quality_headers import limit
from .repository import file_hash

# How much of a view the parts of long connections may take.
_PARTS = MAX_DOC // 4
_METRICS = ("stream.gap", "stream.conflict", "coverage.boundary", "inferred_loss", "extent")
_STREAM_REASONS = {
    "active_state_budget",
    "reconstruction_window_budget",
    "idle_frame_boundary",
    "idle_time_boundary",
    "tracker_admission_boundary",
    "eof",
}


def _active(value):
    if type(value) is not int or not 1 <= value <= 256:
        limit("active_flows", 256)


def _boundaries(file, export, active):
    chain = ChainReader(file, max_line=262144)
    cuts = []
    for wrapper, event in chain:
        if event["kind"] == "coverage.boundary":
            data = event["data"]
            require(data["reason"] in _STREAM_REASONS)
            require(1 <= int(data["last_frame"]) <= len(export["packets"]))
            cuts.append(
                dict(
                    reason=data["reason"],
                    last_frame=data["last_frame"],
                    window_id=data["window_id"],
                    event_sha256=wrapper["event_sha256"],
                )
            )
    complete = chain.complete["data"]
    config = chain.start["data"]["config"]
    require(chain.schema == "pcap-evidence.event.v2" and chain.run_id == "quality")
    require(config["max_active_keys"] == str(active) and config["include_payload"] is False)
    require(complete["complete_container_read"] is True)
    require(complete["source_sha256"] == export["sha256"])
    require(int(complete["source_bytes"]) == int(export["bytes"]))
    require(int(complete["packets"]) == len(export["packets"]))
    return dict(
        terminal_sha256=chain.previous.hex(),
        source_sha256=complete["source_sha256"],
        active_flows=active,
        config_sha256=digest(config),
        boundaries=cuts,
    )


def run_stream(workspace, snapshot, job, active_flows):
    """Opt-in, bounded physical-interface diagnostics over one verified #20 export."""
    _active(active_flows)
    service = workspace.replays or replay.Replay(workspace)
    require(digest(snapshot) == job["snapshot"])
    service.jobs.load(job)
    source = service.jobs.results / job["key"] / "export"
    export = read(source / "manifest.json")
    native = workspace.native
    check_cancel(native.flag)
    binary = native.paths["pcap-stream"]
    producer = snapshot["analysis"]["executables"].get("pcap-stream")
    if not binary.is_file() or not producer:
        raise Problem("pinned_executable_missing", "pcap-stream", "register_executable")
    if file_hash(binary) != producer:
        raise Problem("pinned_executable_mismatch", "pcap-stream", "register_executable")
    argv = [
        str(binary),
        "analyze",
        str(source / "session.pcapng"),
        "--active-flows",
        str(active_flows),
        "--window-bytes",
        "65536",
        "--active-bytes",
        "131072",
        "--window-packets",
        "4096",
        "--source-bytes",
        str(MAX_BYTES),
        "--event-bytes",
        "262144",
        "--plugin-events",
        "256",
        "--run-id",
        "quality",
    ]
    with TemporaryDirectory(dir=workspace.repo.path) as folder:
        native.check_space()
        result = process.run(argv, Path(folder), "stream", timeout=10, max_log_bytes=8 << 20)
        check_cancel(native.flag)
        native.check_space()
        if result["status"] != "PASS":
            raise Problem("quality_stream_failed", "pcap-stream", "reduce_input")
        try:
            with Path(result["stdout"]).open("rb") as file:
                events = _boundaries(file, export, active_flows)
        except (KeyError, ValueError, TypeError) as exc:
            raise Problem("quality_stream_invalid", "pcap-stream", "check_worker") from exc
    return dict(producer_sha256=producer, **events)


class _Rows:
    def __init__(self, frames):
        self.rows = []
        self.remaining = MAX_DOC
        self.times, self.cuts = frames["frame_times"], {}
        for sample in frames["rows"]:
            if sample["scope"] != "session":
                continue
            if sample["reason"] == "snaplen_truncated_packet":
                for link in sample["links"]:
                    self.cuts[link["member"], link["frame"]] = link["cut_bytes"]

    def emit(
        self,
        metric,
        reason,
        packets=(),
        *,
        reference=None,
        member=None,
        count=1,
        quantity="exact",
        **extra,
    ):
        base = dict(session=self.session)
        if self.key:
            base["analysis_key"] = self.key
        if reference:
            base["reference"] = reference
        if member is not None:
            base["member"] = member
        links = [dict(base, member=p["member"], frame=p["frame"]) for p in packets] or [base]
        first = packets[0] if packets else None
        at = self.times[first["member"]][int(first["frame"]) - 1] if first else None
        item = row(
            "session",
            metric,
            reason,
            links,
            session=self.session,
            packet_scope=self.scope,
            bin_start_ns=at,
            count=count,
            quantity=quantity,
            **extra,
        )
        self.charge(item)
        self.rows.append(item)

    def charge(self, item):
        self.remaining -= len(canonical(item)) + 1
        if self.remaining < 0:
            limit("quality_bytes", MAX_DOC)

    def unknown(self, reason):
        """Nothing is known about some or all of the session."""
        for metric in _METRICS:
            self.emit(metric, reason, quantity="extent_unknown", count="unknown")

    def place(self, observation):
        """Add what depends on the capture and not on the replay: the time and a cut."""
        item = dict(observation)
        metric, reason, packets = (item.pop(k) for k in ("metric", "reason", "packets"))
        if reason == "uncertain_payload_packet":
            ((member, frame),) = packets
            if cut := self.cuts.get((member, frame)):
                item["cut_bytes"] = cut
        self.emit(metric, reason, [dict(member=m, frame=f) for m, f in packets], **item)

    def supplement(self, output, export):
        require(output["source_sha256"] == export["sha256"])
        _active(output["active_flows"])
        for event in output["boundaries"]:
            index = int(event["last_frame"]) - 1
            require(0 <= index < len(export["packets"]) and event["reason"] in _STREAM_REASONS)
            origin = export["packets"][index]["origin"]
            kind = "informational" if event["reason"] == "eof" else "reconstruction-limiting"
            self.emit(
                "coverage.boundary",
                event["reason"],
                [origin],
                kind=kind,
                source="physical_export_stream",
                quantity="exact" if kind == "informational" else "extent_unknown",
                window_id=event["window_id"],
                event_sha256=event["event_sha256"],
            )


class Reading(NamedTuple):
    """A replay of a whole session or of a part, and what quality_evidence found in it."""

    job: dict
    manifest_sha256: str
    findings: dict
    result: dict | None  # None if it is gone or was not needed.


class Readings:
    """Finds the replays of sessions. `kept` holds the findings of searches, also of results
    that are gone. A result that is still there is only read for them if `read` asks for it.
    `divided` names the parts of long sessions to look for. By default they are those that
    `kept` has."""

    def __init__(self, workspace, snapshot, data, *, kept=None, read=False, divided=None):
        self.workspace, self.snapshot, self.data = workspace, snapshot, data
        self.kept, self.read, self.divided = kept, read, divided
        self.service = workspace.replays
        self.jobs = (self.service or replay.Replay(workspace, read_only=True)).jobs

    def of(self, session, row):
        """The readings of a session, and whether they cover all of it."""
        check_cancel(self.workspace.native.flag)
        if parts.fits(row):
            found = self.one(session)
            return ([found], True) if found else ([], False)
        if self.divided is not None:
            chosen = self.divided.get(session, ())
        else:
            chosen = self.kept.parts(session) if self.kept else ()
        found, through = [], 0
        for part in sorted(chosen, key=lambda part: int(part["first"])):
            if reading := self.one(session, part):
                found.append(reading)
                if int(part["first"]) <= through + 1:
                    through = max(through, int(part["last"]))
        return found, through >= sum(map(int, row["packets"].values()))

    def projection(self, reading):
        """The transactions of a reading."""
        if reading.result:
            return transaction_rows.build(reading.result, self.data)
        return self.kept.get(reading.job, self.data)[0]

    def rows(self, reading):
        """The transaction rows of a reading."""
        return self.projection(reading)["rows"]

    def one(self, session, part=None):
        """The reading of a whole session or of one part. None if it was not replayed."""
        job = job_key.envelope(self.snapshot, self.data, session, part=part)
        path = self.workspace.repo.path / "results" / job["key"]
        present = path.exists() or path.is_symlink()
        # The views need the result itself of whole sessions only.
        read = self.read and present and part is None
        found = self.kept.findings(job) if self.kept and not read else None
        if found and self.jobs.agrees(job["key"], found[0]):
            return Reading(job, *found, None)
        if not present:
            return None
        self.service = self.service or replay.Replay(self.workspace)
        manifest, result = self.service.read_verified(job)
        findings = quality_evidence.findings(result, self.data)
        return Reading(job, digest(manifest), findings, result)


def build(
    workspace,
    snapshot,
    data,
    frames,
    *,
    active_flows=None,
    streams=None,
    on_replay=None,
    kept=None,
    divided=None,
):
    """Build the replay half; streams may hold precomputed internal run_stream outputs."""
    from . import semantic_search

    if active_flows is not None:
        _active(active_flows)
        require(streams is None)
    streams = streams or {}
    rows = _Rows(frames)
    manifests, supplements = [], []
    scopes = frames["sessions"]
    if active_flows is not None or streams:
        kept = None  # These need every result itself.
    readings = Readings(
        workspace, snapshot, data, kept=kept, read=on_replay is not None, divided=divided
    )
    known = semantic_search.sessions(data)
    complete = partly = 0

    def tell(session, reading):
        job, rows.key = reading.job, reading.job["key"]
        manifest = dict(
            session=session, analysis_key=rows.key, manifest_sha256=reading.manifest_sha256
        )
        if "part" in job["inputs"]:
            manifest["part"] = job["inputs"]["part"]
        rows.charge(manifest)
        manifests.append(manifest)
        for observation in reading.findings["observed"]:
            rows.place(observation)
        events = streams.get(session)
        if active_flows is not None:
            events = run_stream(workspace, snapshot, job, active_flows)
        if events is not None:
            require(events["producer_sha256"] == snapshot["analysis"]["executables"]["pcap-stream"])
            rows.supplement(events, reading.result["export"])
            supplements.append(
                dict(
                    session=session,
                    producer_sha256=events["producer_sha256"],
                    terminal_sha256=events["terminal_sha256"],
                    source_sha256=events["source_sha256"],
                    active_flows=events["active_flows"],
                    config_sha256=events["config_sha256"],
                )
            )

    room = _PARTS
    # The long ones come last. If there is too much to say about one of them, only it suffers.
    for session in sorted(scopes, key=lambda s: (not parts.fits(known[s]), s)):
        rows.session, rows.scope, rows.key = session, scopes[session], None
        found, covered = readings.of(session, known[session])
        if covered:
            complete += 1
        elif found:
            partly += 1
            rows.unknown("partly_replayed")
        else:
            rows.unknown("not_replayed")
        for reading in found if on_replay else ():
            on_replay(session, reading, partial(readings.rows, reading))
        if parts.fits(known[session]) or divided is not None:
            for reading in found:
                tell(session, reading)
            continue
        before = len(rows.rows), len(manifests), rows.remaining
        rows.remaining = granted = min(room, rows.remaining)
        try:
            for reading in found:
                tell(session, reading)
        except Problem as error:
            if error.code != "quality_limit":
                raise
            del rows.rows[before[0] :], manifests[before[1] :]
            rows.remaining, rows.key = before[2], None
            rows.unknown("too_many_findings")
        else:
            room -= granted - rows.remaining
            rows.remaining += before[2] - granted
    require(streams.keys() <= {item["session"] for item in supplements})
    identity = dict(
        schema_version=1,
        builder_sha256=digest([file_hash(Path(__file__)), quality_evidence.builder()]),
        manifests_sha256=digest(sorted(item["manifest_sha256"] for item in manifests)),
        streams=supplements,
        bin_ns=frames["bin_ns"],
    )
    return dict(
        key=digest(dict(entry=data["entry"], **identity)),
        **identity,
        manifests=manifests,
        rows=rows.rows,
        replayed=complete,
        partly_replayed=partly,
        not_replayed=len(scopes) - complete - partly,
    )
