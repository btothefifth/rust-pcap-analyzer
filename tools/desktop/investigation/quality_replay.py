"""Quality evidence from committed default replays. This module never submits a job."""

from pathlib import Path
from tempfile import TemporaryDirectory

from tools.evidence import process
from tools.evidence.index import ChainReader

from . import job_key, quality_evidence, replay
from .common import MAX_BYTES, MAX_DOC, Problem, canonical, check_cancel, digest, read
from .quality_evidence import require
from .quality_frames import row
from .quality_headers import limit
from .repository import file_hash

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
        self.remaining -= len(canonical(item)) + 1
        if self.remaining < 0:
            limit("quality_bytes", MAX_DOC)
        self.rows.append(item)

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


def results(workspace, snapshot, data, sessions, *, kept=None, read=True):
    """The job of each session with the digest of its manifest, what quality_evidence observed
    in its verified result, and the result. All but the job are None if it was not replayed.
    `kept` holds the observations of searches, also of results that are gone. A result that is
    still there is only read for them if `read` asks for it."""
    service = workspace.replays
    jobs = (service or replay.Replay(workspace, read_only=True)).jobs
    for session in sessions:
        check_cancel(workspace.native.flag)
        job = job_key.envelope(snapshot, data, session)
        path = workspace.repo.path / "results" / job["key"]
        present = path.exists() or path.is_symlink()
        found = kept.findings(job) if kept and not (read and present) else None
        if found and jobs.expected(job["key"]) == found[0]:
            yield session, job, *found, None
        elif not present:
            yield session, job, None, None, None
        else:
            service = service or replay.Replay(workspace)
            manifest, result = service.read_verified(job)
            yield session, job, digest(manifest), quality_evidence.observe(result), result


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
):
    """Build the replay half; streams may hold precomputed internal run_stream outputs."""
    if active_flows is not None:
        _active(active_flows)
        require(streams is None)
    streams = streams or {}
    rows = _Rows(frames)
    manifests, supplements = [], []
    scopes = frames["sessions"]
    if active_flows is not None or streams:
        kept = None  # These need every result itself.
    read = on_replay is not None
    found = results(workspace, snapshot, data, sorted(scopes), kept=kept, read=read)
    for session, job, manifest_sha256, observations, result in found:
        rows.session, rows.scope, rows.key = session, scopes[session], None
        if manifest_sha256 is None:
            for metric in _METRICS:
                rows.emit(metric, "not_replayed", quantity="extent_unknown", count="unknown")
            continue
        if on_replay and result is not None:
            on_replay(result, data)
        rows.key = job["key"]
        manifests.append(
            dict(session=session, analysis_key=rows.key, manifest_sha256=manifest_sha256)
        )
        for observation in observations:
            rows.place(observation)
        events = streams.get(session)
        if active_flows is not None:
            events = run_stream(workspace, snapshot, job, active_flows)
        if events is not None:
            require(events["producer_sha256"] == snapshot["analysis"]["executables"]["pcap-stream"])
            rows.supplement(events, result["export"])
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
        replayed=len(manifests),
        not_replayed=len(frames["sessions"]) - len(manifests),
    )
