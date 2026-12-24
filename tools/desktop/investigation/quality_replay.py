"""Quality evidence from committed default replays. This module never submits a job."""

from bisect import bisect_left
from collections import Counter, defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.evidence import process
from tools.evidence.index import ChainReader

from . import job_key, replay
from .common import MAX_BYTES, MAX_DOC, Problem, canonical, check_cancel, digest, read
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


def _require(condition):
    if not condition:
        raise Problem("quality_replay_mismatch", "analysis", "check_worker")


def _active(value):
    if type(value) is not int or not 1 <= value <= 256:
        limit("active_flows", 256)


def _boundaries(file, export, active):
    chain = ChainReader(file, max_line=262144)
    cuts = []
    for wrapper, event in chain:
        if event["kind"] == "coverage.boundary":
            data = event["data"]
            _require(data["reason"] in _STREAM_REASONS)
            _require(1 <= int(data["last_frame"]) <= len(export["packets"]))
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
    _require(chain.schema == "pcap-evidence.event.v2" and chain.run_id == "quality")
    _require(config["max_active_keys"] == str(active) and config["include_payload"] is False)
    _require(complete["complete_container_read"] is True)
    _require(complete["source_sha256"] == export["sha256"])
    _require(int(complete["source_bytes"]) == int(export["bytes"]))
    _require(int(complete["packets"]) == len(export["packets"]))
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
    _require(digest(snapshot) == job["snapshot"])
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


def _id(packet):
    return packet["member"], packet["frame"]


def _evidence(bundles):
    """Join by flow and stream coordinates. Repeated transaction bundles share ranges."""
    observations, pairings, truncated = defaultdict(set), {}, {}
    for bundle in bundles:
        flow = bundle["flow"]
        pairings[flow, int(bundle["transaction"])] = bundle["pairing"]["reference"]
        for obs in bundle["observations"]:
            if obs["status"] == "truncated" and obs["witnesses"]:
                truncated[flow] = obs["witnesses"][0]
        for item in bundle["undecoded"]:
            for i in item["ranges"]:
                obs = bundle["observations"][i]
                offset = int(obs["offset"])
                key = (flow, item["direction"], item["reason"])
                observations[key].add((offset, offset + int(obs["length"]), item["reference"]))
    return {k: sorted(v) for k, v in observations.items()}, pairings, truncated


def _overlap(ranges, start, end):
    # Bundle intervals partition by byte disagreement while TCP conflicts
    # describe whole segment intersections. Their starting offsets can differ.
    pos = bisect_left(ranges, (end,))
    if pos and ranges[pos - 1][1] > start:
        return ranges[pos - 1][2]
    return None


def _witnesses(analysis, transaction):
    applications = analysis["applications"]
    for side in ("requests", "responses", "unclassified_messages"):
        for pointer in transaction.get(side, []):
            data = applications[int(pointer["application"])]["data"]
            message = data["messages"][int(pointer["message"])]
            yield from message.get("raw", message).get("packets", [])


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
                    self.cuts[_id(link)] = link["cut_bytes"]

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
        ids = sorted(set(map(_id, packets)), key=lambda p: (p[0], int(p[1])))
        links = [dict(base, member=n, frame=f) for n, f in ids] or [base]
        at = self.times[ids[0][0]][int(ids[0][1]) - 1] if ids else None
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

    def stream(self, flow, direction, stream, evidence):
        # The assembler emits a gap only between segment edges, a SYN or a FIN.
        # Empty tails and unanchored prefixes have no such range. A FIN has no
        # separate packet id in #8, so leave that edge linked at session scope.
        starts, ends = {}, {}
        for chunk in stream["chunks"]:
            start = int(chunk["offset"])
            spans = chunk["evidence"]["spans"]
            starts[start] = [spans[0]]
            ends[start + int(chunk["evidence"]["byte_length"])] = [spans[-1]]
        for conflict in stream["conflicts"]:
            start, end = int(conflict["start"]), int(conflict["end"])
            starts[start] = ends[end] = conflict["packets"]
            reason = "conflicting_capture_bytes"
            # A conflict interval may contain agreeing bytes as well.
            self.emit(
                "stream.conflict",
                reason,
                conflict["packets"],
                flow=flow,
                direction=direction,
                reference=_overlap(evidence.get((flow, direction, reason), []), start, end),
            )
        for gap in stream["gaps"]:
            reason = gap["reason"]
            if reason == "conflicting_capture_bytes":
                continue
            start, end = int(gap["start"]), int(gap["end"])
            _require(reason == "missing_capture_bytes" and start < end)
            _require(start in ends or (start == 0 and stream["anchored_by_syn"]))
            self.emit(
                "stream.gap",
                reason,
                ends.get(start, []) + starts.get(end, []),
                flow=flow,
                direction=direction,
                quantity="measured",
                length=end - start,
                reference=_overlap(evidence.get((flow, direction, reason), []), start, end),
            )

    def project(self, result):
        evidence, pairings, truncated = _evidence(result["bundles"])
        for edge in result["replay"]["applied_boundaries"]:
            packets = [] if edge["frame"] == "0" else [edge]
            self.emit(
                "coverage.boundary",
                edge["reason"],
                packets,
                member=edge["member"],
                kind=edge["kind"],
                quantity="extent_unknown"
                if edge["missing_bytes"] == "unknown" or edge["reason"] == "midstream_start"
                else "exact",
            )
        analysis = result["replay"]["analysis"]
        for flow in analysis["flows"]:
            fid = flow["id"]
            if flow["midstream"]:
                self.emit(
                    "extent",
                    "midstream_start",
                    flow["packets"][:1],
                    quantity="extent_unknown",
                    flow=fid,
                )
            if not flow["closed"]:
                self.emit(
                    "extent",
                    "unclosed_end",
                    flow["packets"][-1:],
                    quantity="extent_unknown",
                    flow=fid,
                )
            if packet := flow["uncertain_payload_packet"]:
                cut = self.cuts.get(_id(packet))
                self.emit(
                    "inferred_loss",
                    "uncertain_payload_packet",
                    [packet],
                    quantity="inferred",
                    flow=fid,
                    reference=truncated.get(fid),
                    **(dict(cut_bytes=cut) if cut else {}),
                )
            for direction, stream in enumerate(flow["streams"]):
                if stream:
                    self.stream(fid, direction, stream, evidence)
        ordinal = Counter()
        for candidate in analysis["transaction_candidates"]:
            fid = candidate["flow"]
            index = ordinal[fid]
            ordinal[fid] += 1
            reason = candidate["reason"]
            if reason == "transport_discontinuity" or reason.endswith("_may_lie_in_transport_loss"):
                self.emit(
                    "inferred_loss",
                    reason,
                    _witnesses(analysis, candidate),
                    quantity="inferred",
                    reference=pairings.get((fid, index)),
                    flow=fid,
                    transaction=index,
                )

    def supplement(self, output, export):
        _require(output["source_sha256"] == export["sha256"])
        _active(output["active_flows"])
        for event in output["boundaries"]:
            index = int(event["last_frame"]) - 1
            _require(0 <= index < len(export["packets"]) and event["reason"] in _STREAM_REASONS)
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


def results(workspace, snapshot, data, sessions):
    """The job of each session with its verified manifest and result, if it was replayed."""
    service = workspace.replays
    for session in sessions:
        check_cancel(workspace.native.flag)
        job = job_key.envelope(snapshot, data, session)
        path = workspace.repo.path / "results" / job["key"]
        if not path.exists() and not path.is_symlink():
            yield session, job, None, None
        else:
            service = service or replay.Replay(workspace)
            yield session, job, *service.read_verified(job)


def build(workspace, snapshot, data, frames, *, active_flows=None, streams=None, on_replay=None):
    """Build the replay half; streams may hold precomputed internal run_stream outputs."""
    if active_flows is not None:
        _active(active_flows)
        _require(streams is None)
    streams = streams or {}
    rows = _Rows(frames)
    manifests, supplements = [], []
    scopes = frames["sessions"]
    for session, job, manifest, result in results(workspace, snapshot, data, sorted(scopes)):
        rows.session, rows.scope, rows.key = session, scopes[session], None
        if manifest is None:
            for metric in _METRICS:
                rows.emit(metric, "not_replayed", quantity="extent_unknown", count="unknown")
            continue
        if on_replay:
            on_replay(result, data)
        rows.key = job["key"]
        manifests.append(
            dict(session=session, analysis_key=rows.key, manifest_sha256=digest(manifest))
        )
        rows.project(result)
        events = streams.get(session)
        if active_flows is not None:
            events = run_stream(workspace, snapshot, job, active_flows)
        if events is not None:
            _require(
                events["producer_sha256"] == snapshot["analysis"]["executables"]["pcap-stream"]
            )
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
    _require(streams.keys() <= {item["session"] for item in supplements})
    identity = dict(
        schema_version=1,
        builder_sha256=file_hash(Path(__file__)),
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
