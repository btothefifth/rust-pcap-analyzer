"""What the replay of a session says about lost, repeated and unseen bytes.

It follows from the result alone. So it can be kept when the result makes room for others,
and a view of many sessions does not have to read each of them again."""

import hashlib
from bisect import bisect_left
from collections import Counter, defaultdict
from functools import cache
from pathlib import Path

from .common import Problem


@cache
def builder():
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def require(condition):
    if not condition:
        raise Problem("quality_replay_mismatch", "analysis", "check_worker")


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


class _Observations:
    def __init__(self):
        self.found = []

    def emit(self, metric, reason, packets=(), **details):
        ids = sorted({(p["member"], p["frame"]) for p in packets}, key=lambda p: (p[0], int(p[1])))
        self.found.append(dict(details, metric=metric, reason=reason, packets=list(map(list, ids))))

    def stream(self, flow, direction, stream, evidence):
        # A gap lies between captured bytes, or a SYN, a FIN or an acknowledgment proves
        # its edge. Those have no packet id here, so such an edge is linked to the
        # session.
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
            require(reason == "missing_capture_bytes" and start < end)
            require(not any(start < at < end for at in (*starts, *ends)))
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
                self.emit(
                    "inferred_loss",
                    "uncertain_payload_packet",
                    [packet],
                    quantity="inferred",
                    flow=fid,
                    reference=truncated.get(fid),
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


def observe(result):
    """One item for each finding, with the packets that show it."""
    observations = _Observations()
    observations.project(result)
    return observations.found
