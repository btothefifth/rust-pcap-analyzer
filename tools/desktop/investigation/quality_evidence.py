"""What the replay of a session, or of a part of it, says about lost, repeated and unseen bytes.

It follows from the result alone. So it can be kept when the result makes room for others,
and a view of many sessions does not have to read each of them again."""

import hashlib
from bisect import bisect_left
from collections import Counter, defaultdict
from functools import cache
from pathlib import Path

from . import part_streams, transaction_rows
from .common import Problem, digest


@cache
def builder():
    files = (__file__, part_streams.__file__, transaction_rows.__file__)
    return digest([hashlib.sha256(Path(path).read_bytes()).hexdigest() for path in files])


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


def _held(stream, starts, ends):
    """The runs of captured bytes, each with the packets of its first and of its last byte."""
    pieces = [
        (int(c["offset"]), int(c["offset"]) + int(c["evidence"]["byte_length"]))
        for c in stream["chunks"]
    ]
    pieces.extend((int(c["start"]), int(c["end"])) for c in stream["conflicts"])
    runs = []
    for start, end in sorted(pieces):
        if runs and start <= runs[-1][1]:
            runs[-1][1] = max(end, runs[-1][1])
        else:
            runs.append([start, end])
    return [[str(a), str(b), _ids(starts[a]), _ids(ends[b])] for a, b in runs]


class _Share:
    """What a part of a long connection tells and its neighbors do not. All of them show
    some of the same packets."""

    def __init__(self, export):
        part = export["part"]
        self.begins = part["first"] == "1"
        self.ends = not part["continues"]
        self.told = int(part["previous_last_frame"])
        origins = (packet["origin"] for packet in export["packets"])
        self.shown = [(o["member"], int(o["frame"])) for o in origins]
        self.places = {origin: n for n, origin in enumerate(self.shown, 1)}
        if self.ends and self.told == len(self.shown):
            # The part before this one shows the end of the connection as well.
            self.told += 1

    def _place(self, member, frame):
        """A file and a packet that was left out count as the packet that follows them."""
        at = member, int(frame)
        return self.places.get(at) or bisect_left(self.shown, at) + 1

    def holds(self, reason, packets):
        """The first part that shows all packets of an observation tells it."""
        if reason == "midstream_start" and not self.begins:
            return False
        if reason == "unclosed_end" and not self.ends:
            return False
        return not packets or max(self._place(*p) for p in packets) > self.told


def _ids(packets):
    ids = {(p["member"], p["frame"]) for p in packets}
    return [list(p) for p in sorted(ids, key=lambda p: (p[0], int(p[1])))]


class _Observations:
    def __init__(self, export):
        self.export = export
        self.share = _Share(export) if "part" in export else None
        self.found = []
        # What a part holds of each stream. Only its neighbors tell where all gaps end.
        self.streams = []

    def emit(self, metric, reason, packets=(), *, at=None, reported=False, **details):
        """`at` is where it happened, if no packet shows it."""
        ids = _ids(packets)
        place = ids if at is None else _ids([at])
        if reported or self.share is None or self.share.holds(reason, place):
            found = dict(details, metric=metric, reason=reason, packets=ids)
            self.found.append(found)

    def stream(self, flow, direction, stream, evidence):
        fid = flow["id"]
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
                flow=fid,
                direction=direction,
                reference=_overlap(evidence.get((fid, direction, reason), []), start, end),
            )
        gaps = []
        for gap in stream["gaps"]:
            reason = gap["reason"]
            if reason == "conflicting_capture_bytes":
                continue
            start, end = int(gap["start"]), int(gap["end"])
            require(reason == "missing_capture_bytes" and start < end)
            require(not any(start < at < end for at in (*starts, *ends)))
            reference = _overlap(evidence.get((fid, direction, reason), []), start, end)
            gaps.append([str(start), str(end), reference])
            if self.share is None:
                self.emit(
                    "stream.gap",
                    reason,
                    ends.get(start, []) + starts.get(end, []),
                    flow=fid,
                    direction=direction,
                    quantity="measured",
                    length=end - start,
                    reference=reference,
                )
        if self.share:
            told = dict(
                flow=fid,
                direction=direction,
                resumes=part_streams.resumes(self.export, flow),
                base=stream["base_sequence"],
                gaps=gaps,
                held=_held(stream, starts, ends),
            )
            self.streams.append(told)

    def project(self, result):
        evidence, pairings, truncated = _evidence(result["bundles"])
        for edge in result["replay"]["applied_boundaries"]:
            packets = [] if edge["frame"] == "0" else [edge]
            self.emit(
                "coverage.boundary",
                edge["reason"],
                packets,
                at=edge,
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
                    self.stream(flow, direction, stream, evidence)
        ordinal = Counter()
        for candidate in analysis["transaction_candidates"]:
            fid = candidate["flow"]
            index = ordinal[fid]
            ordinal[fid] += 1
            reason = candidate["reason"]
            if self.share and (fid, index) not in pairings:
                continue  # Another part reports these messages.
            if reason == "transport_discontinuity" or reason.endswith("_may_lie_in_transport_loss"):
                self.emit(
                    "inferred_loss",
                    reason,
                    _witnesses(analysis, candidate),
                    reported=True,
                    quantity="inferred",
                    reference=pairings.get((fid, index)),
                    flow=fid,
                    transaction=index,
                )


def _read(result):
    try:
        observations = _Observations(result["export"])
        observations.project(result)
    except (KeyError, IndexError, ValueError, TypeError, AttributeError) as exc:
        raise Problem("quality_replay_mismatch", "analysis", "check_worker") from exc
    return observations


def observe(result):
    """One item for each finding, with the packets that show it."""
    return _read(result).found


def findings(result, data, opening=None):
    """What the views of a whole capture need of a result. It is a small part of its size.
    `opening` tells whether its first packet opened the connection, if a search found out."""
    read = _read(result)
    return dict(
        observed=read.found,
        streams=read.streams,
        opening=opening,
        **transaction_rows.services(result, data),
    )
