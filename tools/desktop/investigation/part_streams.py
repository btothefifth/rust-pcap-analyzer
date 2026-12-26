"""Where the bytes of a long connection lie, from the replays of its parts.

Each part counts its bytes from the first one that it holds, and shows a loss only between
packets of its own. The TCP sequence numbers relate these counts to each other, and so tell
which of them show the same loss, and what was lost between the last packet of one part and
the first of the next."""

from typing import NamedTuple


class Positions:
    """Turns sequence numbers, which begin again after 4 GiB, into positions."""

    def __init__(self):
        self.last = {}

    def of(self, direction, sequence):
        last = self.last.get(direction, sequence)
        position = last + (sequence - last + 2**31) % 2**32 - 2**31
        self.last[direction] = position
        return position


def resumes(export, flow):
    """Whether a flow of a part goes on from the part before. Neighbors share some packets."""
    if "part" not in export:
        return False
    first = flow["packets"][0]
    shared = export["packets"][: int(export["part"]["first_frame"]) - 1]
    return any(
        (origin["member"], origin["frame"]) == (first["member"], first["frame"])
        for origin in (packet["origin"] for packet in shared)
    )


class Gap(NamedTuple):
    direction: int
    length: int
    flow: str
    # The replays that show the bytes before and after it: their key, the evidence of the
    # gap in this replay, if any, and the packets.
    edges: list


class _Stream:
    """One direction of a connection."""

    def __init__(self, direction):
        self.direction = direction
        self.held, self.gaps = [], []

    def add(self, key, at, told):
        for start, end, first, last in told["held"]:
            self.held.append((at + int(start), at + int(end), (key, first), (key, last)))
        for start, end, reference in told["gaps"]:
            self.gaps.append((at + int(start), at + int(end), key, told["flow"], reference))

    def lost(self):
        """What no part holds. One of two parts that share packets may hold a repetition."""
        runs = []
        for start, end, first, last in sorted(self.held, key=lambda run: run[0]):
            if not runs or start > runs[-1][1]:
                runs.append([start, end, first, last])
            elif end > runs[-1][1]:
                runs[-1][1], runs[-1][3] = end, last
        begins = [start for start, *_ in (*self.held, *self.gaps)]
        ends = [end for _, end, *_ in (*self.held, *self.gaps)]
        if not begins:
            return
        at, before = min(begins), None
        for start, end, first, last in [*runs, (max(ends), max(ends), None, None)]:
            if start > at:
                yield self._gap(at, start, before, first)
            at, before = max(at, end), last

    def _gap(self, start, end, before, after):
        shown = [gap for gap in self.gaps if gap[0] < end and start < gap[1]]
        references = {}
        for _, _, key, _, reference in shown:
            references[key] = references.get(key) or reference
        edges = [(key, references.get(key), ids) for key, ids in filter(None, (before, after))]
        if not edges:
            # Neither edge has a packet with bytes. Then a part showed it.
            edges = [(shown[0][2], references[shown[0][2]], [])]
        return Gap(self.direction, end - start, shown[0][3] if shown else None, edges)


def gaps(told):
    """The lost bytes of a connection. `told` has for each part, in their order, the part, the
    key of its replay and what quality_evidence found of its streams."""
    streams, open_ones, positions, through = [], {}, Positions(), 0
    for part, key, found in told:
        if int(part["first"]) > through + 1:
            open_ones, positions = {}, Positions()  # Nothing is known about what lies between.
        through = max(through, int(part["last"]))
        for item in found:
            direction = item["direction"]
            if not item["resumes"]:
                open_ones.pop(direction, None)
                positions.last.pop(direction, None)
            if direction not in open_ones:
                open_ones[direction] = _Stream(direction)
                streams.append(open_ones[direction])
            if item["base"] is not None:  # A part can hold packets without data only.
                at = positions.of(direction, int(item["base"]))
                open_ones[direction].add(key, at, item)
    for stream in streams:
        yield from stream.lost()


def outside(spans, told):
    """What of `spans` lies in none of `told`."""
    told, left = sorted(told), []
    for start, end in spans:
        for a, b in told:
            if a >= end:
                break
            if a > start:
                left.append((start, a))
            start = max(start, b)
        if start < end:
            left.append((start, end))
    return left


class _Undecoded:
    """The bytes of one flow that could not be decoded, over the parts that show it."""

    def __init__(self):
        self.positions = Positions()
        self.bases, self.told, self.here = {}, {}, {}

    def enter(self, flow):
        for place, spans in self.here.items():
            self.told.setdefault(place, []).extend(spans)
        self.here = {}
        self.bases = {
            direction: self.positions.of(direction, int(stream["base_sequence"]))
            for direction, stream in enumerate(flow["streams"])
            if stream and stream["base_sequence"] is not None
        }


class Regions:
    """The bytes of a connection that its parts could not decode."""

    def __init__(self):
        self.flows, self.through = {}, 0

    def enter(self, result):
        """Go on with the next part."""
        part = result["inputs"].get("part", dict(first="1", last="0"))
        flows = result["replay"]["analysis"]["flows"]
        going_on = [flow["id"] for flow in flows if resumes(result["export"], flow)]
        # They are the last ones of the part before, if that part was read.
        before, skipped = {}, len(self.flows) - len(going_on)
        if int(part["first"]) <= self.through + 1 and skipped >= 0:
            before = dict(zip(going_on, [*self.flows.values()][skipped:], strict=True))
        self.through = int(part["last"])
        self.flows = {flow["id"]: before.get(flow["id"]) or _Undecoded() for flow in flows}
        for flow in flows:
            self.flows[flow["id"]].enter(flow)

    def new(self, bundle, region):
        """Whether a part before this one did not show some of these bytes."""
        flow = self.flows[str(bundle["flow"])]
        place = region["direction"], region["reason"]
        spans = []
        for index in region["ranges"]:
            seen = bundle["observations"][index]
            start = flow.bases[region["direction"]] + int(seen["offset"])
            spans.append((start, start + int(seen["length"])))
        flow.here.setdefault(place, []).extend(spans)
        return bool(outside(spans, flow.told.get(place, ())))
