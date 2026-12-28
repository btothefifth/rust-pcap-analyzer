"""How many packets the files of a recorder have, from when to when they are, and what the recorder
says about its losses.

The counts of a file are kept with it, in the store of its input. The totals are made from the
files that are there, in the order of the recording. So neither the order in which files came
nor the loss of the follower's notes changes them.

A recorder counts the packets it lost from its start and writes the sum so far into every file.
A smaller number than before therefore means that it was started again. There are two counts for
each interface, and one lost packet can be in both. So a sum of the two could be too high, and the
larger one is the least that was lost.
"""

from typing import NamedTuple

from . import recorder

COUNTERS = ("ifdrop", "osdrop")


class Totals(NamedTuple):
    packets: int
    cut: int
    # Files that were imported without their counts, by hand or by an earlier version.
    uncounted: int
    dropped: dict | None


def _all(which, survey, name):
    """A time that every interface has to say."""
    said = [row.get(name) for row in survey["interfaces"]]
    return None if None in said else which(said, key=int)


def of(survey):
    """What to keep of a survey beside the file. An interface without a count is left out."""
    rows = []
    for (section, _, kind), row in zip(
        recorder.interfaces(survey), survey["interfaces"], strict=True
    ):
        said = {name: row["isb_" + name] for name in COUNTERS}
        if any(value is not None for value in said.values()):
            name, link_type, nth = kind
            rows.append(dict(section=section, name=name, link_type=link_type, nth=nth, **said))
    timed = survey["packets_without_timestamp"] == "0"
    return dict(
        packets=survey["packets"],
        cut=survey["packets_cut_by_snaplen"],
        interfaces=rows,
        first_ns=survey["first_timestamp_ns"] if timed else None,
        last_ns=survey["last_timestamp_ns"] if timed else None,
        began_ns=_all(min, survey, "isb_starttime_ns"),
        ended_ns=_all(max, survey, "isb_endtime_ns"),
    )


def _kinds(header):
    seen = {}
    for row in header["interfaces"]:
        kind = (row["name"], row["link_type"])
        nth = seen[kind] = seen.get(kind, -1) + 1
        yield (*kind, nth)


class _Losses:
    """What the recorder said about one interface."""

    def __init__(self):
        self.now = {}
        self.place = None
        self.before = 0
        self.restarts = 0

    def hear(self, place, said):
        """Take the next report. Return the counts that fell since the last one."""
        fell = {name: self.now[name] for name in said if said[name] < self.now.get(name, 0)}
        if fell:
            self.before += max(self.now.values())
            self.restarts += 1
            self.now = {}
        self.now |= said
        self.place = place
        return fell

    def view(self, kind):
        name, link_type, nth = kind
        return dict(
            interface=name,
            link_type=link_type,
            nth=nth,
            **{counter: self.now.get(counter) for counter in COUNTERS},
            place=self.place,
            restarts=self.restarts,
            packets=self.before + max(self.now.values()) if self.now else None,
        )


def totals(inputs, shown):
    """Add up the files of a recording. `inputs` has them in the order of the recording."""
    packets = cut = uncounted = 0
    losses, restarts = {}, {}
    for one in inputs:
        for kind in _kinds(one.data["declared"]["header"]):
            losses.setdefault(kind, _Losses())
        for n, (place, row) in enumerate(zip(one.places, one.data["objects"], strict=True), 1):
            if row["status"] == "gap":
                continue
            if (found := one.data.get("figures", {}).get(n)) is None:
                uncounted += 1
                continue
            packets += int(found["packets"])
            cut += int(found["cut"])
            for told in found["interfaces"]:
                kind = told["name"], told["link_type"], told["nth"]
                said = {name: int(told[name]) for name in COUNTERS if told[name] is not None}
                fell = losses.setdefault(kind, _Losses()).hear(place, said)
                for name, before in fell.items():
                    restarts.setdefault((place, told["section"]), []).append(
                        dict(interface=kind[0], counter=name, before=before, after=said[name])
                    )
    dropped = None
    if any(one.now for one in losses.values()):
        rows = [one.view(kind) for kind, one in losses.items()]
        again = [dict(place=place, fell=fell) for (place, _), fell in restarts.items()]
        dropped = dict(
            packets=sum(row["packets"] or 0 for row in rows),
            interfaces=rows,
            restarts=dict(count=len(again), latest=again[: -shown - 1 : -1]),
        )
    return Totals(packets, cut, uncounted, dropped)
