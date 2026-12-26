"""What a search over the connections of a capture cannot see: packets that belong to no
connection, messages over UDP, and times of which there is no recording."""

from collections import Counter
from ipaddress import ip_address

from . import service_ports, unassigned, views

MINUTE = 60 * 10**9
# The ports of VXLAN and Geneve. The index looks into these tunnels, and one that it could not read
# stays a session over UDP.
_TUNNELS = {4789, 6081}
# What the page sends for a period without a beginning or an end lies far beyond this.
_FAR = 2**100


class Late(Exception):
    """The search has no more time."""


def untimed(row):
    """Whether some packets of a session have no time, so that a period cannot exclude it."""
    return (
        bool(int(row["packets_without_timestamp"]))
        or row["first_timestamp_ns"] is None
        or row["last_timestamp_ns"] is None
    )


def _joined(spans):
    result = []
    for first, last in sorted(spans):
        if result and first <= result[-1][1]:
            result[-1][1] = max(last, result[-1][1])
        else:
            result.append([first, last])
    return result


def unrecorded(spans, window):
    """The stretches of a period without a recording. A capture begins with its first packet and
    ends with its last one, so a stretch of less than a minute says nothing, unless it is the
    whole period."""
    start, end = window
    recorded = _joined(spans)
    before = [None, *(last for _, last in recorded)]
    after = [*(first for first, _ in recorded), None]
    result = []
    for begin, until in zip(before, after, strict=True):
        # A period begins with its first moment and ends before its last one.
        first = start if begin is None else max(start, begin + 1)
        last = end if until is None else min(end, until)
        whole = (first, last) == (start, end)
        # Nobody who leaves an end open asks for all of the past or of the future.
        if (first < -_FAR or last > _FAR) and not whole:
            continue
        short = None not in (begin, until) and until - begin < MINUTE
        if whole or not short and last - first >= MINUTE:
            result.append((None if first < -_FAR else first, None if last > _FAR else last))
    return result


class _Pairs:
    """The two ends of some connections."""

    def __init__(self):
        self.ends, self.addresses = set(), set()

    def add(self, ends):
        self.ends.add(frozenset(ends))
        self.addresses.add(frozenset(address for address, _ in ends))

    def can_have(self, flow):
        """Whether packets can be of one of these, as far as they tell."""
        if flow.source is None:
            return bool(self.ends)
        if flow.source_port is None:
            return frozenset((flow.source, flow.target)) in self.addresses
        ends = (flow.source, flow.source_port), (flow.target, flow.target_port)
        return frozenset(ends) in self.ends


class LeftOut:
    """Sees each session of the selected captures, and then says what the search leaves out."""

    def __init__(self, selector, protocols):
        self.protocols = frozenset(protocols)
        self.address = str(ip_address(selector["address"])) if "address" in selector else None
        self.port = selector.get("port")
        self.chosen = set(selector["sessions"]) if "sessions" in selector else None
        self.timed = views.Filters(dict(selector, transport="udp"))
        self.always = views.Filters(
            {**{k: v for k, v in selector.items() if k != "time_ns"}, "transport": "udp"}
        )
        self.period = views.Filters({k: v for k, v in selector.items() if k == "time_ns"})
        self.window = self.timed.window
        self.pair = None
        if self.timed.endpoints:
            self.pair = _Pairs()
            self.pair.add([(str(address), port) for address, port in self.timed.endpoints])
        self.spans = {}
        # The ends of the sessions with messages of this search, and for each input
        # those of the chosen sessions.
        self.ends, self.named = set(), {}
        self.udp = 0
        # The captures with packets whose time nobody knows.
        self.timeless = set()

    def session(self, key, session, row):
        first, last = row["first_timestamp_ns"], row["last_timestamp_ns"]
        if first is not None and last is not None:
            self._recorded(key, int(first), int(last))
        if untimed(row):
            self.timeless.add(key)
        ends = tuple((row[k]["address"], row[k]["port"]) for k in ("initiator", "responder"))
        if row["transport"] == "tcp":
            if self.chosen is not None and session in self.chosen:
                self.named.setdefault(key, _Pairs()).add(ends)
            if not self.protocols.isdisjoint(row["application_probe"]["candidates"]):
                self.ends.update(ends)
        elif row["transport"] == "udp" and any(map(int, row["payload_bytes"].values())):
            if not _TUNNELS.isdisjoint(port for _, port in ends):
                # Nobody knows whose packets are in there.
                self.udp += self.chosen is None and (untimed(row) or self.period.matches(row))
            elif self._over_udp(row):
                self.udp += (
                    (self.chosen is None or session in self.chosen)
                    and self._selected(ends)
                    and (self.always if untimed(row) else self.timed).matches(row)
                )

    def _over_udp(self, row):
        """Whether a session over UDP can be of a protocol of this search. IEC 104 never is. The
        index looks at the first packet in each direction only, and not for Modbus."""
        likely = row["application_probe"]["candidates"]
        if likely:
            return not self.protocols.isdisjoint(likely)
        wanted = self.protocols & {"modbus", "dnp3"}
        own = service_ports.of(row)
        usual = {port for name in wanted for port in own[name]}
        ends = (row["initiator"]["port"], row["responder"]["port"])
        others = [port for port in ends if port not in usual]
        chosen = self.port if "modbus" in wanted else None
        if not wanted or any(port < 1024 and port != chosen for port in others):
            return False  # A service such as DNS, whose client has the usual port by chance.
        if len(others) < 2:
            return True
        asked = self.port is not None or self.chosen is not None
        return asked and ("modbus" in wanted or row["application_probe"]["reason"] != "no_match")

    def _recorded(self, key, first, last):
        begin, end = self.spans.get(key, (first, last))
        self.spans[key] = min(begin, first), max(end, last)

    def _selected(self, ends):
        """Whether the selector takes these ends. One that is not known can be any."""
        addresses, ports = zip(*ends, strict=True)
        return (self.address is None or self.address in addresses or None in addresses) and (
            self.port is None or self.port in ports or None in ports
        )

    def _concerns(self, key, flow, ports):
        """Whether the packets could have messages that this search is about."""
        ends = (flow.source, flow.source_port), (flow.target, flow.target_port)
        if not self._selected(ends) or self.pair and not self.pair.can_have(flow):
            return False
        if self.chosen is not None:
            return key in self.named and self.named[key].can_have(flow)
        return (
            self.port is not None
            or flow.source_port is None
            or not ports.isdisjoint((flow.source_port, flow.target_port))
            or not self.ends.isdisjoint(ends)
        )

    def _file(self, key, data, member, ports, check):
        """The reasons and the times of the packets of a file that concern this search."""
        found = unassigned.of(data, member, check)
        if found is None:
            return None
        flows, unread = found
        reasons, times = Counter(), []
        for n, flow in enumerate(flows, 1):
            if not n % 1024:
                check()
            if flow.times:
                self._recorded(key, flow.times[0], flow.times[-1])
            if flow.untimed:
                self.timeless.add(key)
            if self._concerns(key, flow, ports):
                count, when = flow.within(self.window)
                if count:
                    reasons[flow.reason] += count
                    times += [when[0], when[-1]] if when else []
        return reasons, times, unread

    def result(self, inputs, check=lambda: None):
        """`inputs` are the selected captures with their keys. `check` raises `Late` if there is no
        time for more of them."""
        reasons, times = Counter(), []
        unread = files = 0
        late = False
        for key, data in inputs:
            own = service_ports.of(data)
            ports = {port for name in self.protocols for port in own[name]}
            for obj in data["objects"]:
                if obj["status"] != "committed":
                    continue
                try:
                    found = None if late else self._file(key, data, obj["member"], ports, check)
                except Late:
                    found, late = None, True
                if found is None:
                    files += 1
                    continue
                reasons += found[0]
                times += found[1]
                unread += found[2]
        if self.timeless - self.spans.keys():
            recorded = []  # A capture without any time can be of every period.
        elif files:
            recorded = []  # Nobody knows from when to when these were recorded.
        elif self.window:
            recorded = unrecorded(self.spans.values(), self.window)
        else:
            recorded = [] if inputs else [(None, None)]
        return dict(
            packets=sum(reasons.values()),
            packet_reasons=dict(sorted(reasons.items())),
            first_time_ns=str(min(times)) if times else None,
            last_time_ns=str(max(times)) if times else None,
            packets_not_examined=unread,
            files_not_examined=files,
            udp_sessions=self.udp,
            not_recorded=[
                dict(
                    from_ns=None if start is None else str(start),
                    until_ns=None if end is None else str(end),
                )
                for start, end in recorded
            ],
        )


def reasons(found):
    """Why a search with this is not complete."""
    told = dict(
        packets_without_session=found["packets"]
        or found["packets_not_examined"]
        or found["files_not_examined"],
        udp_not_decoded=found["udp_sessions"],
        time_not_recorded=found["not_recorded"],
    )
    return {name for name, value in told.items() if value}
