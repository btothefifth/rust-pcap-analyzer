"""Read what each sensor recorded from verified local records and native replays."""

import hashlib
import struct
from collections import Counter
from contextlib import suppress
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple

from tools.evidence.common import InvalidEvidence
from tools.evidence.containers import Reader, unix_ns

from . import drilldown, quality_frames, quality_headers
from .common import MAX_BYTES, Problem, canonical, digest
from .sensor_groups import Observation, Spans, View

# The session is intact, but native replay cannot hold it or needs a time for every packet.
UNREPLAYABLE = (
    "document_bytes",
    "document_structure",
    "invalid_timestamp",
    "limit_exceeded",
    "native_timeout",
)
LINK_HEADER = {1: 14, 113: 16, 276: 20, 101: 0, 228: 0, 229: 0, 0: 4, 108: 4}
TCP, UDP = 6, 17
TUNNELS = {4, 41, 47}
TUNNEL_PORTS = {4789, 6081}
IPV6_EXTENSIONS = {0, 43, 44, 60}


class Packet(NamedTuple):
    """The identity and raw time of one record, enough to find and check it again."""

    member: int
    frame: int
    offset: int
    sha256: bytes
    ticks: int | None
    resolution: int
    seconds: int
    ns: int | None

    def show(self):
        return dict(
            member=self.member,
            frame=str(self.frame),
            record_offset=str(self.offset),
            record_sha256=self.sha256.hex(),
            ticks=None if self.ticks is None else str(self.ticks),
            resolution=self.resolution,
            offset_seconds=str(self.seconds),
            timestamp_ns=None if self.ns is None else str(self.ns),
        )


class Session:
    """A native session at one sensor, with the packets that bound it in time."""

    def __init__(self, point, row, plan):
        self.identity = row["identity"]
        self.scope = row["scope"]
        self.protocol = row["protocol"]
        self.transport = row["transport"]
        self.community_id = row["community_id"]
        self.ends = sorted([row["initiator"], row["responder"]], key=canonical)
        self.packed = [(ip_address(end["address"]).packed, end["port"]) for end in self.ends]
        self.hosts = tuple(sorted(address for address, _ in self.packed))
        self.endpoints = self.protocol, *self.packed
        scope = digest(self.scope)
        scope = plan.scopes.get((point, scope), scope)
        self.conversation = digest([scope, self.protocol, self.ends])
        self.selected = plan.addresses.matches(row)
        self.count = 0
        self.first = self.last = self.untimed = None
        self.payload = {}
        self.bounds = None

    def add(self, packet):
        self.count += 1
        if packet.ns is None:
            self.untimed = self.untimed or packet
            return
        if self.first is None or packet.ns < self.first.ns:
            self.first = packet
        if self.last is None or packet.ns > self.last.ns:
            self.last = packet

    def edges(self):
        return [self.untimed] if self.untimed else [self.first, self.last]

    def direction(self, source, destination):
        if [source, destination] == self.packed:
            return 0
        _verify([destination, source] == self.packed)
        return 1


class Outer(NamedTuple):
    """The outermost IP header of a packet. The end can lie beyond the bytes captured."""

    data: bytes
    size: int
    end: int
    protocol: int
    fragment: bool
    source: bytes
    destination: bytes
    vlans: tuple


class Segment(NamedTuple):
    direction: int
    fields: tuple
    content: str
    # Sequence number and length for TCP payload, or True for a datagram.
    position: tuple | bool | None


def _verify(ok):
    if not ok:
        raise Problem("identity_mismatch", "sensor_record", "restore_dependency")


def _outer(packet):
    raw = packet.data
    vlans = []
    pos = LINK_HEADER.get(packet.link)
    if pos is None:
        return None
    if packet.link in (1, 113, 276):
        kind = raw[:2] if packet.link == 276 else raw[pos - 2 : pos]
        while kind in (b"\x81\x00", b"\x88\xa8", b"\x91\x00"):
            vlans.append(int.from_bytes(raw[pos : pos + 2], "big") & 4095)
            pos += 4
            kind = raw[pos - 2 : pos]
        if kind not in (b"\x08\x00", b"\x86\xdd"):
            return None
    ip = raw[pos:]
    if len(ip) >= 20 and ip[0] >> 4 == 4:
        fragment = bool(int.from_bytes(ip[6:8], "big") & 0xBFFF)
        end = int.from_bytes(ip[2:4], "big")
        return Outer(ip, 4 * (ip[0] & 15), end, ip[9], fragment, ip[12:16], ip[16:20], tuple(vlans))
    if len(ip) >= 40 and ip[0] >> 4 == 6:
        end = 40 + int.from_bytes(ip[4:6], "big")
        return Outer(ip, 40, end, ip[6], False, ip[8:24], ip[24:40], tuple(vlans))
    return None


def _could_carry_any(outer):
    """Could a packet hold a conversation between other hosts than its own?"""
    if outer is None or outer.protocol in TUNNELS:
        return True
    ports = outer.data[outer.size : outer.size + 4]
    return outer.protocol == UDP and (
        outer.fragment or len(ports) < 4 or not TUNNEL_PORTS.isdisjoint(struct.unpack(">HH", ports))
    )


def _segment(packet, session, exact):
    """Read a direct TCP or UDP packet, or return None for any other layout.

    Native sessions hold no packet which is cut or whose lengths disagree.
    """
    outer = None if session.scope["tunnel_path"] else _outer(packet)
    if outer is None or outer.fragment or outer.protocol not in (TCP, UDP):
        return None
    datagram = outer.data[: outer.end]
    body = datagram[outer.size :]
    source, destination = struct.unpack_from(">HH", body)
    _verify(outer.protocol == session.protocol and outer.end <= len(outer.data))
    direction = session.direction((outer.source, source), (outer.destination, destination))
    if outer.protocol == TCP:
        payload = body[(body[12] >> 4) * 4 :]
        sequence, acknowledgement = struct.unpack_from(">II", body, 4)
        fields = (
            ("sequence", sequence),
            ("acknowledgement", acknowledgement),
            ("flags", ((body[12] & 1) << 8) + body[13]),
            ("payload_bytes", len(payload)),
        )
        position = (sequence, len(payload)) if payload else None
    else:
        payload = body[8 : int.from_bytes(body[4:6], "big")]
        # Without a sequence number, equal lengths alone would tie unrelated datagrams.
        fields = (
            ("payload_bytes", len(payload)),
            ("payload_sha256", hashlib.sha256(payload).hexdigest()),
        )
        position = True
    content = hashlib.sha256(datagram if exact else payload).hexdigest()
    return Segment(direction, fields, content, position)


def _drops(reader, record):
    """Does an interface statistics block report packets which the sensor did not keep?"""
    with suppress(InvalidEvidence):
        options = reader.options(record.raw, 20, len(record.raw) - 4, record.endian)
        return any(code in (5, 7) and any(value) for code, value in options)
    return True


def _records(data, view, files, budget):
    """Yield every packet with its session or refusal, checked against the pinned index."""
    slot = quality_headers._PACKET
    for obj in data["objects"]:
        if obj["status"] == "gap":
            continue
        n = obj["member"]
        receipt, _, parts = quality_frames._artifacts(data, obj)
        files[str(n)] = dict(receipt_sha256=receipt, source_sha256=obj["sha256"])
        owner = {}
        schema = "session-segment" if n else "session-record"
        for row in quality_frames._lines(parts["sessions.ndjson"], schema):
            start, count = int(row["frames"]["offset"]), int(row["frames"]["count"])
            frames = struct.unpack_from(f"<{count}Q", parts["session-frames.bin"], start * 8)
            owner.update(dict.fromkeys(frames, row))
        for row in quality_frames._lines(parts["unassigned-frames.ndjson"], "unassigned-frame"):
            owner[int(row["frame"])] = row
        total = hashlib.sha256()
        times = []
        with (data["directory"] / "sources" / f"{n}.pcap").open("rb") as stream:
            reader = Reader(stream, packet_limit=MAX_BYTES, interface_limit=16384)
            for i, record in enumerate(reader.records()):
                if i % 256 == 0:
                    budget.check()
                total.update(record.raw)
                p = record.packet
                if p is None:
                    view.dropped |= record.kind == 5 and _drops(reader, record)
                    continue
                at, sha = p.record_offset, hashlib.sha256(record.raw).digest()
                pinned = slot.unpack_from(parts["range-index.bin"], 10 + (p.frame - 1) * slot.size)
                actual = p.frame, at, len(record.raw), p.data_offset - at, *pinned[4:6], sha
                _verify(pinned == actual)
                ns = unix_ns(p.ticks, p.resolution, p.offset)
                ns = None if ns is None else int(ns)
                if ns is not None:
                    times.append(ns)
                packet = Packet(n, p.frame, at, sha, p.ticks, p.resolution, p.offset, ns)
                yield p, packet, owner[p.frame]
        _verify(total.hexdigest() == obj["sha256"])
        if times and view.clock:
            # Nothing shows that the sensor was recording between two of its files.
            for span in view.clock.recorded(min(times), max(times)):
                view.coverage.add(span)


def _replay(workspace, snapshot, data, session):
    pin = digest(snapshot)
    with TemporaryDirectory(dir=workspace.repo.path) as folder:
        out = Path(folder) / "export"
        out.mkdir()
        drilldown.export(workspace.native, data, session, pin, out)
        return drilldown.replay(workspace.native, out, pin)["analysis"]


def _messages(analysis, session):
    """Every Modbus message of a replay, whether or not the replay could pair it.

    Yields the direction, the stream position, the message and its pairing."""
    pairing = {}
    for i, item in enumerate(analysis["transaction_candidates"]):
        for name in ("requests", "responses", "unclassified_messages"):
            for ref in item.get(name, ()):
                verdict = dict(status=item["status"], reason=item["reason"])
                pairing[ref["application"], ref["message"]] = str(i), verdict
    sides = {
        (p["assignment"]["flow"], p["assignment"]["direction"]): p["source"] != session.ends[0]
        for p in analysis["packets"]
        if p["disposition"] == "tcp_assigned"
    }
    flows = {flow["id"]: flow["streams"] for flow in analysis["flows"]}
    for application in analysis["applications"]:
        if application["protocol"] != "modbus":
            continue
        flow, side = application["flow"], application["direction"]
        base = int(flows[flow][side]["base_sequence"])
        for i, message in enumerate(application["data"].get("messages", ())):
            position = base + int(message["stream_offset"]), int(message["raw"]["byte_length"])
            transaction, verdict = pairing.get((application["id"], str(i)), (None, None))
            yield (
                int(sides[flow, side]),
                position,
                message,
                dict(
                    role=message["role"],
                    boundary_verified=message["boundary_verified"],
                    flow=flow,
                    transaction=transaction,
                    pairing=verdict,
                ),
            )


class _Collector:
    def __init__(self, workspace, snapshot, key, data, plan, budget):
        self.workspace = workspace
        self.snapshot = snapshot
        self.key = key
        self.data = data
        self.plan = plan
        self.budget = budget
        self.point = data["entry"]["capture_point"]
        self.view = View(self.point, plan.clocks.get(self.point))
        self.excluded = Counter()
        self.unreplayed = []

    def place(self, packets):
        """Reference time of these packets, or the reason why they have none."""
        clock = self.view.clock
        if clock is None:
            return None, None, "clock_unknown"
        times = [packet.ns for packet in packets]
        if None in times:
            return None, None, "time_unresolved"
        placed = clock.place(min(times), max(times))
        return (placed[:2], placed[2], None) if placed else (None, None, "clock_unknown")

    def exclude(self, reason, bounds, *keys):
        """Count what this basis cannot compare, and remember where it could hide a match."""
        if self.plan.selects(bounds):
            self.excluded[reason] += 1
        for key in keys:
            self.view.blocked[key].add(bounds)

    def observe(self, session, fields, content, packets, placed, *, direction=None, **options):
        if self.plan.selects(placed[0], self.plan.margin):
            key = session.conversation, direction, fields
            self.view.observations.append(
                Observation(session.identity, key, content, packets, placed, **options)
            )

    def refuse(self, p, row, bounds, late):
        """A packet without a session limits every conversation it could belong to."""
        if row["candidate_sessions"]:
            late.append((row["candidate_sessions"], bounds))
        outer = _outer(p)
        keys = []
        if row["reason"] != "link_frame" and not row["candidate_sessions"]:
            if _could_carry_any(outer):
                keys = [None]
            elif outer.protocol in {TCP, UDP} | IPV6_EXTENSIONS:
                keys = [tuple(sorted((outer.source, outer.destination)))]
        self.exclude(row["reason"], bounds, *keys)

    def packets(self, files):
        basis, sessions, late = self.plan.basis, self.view.sessions, []
        for p, packet, row in _records(self.data, self.view, files, self.budget):
            placed = self.place([packet])
            if "identity" not in row:
                self.refuse(p, row, placed[0], late)
                continue
            session = sessions.get(row["identity"])
            if session is None:
                session = sessions[row["identity"]] = Session(self.point, row, self.plan)
            session.add(packet)
            if (
                basis == "session"
                or not session.selected
                or not self.plan.selects(placed[0], self.plan.margin)
                or (basis == "modbus_message" and session.protocol != TCP)
            ):
                continue
            segment = _segment(p, session, basis == "ip_packet_exact")
            if basis == "modbus_message":
                if segment is None or segment.position:
                    self.budget.retain()
                    position = segment and (segment.direction, *segment.position)
                    session.payload[packet[:2]] = packet, placed, position
            elif segment is None:
                self.exclude("unsupported_layout", placed[0], session.conversation)
            else:
                self.budget.retain()
                self.observe(
                    session,
                    segment.fields,
                    segment.content,
                    [packet],
                    placed,
                    direction=segment.direction,
                    position=segment.position,
                )
        for session in sessions.values():
            session.bounds = self.place(session.edges())[0]
        for identities, bounds in late:
            for identity in identities:
                key = sessions[identity].conversation if identity in sessions else None
                self.view.blocked[key].add(bounds)

    def messages(self, session):
        if session.protocol != TCP:
            self.excluded["non_tcp_session"] += 1
            return
        if not session.payload:
            return
        self.budget.check()
        try:
            analysis = _replay(self.workspace, self.snapshot, self.data, session.identity)
        except Problem as error:
            if error.code not in UNREPLAYABLE:
                raise
            self.unreplayed.append(dict(session=session.identity, reason=error.code))
            self.view.unreplayed[session.conversation].add(session.bounds)
            return
        decoded, used = (Spans(), Spans()), set()
        for direction, (start, size), message, detail in _messages(analysis, session):
            frames = [(ref["member"], int(ref["frame"])) for ref in message["raw"]["packets"]]
            used.update(frames)
            # A packet can lie on either side of the point where sequence numbers wrap.
            for first in (start, start - 2**32):
                decoded[direction].add((first, first + size - 1))
            known = [session.payload[frame] for frame in frames if frame in session.payload]
            if len(known) < len(frames):
                for _, placed, _ in known:
                    key = session.conversation, direction
                    self.exclude("message_beyond_selected_time", placed[0], key)
                continue
            packets = sorted(packet for packet, _, _ in known)
            # An exception answers with the high bit of the function code set.
            fields = (
                ("transaction_id", message["transaction"]),
                ("unit_id", message["unit"]),
                ("function", message["function"] & 0x7F),
            )
            self.observe(
                session,
                fields,
                message["raw"]["reconstructed_sha256"],
                packets,
                self.place(packets),
                direction=direction,
                position=(start % 2**32, size),
                detail=detail,
            )
        for frame, (_, placed, position) in session.payload.items():
            if position is None:
                if frame not in used:
                    self.exclude("unsupported_layout", placed[0], session.conversation)
                continue
            direction, start, size = position
            if not decoded[direction].contain(start, start + size - 1):
                key = session.conversation, direction
                self.exclude("payload_without_modbus_message", placed[0], key)
        session.payload = None

    def run(self):
        files = {}
        self.packets(files)
        chosen = [
            session
            for _, session in sorted(self.view.sessions.items())
            if session.selected and self.plan.selects(session.bounds, self.plan.margin)
        ]
        for session in chosen:
            if self.plan.basis == "modbus_message":
                self.messages(session)
            elif self.plan.basis == "session":
                self.budget.retain()
                fields = (("community_id", session.community_id),)
                packets = session.edges()
                self.observe(
                    session,
                    fields,
                    digest(fields),
                    packets,
                    self.place(packets),
                    count=session.count,
                )
        self.view.index()
        scopes = Counter(canonical(session.scope) for session in chosen)
        by_scope = {canonical(session.scope): session.scope for session in chosen}
        return self.view, dict(
            entry=self.data["entry"],
            input=self.key,
            files=files,
            observations=len(self.view.observations),
            excluded=dict(self.excluded),
            unreplayed_sessions=self.unreplayed,
            drops_reported=self.view.dropped,
            coverage=[dict(start_ns=str(a), end_ns=str(b)) for a, b in self.view.coverage.spans()],
            scopes=[dict(scope=by_scope[k], sessions=n) for k, n in sorted(scopes.items())],
        )


def collect(workspace, snapshot, key, data, plan, budget):
    """What one sensor recorded, with the evidence that a saved comparison keeps about it."""
    return _Collector(workspace, snapshot, key, data, plan, budget).run()
