"""Synthetic control centers and stations that talk Modbus, DNP3 and IEC 104.

Every message goes into the book of the wire while it is decided what it says. The bytes come from
tools/tests/stations.py and scripts/fixture_builder.py, and no decoder is asked what they mean.

A connection does each thing of a list some times. Then it leaves a request without an answer, or
does something that nobody can tell apart in a capture, and a new connection begins. At the end
some of them wait for an answer and stay open.

The `place` of a point is the byte where its value begins. It counts from the beginning of the
bytes that the point comes with, and in the end from that of the message."""

import struct
from datetime import UTC, datetime, timedelta

from scripts import fixture_builder as build
from scripts.recorder_book import Point, point
from scripts.recorder_wire import Stream, address
from tools.tests import stations
from tools.tests.captures import ACK, SECOND
from tools.tests.stations import at, control, cp56, crob, dnp3, iec104, points, setpoint

MODBUS, DNP3, IEC104 = 502, 20000, 2404
PORTS = dict(modbus=MODBUS, dnp3=DNP3, iec104=IEC104)


def _along(points, begin, step=0):
    """The points with values that follow each other."""
    return [one._replace(place=begin + n * step) for n, one in enumerate(points)]


class Plain(Stream):
    """Connections that ask the same all the time."""

    def start(self):
        self.open(PORTS[self.protocol])

    def say(self, name, side, *messages):
        return self.wire.say(name, side, self.protocol, *messages)

    def ask(self, name, question, answer):
        """A request and its reply."""
        (asked,) = self.say(name, 0, question)
        raw, kind, head, told, more = answer
        self.say(name, 1, (raw, kind, head, told, more | dict(answers=asked)))
        return asked


def _modbus(tid, unit, function, body, kind, told=(), *, spans=None, exception=None, **more):
    """`spans` are the registers that a request names: those to read, and those to write."""
    pdu = bytes((function | 0x80 if exception else function,)) + body
    head = dict(unit=unit, transaction=tid, function=function, spans=spans, exception=exception)
    return build.modbus_adu(pdu, tid, unit), kind, head, list(told), more


def _registers(space, operation, first, values, begin):
    """`begin` is where the values are in the message: two bytes for each, or a bit for a coil."""
    coils = space == "coil"
    form = "boolean" if coils else "unsigned"
    return [
        point(
            *(space, operation, first + n, str(value), form),
            place=begin + (n // 8 if coils else 2 * n),
        )
        for n, value in enumerate(values)
    ]


# Where the values are in a reply to a read, and in a request that writes one, several, or several
# while it reads. Before them is a head of seven bytes.
_READ, _ONE, _SEVERAL, _EXCHANGED = 9, 10, 13, 17


def modbus_read(tid, first, values, *, function=3, unit=1, kind="read", **more):
    """The request for some registers and the reply."""
    space = "input_register" if function == 4 else "holding_register"
    ask = struct.pack("!HH", first, len(values))
    tell = struct.pack(f"!B{len(values)}H", 2 * len(values), *values)
    spans = [[first, len(values)], None]
    return (
        _modbus(tid, unit, function, ask, kind, spans=spans, asks=True, **more),
        _modbus(
            *(tid, unit, function, tell, kind, _registers(space, "read", first, values, _READ)),
            **more,
        ),
    )


def modbus_write(tid, function, first, values, *, unit=1, exception=None):
    """The request to write one register or coil, or several registers, and the reply."""
    kind = "refused_write" if exception else "write"
    if function in (15, 16):
        body = struct.pack("!HH", first, len(values))
        raw = struct.pack(f"!{len(values)}H", *values)
        if function == 15:
            bits = sum(bit << n for n, bit in enumerate(values))
            raw = bits.to_bytes((len(values) + 7) // 8, "little")
        ask = body + bytes((len(raw),)) + raw
    else:
        (value,) = values
        ask = body = struct.pack("!HH", first, 0xFF00 * value if function == 5 else value)
    space = "coil" if function in (5, 15) else "holding_register"
    begin = _SEVERAL if function in (15, 16) else _ONE
    told = _registers(space, "write", first, values, begin)
    spans = [None, [first, len(values)]]
    answer = bytes((exception,)) if exception else body
    refuses = dict(exception=exception, refuses=True) if exception else {}
    return (
        _modbus(tid, unit, function, ask, kind, told, spans=spans, asks=True),
        _modbus(tid, unit, function, answer, kind, **refuses),
    )


def modbus_exchange(tid, first, values, second, written, *, unit=1):
    """The request that reads some registers and writes others, and the reply."""
    size = 2 * len(written)
    ask = struct.pack("!HHHHB", first, len(values), second, len(written), size)
    ask += struct.pack(f"!{len(written)}H", *written)
    tell = struct.pack(f"!B{len(values)}H", 2 * len(values), *values)
    space, spans = "holding_register", [[first, len(values)], [second, len(written)]]
    told = _registers(space, "write", second, written, _EXCHANGED)
    values = _registers(space, "read", first, values, _READ)
    return (
        _modbus(tid, unit, 23, ask, "exchange", told, spans=spans, asks=True),
        _modbus(tid, unit, 23, tell, "exchange", values),
    )


class Modbus(Plain):
    """Read four registers. The client acknowledges each response."""

    protocol = "modbus"

    def take(self, n):
        values = [(n + k) & 0xFFFF for k in range(4)]
        turn, name = n // self.connections, self.name(n)
        self.ask(name, *modbus_read(turn & 0xFFFF, 100 + turn % 50, values))
        self.wire.send(name, 0, flags=ACK)


class Varied(Plain):
    """Connections that do everything on a list twice, and then end with something odd."""

    ROUNDS = 2

    def start(self):
        self.turns = [0] * self.connections
        self.lives = [0] * self.connections
        for c in range(self.connections):
            self.begin(c)

    def life(self, c):
        return self.index, c, self.lives[c]

    def begin(self, c):
        """A new connection from another port."""
        port = 42000 + self.lives[c] % 20000
        ends = address(self.client, c), address(self.server, c)
        self.wire.connect(
            self.life(c), *ends, port=port, service=PORTS[self.protocol], speaks=self.protocol
        )

    def take(self, n):
        c = n % self.connections
        turn, name = self.turns[c], self.life(c)
        steps = self.steps()
        if turn < self.ROUNDS * len(steps):
            steps[turn % len(steps)](name, c, turn)
            self.turns[c] += 1
            return
        odd, first = self.odd(), self.wire.book.told
        odd[(self.lives[c] + c) % len(odd)](name, c, turn)
        self.wire.book.unclear(first)
        self.wire.close(name)
        self.turns[c] = 0
        self.lives[c] += 1
        self.begin(c)

    def close(self):
        """Every second one waits for an answer when the recording ends, and stays open."""
        for c in range(self.connections):
            if c % 2:
                self.wire.close(self.life(c))
            else:
                self.odd()[0](self.life(c), c, self.turns[c])

    def unanswered(self, name, question):
        self.say(name, 0, question)

    def overlap(self, name, first, second):
        """Two requests that share their numbers wait at once, and the second is answered first."""
        asked = [self.say(name, 0, _unclear(ask))[0] for ask, _ in (first, second)]
        for (_, tell), number in zip((second, first), reversed(asked), strict=True):
            self.say(name, 1, _unclear(tell, answers=number))

    def repeat(self, name, first, second):
        """A request gets no reply, and the next one has its numbers."""
        self.say(name, 0, _unclear(first[0]))
        (asked,) = self.say(name, 0, _unclear(second[0]))
        self.say(name, 1, _unclear(second[1], answers=asked))


def _unclear(message, **more):
    raw, _, head, told, before = message
    return raw, "unclear", head, told, before | dict(ambiguous=True) | more


class VariedModbus(Varied):
    protocol = "modbus"

    def steps(self):
        return (
            lambda *a: self.read(*a, 3, 30),
            lambda *a: self.read(*a, 4, 2),
            lambda *a: self.write(*a, 6, 1),
            lambda *a: self.write(*a, 16, 3),
            lambda *a: self.write(*a, 5, 1),
            lambda *a: self.write(*a, 15, 10),
            self.exchange,
            lambda *a: self.write(*a, 6, 1, exception=2),
            lambda *a: self.write(*a, 16, 2, exception=4),
        )

    def odd(self):
        def pair(c, turn, shift):
            return modbus_read(turn, 100 + shift, [turn + shift, c])

        return (
            lambda name, c, turn: self.unanswered(name, pair(c, turn, 0)[0]),
            lambda name, c, turn: self.overlap(name, pair(c, turn, 0), pair(c, turn, 7)),
            lambda name, c, turn: self.repeat(name, pair(c, turn, 0), pair(c, turn, 7)),
        )

    def read(self, name, c, turn, function, count):
        values = [(1000 * c + 10 * turn + n) & 0xFFFF for n in range(count)]
        self.ask(name, *modbus_read(turn, 100 + turn, values, function=function))

    def write(self, name, c, turn, function, count, exception=None):
        coils = function in (5, 15)
        values = [(turn + n) % 2 if coils else 500 * c + turn + n for n in range(count)]
        self.ask(name, *modbus_write(turn, function, 200 + turn, values, exception=exception))

    def exchange(self, name, c, turn):
        self.ask(name, *modbus_exchange(turn, 100, [c, turn], 300 + turn, [turn, c, 7]))


# The bits of the octet that comes with a value in DNP3. The first one says that all is well.
_ONLINE = 1
_BITS = dict(restart=2, comm_lost=4, remote_forced=8, local_forced=16)
_DISCRETE = _BITS | dict(chatter_filter=32)
_COUNTER = _BITS | dict(rollover=32, discontinuity=64)
_ANALOG = _BITS | dict(over_range=32, reference_error=64)
# Each is a header of three bytes.
_EVERY_CLASS = _along(
    [Point("range", kind, "read") for kind in ("g60v2", "g60v3", "g60v4", "g60v1")], 0, 3
)
# Before a value there is a header of five bytes, and a number of two bytes if each has its own.
_HEADER, _NUMBER = 5, 2


def _in_frames(at):
    """Where a byte of a fragment is in its link frames. A frame has ten bytes before its data,
    of which the first one is about the transport, and a checksum after every sixteen."""
    frame, at = divmod(at, 249)
    whole = 10 + 250 + 2 * 16
    return whole * frame + 10 + (at + 1) + 2 * ((at + 1) // 16)


def _in_message(function, points):
    """The points with their places in a message of one fragment, by those in its objects."""
    head = 4 if function > 128 else 2
    return [one._replace(place=_in_frames(head + one.place)) for one in points]


def _flags(bits, marks):
    return sum(bits[mark] for mark in marks if mark != "offline") | ("offline" not in marks)


def _utc(ms):
    return ms.to_bytes(6, "little")


class _Objects:
    """The objects of a DNP3 message, and the points that they stand for."""

    def __init__(self):
        self.raw, self.points = b"", []

    def add(self, group, variation, first, *entries):
        """Values with numbers that follow each other. Each is its bytes, its value as text, and
        its marks and its time, if it has them."""
        form = {1: "boolean", 2: "boolean", 10: "boolean", 20: "unsigned"}.get(group, "signed")
        if (group, variation) in ((30, 5), (32, 7)):
            form = "float32"
        # The flags come first, and the state of a binary point is one of them.
        begin, step = len(self.raw) + _HEADER + (form != "boolean"), len(entries[0][0])
        if entries[0][3] is None:
            self.raw += points(group, variation, first, *(entry[0] for entry in entries))
        else:
            # An event has its number beside it, because the points need not follow each other.
            self.raw += bytes((group, variation, 0x28)) + struct.pack("<H", len(entries))
            begin, step = begin + _NUMBER, step + _NUMBER
            for n, entry in enumerate(entries):
                self.raw += struct.pack("<H", first + n) + entry[0]
        for n, (_, value, marks, time) in enumerate(entries):
            self.points.append(
                point(
                    *(f"g{group}v{variation}", "report", first + n, value, form),
                    **dict(quality=marks, time=time, place=begin + n * step),
                )
            )
        return self


def _binary(state, *marks, time=None, tail=b""):
    return bytes((_flags(_DISCRETE, marks) | state << 7,)) + tail, str(state), marks, time


def _output(state, *marks):
    return bytes((_flags(_BITS, marks) | state << 7,)), str(state), marks, None


def _measured(form, value, *marks, bits=_ANALOG, time=None, tail=b""):
    raw = bytes((_flags(bits, marks),)) + struct.pack(form, float(value) if form == "<f" else value)
    return raw + tail, str(value), marks, time


# What a pulse is, as the encoder writes it.
_PULSE = dict(count=1, on_time_ms=100, off_time_ms=200)


def _switch(number, code, status, *, asking, operation):
    """A command to one output, or what the station repeats of it."""
    told = point(
        *("g12v1", operation if asking else "answer", number, str(code), "control_code"),
        **dict(status=status, details=_PULSE, place=_HEADER + _NUMBER),
    )
    return crob(number, code, 0 if asking else status), told


def _number(number, value, status, *, asking, operation, variation):
    form = {1: "signed", 2: "signed", 3: "float32", 4: "float64"}[variation]
    told = point(
        *(f"g41v{variation}", operation if asking else "answer", number, str(value), form),
        **dict(status=status, place=_HEADER + _NUMBER),
    )
    exact = float(value) if variation > 2 else value
    return setpoint(number, exact, 0 if asking else status, variation=variation), told


class Dnp3(Plain):
    """Ask for everything and get four analog values. The sequence number has 16 values."""

    protocol = "dnp3"

    def take(self, n):
        sequence, name = n // self.connections % 16, self.name(n)
        told = _Objects().add(30, 2, 0, *(_measured("<h", (n + k) & 0x7FFF) for k in range(4)))
        self.poll(name, sequence, "class_poll", told)

    def poll(self, name, sequence, kind, told, *, station=10, iin=0, **more):
        numbers = dict(sequence=sequence, outstation=station)
        head = dict(station=station, partner=1, sequence=sequence)
        ask = dnp3(1, stations.EVERYTHING, **numbers)
        tell = dnp3(129, told.raw, iin=iin, **numbers)
        return self.ask(
            name,
            (
                *(ask, kind, head | dict(function=1, iin=None)),
                *(_in_message(1, _EVERY_CLASS), dict(asks=True) | more),
            ),
            (
                *(tell, kind, head | dict(function=129, iin=iin)),
                *(_in_message(129, told.points), more),
            ),
        )


class VariedDnp3(Varied):
    protocol = "dnp3"

    def steps(self):
        return (
            self.everything,
            self.events,
            self.unsolicited,
            self.select_and_operate,
            self.refused_command,
            self.half_refused_command,
            self.numbers,
            self.without_reply,
            self.fragments,
            self.refused_read,
            self.clock,
        )

    def odd(self):
        return (
            lambda name, c, turn: self.unanswered(name, self.poll(c, turn, 0)[0]),
            lambda name, c, turn: self.overlap(name, self.poll(c, turn, 0), self.poll(c, turn, 7)),
            lambda name, c, turn: self.repeat(name, self.poll(c, turn, 0), self.poll(c, turn, 7)),
        )

    def message(self, c, turn, function, kind, told, *, sequence=None, iin=0, flags=0, **more):
        """One message in one fragment."""
        sequence = turn % 16 if sequence is None else sequence
        raw, said = b"", []
        for part, each in told:
            said += (one._replace(place=len(raw) + one.place) for one in each)
            raw += part
        said = _in_message(function, said)
        if not said:
            alone = _WITHOUT_OBJECTS[function]
            said = [Point("message", None, alone, place=_in_frames(1))]
        if function < 128:
            iin = None
        numbers = dict(sequence=sequence, outstation=10 + c, iin=iin or 0, flags=flags)
        return (
            dnp3(function, raw, **numbers),
            kind,
            self.head(c, function, sequence, iin),
            *(said, more),
        )

    def head(self, c, function, sequence, iin=None):
        return dict(station=10 + c, partner=1, function=function, sequence=sequence, iin=iin)

    def confirm(self, name, c, sequence, *, unsolicited=False):
        """The control center says that it has a fragment."""
        flags = 0x10 if unsolicited else 0
        self.say(name, 0, self.message(c, 0, 0, "confirmation", [], sequence=sequence, flags=flags))

    def poll(self, c, turn, shift):
        told = _Objects().add(30, 1, 5, _measured("<i", 70000 + turn + shift))
        return (
            self.message(c, turn, 1, "read", [(stations.EVERYTHING, _EVERY_CLASS)], asks=True),
            self.message(c, turn, 129, "read", [(told.raw, told.points)]),
        )

    def everything(self, name, c, turn):
        """All classes, with many kinds of values and marks, and what the station says of itself."""
        told = _Objects()
        told.add(1, 2, 0, _binary(1), _binary(0, "offline", "comm_lost"), _binary(1, "restart"))
        told.add(10, 2, 3, _output(turn % 2), _output(0, "local_forced"))
        told.add(
            *(20, 1, 0),
            _measured("<I", 4_000_000_000 + turn, bits=_COUNTER),
            _measured("<I", turn, "rollover", "discontinuity", bits=_COUNTER),
        )
        told.add(30, 1, 0, _measured("<i", -70000 - turn), _measured("<i", 7, "over_range"))
        told.add(30, 5, 9, _measured("<f", "-0.1"), _measured("<f", "12.75", "reference_error"))
        # The station was started again, and has events of the first class.
        self.ask(
            name,
            self.message(c, turn, 1, "read", [(stations.EVERYTHING, _EVERY_CLASS)], asks=True),
            self.message(c, turn, 129, "read", [(told.raw, told.points)], iin=0x0082),
        )

    def events(self, name, c, turn):
        """Changes with their times, which the control center confirms."""
        ms = self.wire.now // 1_000_000 - 250
        told = _Objects()
        told.add(
            *(2, 2, 7),
            _binary(1, time=["utc_ms", str(ms), None], tail=_utc(ms)),
            _binary(0, "chatter_filter", time=["utc_ms", str(ms + 40), None], tail=_utc(ms + 40)),
        )
        told.add(32, 3, 2, _measured("<i", turn - 5, time=["utc_ms", str(ms), None], tail=_utc(ms)))
        ask = bytes((60, 2, 6, 60, 3, 6))
        self.ask(
            name,
            self.message(c, turn, 1, "events", [(ask, _EVERY_CLASS[:2])], asks=True),
            self.message(c, turn, 129, "events", [(told.raw, told.points)], flags=0x20),
        )
        self.confirm(name, c, turn % 16)

    def unsolicited(self, name, c, turn):
        """The station reports without a request. It counts such messages on its own."""
        ms = self.wire.now // 1_000_000 - 30
        clock = ["utc_ms", str(ms), None]
        told = _Objects().add(2, 2, 4, _binary(turn % 2, time=clock, tail=_utc(ms)))
        told.add(32, 7, 6, _measured("<f", f"{turn}.5", "remote_forced", time=clock, tail=_utc(ms)))
        for sequence in (2 * turn % 16, (2 * turn + 1) % 16):
            told_now = [(told.raw, told.points)]
            message = self.message(
                c, 0, 130, "unsolicited", told_now, sequence=sequence, flags=0x20
            )
            self.say(name, 1, message)
            self.confirm(name, c, sequence, unsolicited=True)

    def command(self, name, c, turn, function, kind, build_one, statuses, **more):
        operation = "select" if function == 3 else "command"
        asked, told = (
            [
                build_one(
                    3 + n,
                    status=status,
                    asking=asking,
                    operation=operation,
                )
                for n, status in enumerate(statuses)
            ]
            for asking in (True, False)
        )
        asked, told = ([(raw, [one]) for raw, one in each] for each in (asked, told))
        self.ask(
            name,
            self.message(c, turn, function, kind, asked, asks=True, **more),
            self.message(c, turn, 129, kind, told, **more),
        )

    def select_and_operate(self, name, c, turn):
        def switch(number, **more):
            return _switch(number, 0x41, **more)

        # The second step has the next number.
        self.command(name, c, turn, 3, "command", switch, [0])
        self.command(name, c, turn, 4, "command", switch, [0], sequence=(turn + 1) % 16)

    def refused_command(self, name, c, turn):
        def switch(number, **more):
            return _switch(number, 0x81, **more)

        self.command(name, c, turn, 5, "refused_command", switch, [4])

    def half_refused_command(self, name, c, turn):
        """One message with two commands, of which the station does the first."""

        def switch(number, **more):
            return _switch(number, 3, **more)

        self.command(name, c, turn, 5, "refused_command", switch, [0, 7])

    def numbers(self, name, c, turn):
        for variation, value in ((2, -3 - turn), (3, "0.1")):

            def number(place, *, value=value, variation=variation, **more):
                return _number(place, value, variation=variation, **more)

            sequence = (turn + variation) % 16
            self.command(name, c, turn, 5, "command", number, [0], sequence=sequence)

    def without_reply(self, name, c, turn):
        """A command that asks the station not to answer."""
        raw, told = _switch(9, 3, None, asking=True, operation="command")
        self.say(name, 0, self.message(c, turn, 6, "command", [(raw, [told])]))

    def fragments(self, name, c, turn):
        """An answer in two fragments and several segments. Together they are one message."""
        many = [_measured("<i", 1000 * turn + n) for n in range(300)]
        first, second = (
            _Objects().add(30, 1, 0, *many[:200]),
            _Objects().add(30, 1, 200, *many[200:220]).add(1, 2, 0, _binary(1)),
        )
        sequence = turn % 16
        (asked,) = self.say(
            name,
            0,
            self.message(c, turn, 1, "fragments", [(stations.EVERYTHING, _EVERY_CLASS)], asks=True),
        )
        parts = (
            stations.fragment(129, first.raw, final=False, flags=0x20, sequence=sequence),
            stations.fragment(129, second.raw, first=False, sequence=sequence + 1),
        )
        raw = [stations.frames(part, asking=False, outstation=10 + c) for part in parts]
        head = self.head(c, 129, sequence, 0)
        told = _in_message(129, first.points)
        for one in _in_message(129, second.points):
            told.append(one._replace(place=len(raw[0]) + one.place))
        self.say(name, 1, (b"".join(raw), "fragments", head, told, dict(answers=asked)))
        self.confirm(name, c, sequence)

    def refused_read(self, name, c, turn):
        """The station has no such points."""
        ask = bytes((30, 2, 0, 200, 209))
        said = Point("range", "g30v2", "read", 200, 209, place=3)
        self.ask(
            name,
            self.message(c, turn, 1, "refused_read", [(ask, [said])], asks=True),
            self.message(c, turn, 129, "refused_read", [], iin=0x0200, refuses=True),
        )

    def clock(self, name, c, turn):
        """The control center sets the clock of the station."""
        ms = self.wire.now // 1_000_000
        ask = bytes((50, 1, 7, 1)) + _utc(ms)
        said = Point("point", "g50v1", "write", time=["utc_ms", str(ms), None], place=4)
        self.ask(
            name,
            self.message(c, turn, 2, "clock", [(ask, [said])], asks=True),
            self.message(c, turn, 129, "clock", []),
        )


_WITHOUT_OBJECTS = {0: "confirm", 129: "answer"}

# The marks of IEC 104, in the octet of a value.
_IEC = dict(blocked=16, substituted=32, not_topical=64, invalid=128)
_IEC_MEASURED = _IEC | dict(overflow=1)
START, STARTED, TEST, TESTED = 0x07, 0x0B, 0x43, 0x83
# Before the objects there are two heads of six bytes, and before a value the address of its object.
# A frame that controls the transfer says what it does in its third byte.
_HEADS, _ADDRESS, _CONTROL = 12, 3, 2


def _marks(marks):
    return sum(_IEC_MEASURED[mark] for mark in marks)


class VariedIec104(Varied):
    protocol = "iec104"

    def begin(self, c):
        super().begin(c)
        name = self.life(c)
        self.counts = getattr(self, "counts", {})
        self.counts[c] = [0, 0]
        self.link(name, START, STARTED)

    def link(self, name, ask, tell):
        """Two frames that control the transfer. They have no number and name no station."""
        head = dict(station=None, partner=None, sequence=None)
        self.ask(
            name,
            (
                *(control(ask), "link", head | dict(function=ask)),
                *([Point("message", "U", "other", place=_CONTROL)], dict(asks=True)),
            ),
            (
                *(control(tell), "link", head | dict(function=tell)),
                *([Point("message", "U", "answer", place=_CONTROL)], {}),
            ),
        )

    def steps(self):
        return (
            self.interrogation,
            self.spontaneous,
            self.cyclic,
            self.single_command,
            self.double_command,
            self.refused_command,
            self.unknown_object,
            self.set_number,
            self.clock,
            self.test,
        )

    def odd(self):
        return (
            lambda name, c, turn: self.unanswered(name, self.switch(c, 0, 900, 1, 6, asks=True)),
            self.overlap,
            self.repeat,
        )

    def message(self, c, side, kind, cause, objects, purpose, told, **more):
        """An I-format frame with the next number of its side. The objects have an address each,
        or only the first one has. One without a value is where its address is."""
        sequence, more = more.pop("sequence", False), dict(more)
        send, receive = self.counts[c][side], self.counts[c][1 - side]
        self.counts[c][side] += 1
        named = dict(station=300 + c, origin=5, count=len(told), sequence=sequence)
        raw = iec104(send % 32768, receive % 32768, kind, cause, objects, **named)
        head = dict(station=300 + c, partner=5, function=cause & 63, sequence=send % 32768)
        size = (len(objects) - (_ADDRESS if sequence else 0)) // len(told)
        begin = _HEADS + (_ADDRESS if told[0].value is not None else 0)
        return raw, purpose, head, _along(told, begin, size), more

    def acknowledge(self, name, c):
        self.wire.send(name, 0, stations.acknowledge(self.counts[c][1] % 32768))

    def station_clock(self, *, doubtful=False):
        """The time that a station gives, a quarter of a second before the packet."""
        now = datetime.fromtimestamp(self.wire.now // SECOND, UTC)
        now += timedelta(microseconds=self.wire.now % SECOND // 1000 - 250_000)
        ms = now.microsecond // 1000
        date = now.hour, now.day, now.month, now.year % 100
        raw = cp56(1000 * now.second + ms, now.minute | doubtful << 7, *date)
        text = f"{now:%Y-%m-%dT%H:%M:%S}.{ms:03}"
        return raw, ["station_clock", text, doubtful]

    def interrogation(self, name, c, turn):
        """All values of a station: the confirmation, the values and the end."""

        def about(side, cause, operation, **more):
            told = [point("100", operation, 0, details=dict(qoi=20))]
            return self.message(c, side, 100, cause, at(0) + b"\x14", "interrogation", told, **more)

        (asked,) = self.say(name, 0, about(0, 6, "read", asks=True))
        states = [
            (turn % 2, ()),
            (1, ("invalid",)),
            (0, ("blocked", "not_topical")),
        ]
        told = [
            point("1", "report", 100 + n, str(state), "boolean", quality=marks)
            for n, (state, marks) in enumerate(states)
        ]
        raw = at(100) + bytes(state | _marks(marks) for state, marks in states)
        floats = [("-0.1", ()), ("1500.25", ("overflow", "substituted"))]
        measured = [
            point("13", "report", 200 + 5 * n, value, "float32", quality=marks)
            for n, (value, marks) in enumerate(floats)
        ]
        numbers = b"".join(
            at(200 + 5 * n) + struct.pack("<fB", float(value), _marks(marks))
            for n, (value, marks) in enumerate(floats)
        )
        values = dict(follows=asked)
        self.say(
            name,
            1,
            about(1, 7, "answer", answers=asked),
            self.message(c, 1, 1, 20, raw, "interrogation", told, sequence=True, **values),
            self.message(c, 1, 13, 20, numbers, "interrogation", measured, **values),
        )
        self.say(name, 1, about(1, 10, "answer", **values))
        self.acknowledge(name, c)

    def spontaneous(self, name, c, turn):
        """Changes with the time of the station. It doubts one of them."""
        first, first_time = self.station_clock()
        second, second_time = self.station_clock(doubtful=True)
        self.say(
            name,
            1,
            self.message(
                *(c, 1, 30, 3, at(101) + bytes((turn % 2,)) + first, "spontaneous"),
                [point("30", "report", 101, str(turn % 2), "boolean", quality=(), time=first_time)],
            ),
            self.message(
                *(c, 1, 36, 3, at(205) + struct.pack("<fB", turn + 0.5, 64) + second),
                "spontaneous",
                [
                    point(
                        *("36", "report", 205, f"{turn}.5", "float32"),
                        quality=("not_topical",),
                        time=second_time,
                    )
                ],
            ),
        )
        self.say(
            name,
            1,
            self.message(
                *(c, 1, 31, 3, at(110) + b"\x02" + first, "spontaneous"),
                [point("31", "report", 110, "2", "unsigned", quality=(), time=first_time)],
            ),
        )

    def cyclic(self, name, c, turn):
        scaled = [turn - 100, 32000]
        told = [
            point("11", "report", 300 + n, str(value), "signed", quality=())
            for n, value in enumerate(scaled)
        ]
        raw = at(300) + b"".join(struct.pack("<hB", value, 0) for value in scaled)
        shares = [(16384, "0.5"), (-8192, "-0.25")]
        parts = [
            point("9", "report", 400 + n, text, "normalized", quality=("overflow",))
            for n, (_, text) in enumerate(shares)
        ]
        normalized = at(400) + b"".join(struct.pack("<hB", value, 1) for value, _ in shares)
        self.say(name, 1, self.message(c, 1, 11, 1, raw, "cyclic", told, sequence=True))
        self.say(name, 1, self.message(c, 1, 9, 1, normalized, "cyclic", parts, sequence=True))

    def switch(self, c, side, place, state, cause, *, kind=45, select=False, **more):
        """A command to switch something, or what the station repeats of it."""
        purpose = "refused_command" if cause & 64 or more.pop("refused", False) else "command"
        operation = "answer" if side else "select" if select else "command"
        details = dict(qualifier=0) | (dict(select=True) if select and side else {})
        form = "boolean" if kind == 45 else "unsigned"
        told = [point(str(kind), operation, place, str(state), form, details=details)]
        raw = at(place) + bytes((state | select << 7,))
        return self.message(c, side, kind, cause, raw, purpose, told, **more)

    def unclear(self, name, c, side, cause, **more):
        """One of several messages that cannot be told from each other."""
        (number,) = self.say(name, side, _unclear(self.switch(c, side, 900, 1, cause), **more))
        return number

    def overlap(self, name, c, turn):
        first, second = (self.unclear(name, c, 0, 6, asks=True) for _ in range(2))
        for asked in (second, first):
            self.unclear(name, c, 1, 7, answers=asked)

    def repeat(self, name, c, turn):
        self.unclear(name, c, 0, 6, asks=True)
        self.unclear(name, c, 1, 7, answers=self.unclear(name, c, 0, 6, asks=True))

    def done(self, name, c, *arguments, **options):
        """A command that the station confirms, does and reports as done."""
        ask = self.switch(c, 0, *arguments, 6, asks=True, **options)
        asked = self.ask(name, ask, self.switch(c, 1, *arguments, 7, **options))
        self.say(name, 1, self.switch(c, 1, *arguments, 10, follows=asked, **options))

    def single_command(self, name, c, turn):
        self.done(name, c, 500, turn % 2)

    def double_command(self, name, c, turn):
        """First the output is reserved, and then it is switched."""
        ask = self.switch(c, 0, 510, 2, 6, kind=46, select=True, asks=True)
        self.ask(name, ask, self.switch(c, 1, 510, 2, 7, kind=46, select=True))
        self.done(name, c, 510, 2, kind=46)

    def refused_command(self, name, c, turn):
        ask = self.switch(c, 0, 520, 1, 6, asks=True, refused=True)
        self.ask(name, ask, self.switch(c, 1, 520, 1, 7 | 64, refuses=True))

    def unknown_object(self, name, c, turn):
        ask = self.switch(c, 0, 530, 0, 6, asks=True, refused=True)
        self.ask(name, ask, self.switch(c, 1, 530, 0, 47 | 64, refuses=True))

    def set_number(self, name, c, turn):
        value = f"{turn}.25"
        raw = at(600) + struct.pack("<fB", float(value), 0)

        def about(side, cause, operation, **more):
            told = [point("50", operation, 600, value, "float32", details=dict(qualifier=0))]
            return self.message(c, side, 50, cause, raw, "command", told, **more)

        asked = self.ask(name, about(0, 6, "command", asks=True), about(1, 7, "answer"))
        self.say(name, 1, about(1, 10, "answer", follows=asked))

    def clock(self, name, c, turn):
        def about(side, cause, operation, **more):
            raw, time = self.station_clock()
            told = [point("103", operation, 0, time=time)]
            return self.message(c, side, 103, cause, at(0) + raw, "clock", told, **more)

        self.ask(name, about(0, 6, "write", asks=True), about(1, 7, "answer"))

    def test(self, name, c, turn):
        self.link(name, TEST, TESTED)
        self.acknowledge(name, c)
