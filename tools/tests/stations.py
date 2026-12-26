"""Messages of DNP3 and IEC 104, and connections full of them, for tests.

The bytes come from scripts/fixture_builder.py and this file, and never from the analyzer."""

import struct

from scripts.fixture_builder import dnp3_frame
from tools.tests.captures import ACK, RST, Plant

DNP3, IEC104 = 20000, 2404
EVERYTHING = bytes((60, 2, 6, 60, 3, 6, 60, 4, 6, 60, 1, 6))


def fragment(function, objects=b"", *, sequence=0, first=True, final=True, flags=0, iin=0):
    """One application fragment. `flags` are 0x20 for a confirmation and 0x10 for unsolicited."""
    control = first << 7 | final << 6 | flags | sequence & 15
    notes = struct.pack("<H", iin) if function in (129, 130, 131) else b""
    return bytes((control, function)) + notes + objects


def frames(body, *, asking, master=1, outstation=10):
    """The link frames of one application fragment."""
    ends = (master, outstation) if asking else (outstation, master)
    control, out = 0xC4 if asking else 0x44, b""
    pieces = [body[at : at + 249] for at in range(0, len(body), 249)]
    for n, piece in enumerate(pieces):
        head = (n == 0) << 6 | (n == len(pieces) - 1) << 7 | n & 63
        out += dnp3_frame(bytes((head,)) + piece, *ends, control)
    return out


def dnp3(function, objects=b"", *, sequence=0, master=1, outstation=10, flags=0, iin=0):
    """A message in one fragment. An unsolicited response has the flag for that."""
    asking = function < 129
    flags |= 0x10 if function == 130 else 0
    body = fragment(function, objects, sequence=sequence, flags=flags, iin=iin)
    return frames(body, asking=asking, master=master, outstation=outstation)


def points(group, variation, first, *values):
    """An object header with a range of one-octet numbers, and its values."""
    head = bytes((group, variation, 0, first, first + len(values) - 1))
    return head + b"".join(values)


def crob(index, code, status=0, *, count=1, on=100, off=200):
    """A command to one output."""
    return bytes((12, 1, 0x28, 1, 0)) + struct.pack("<HBBIIB", index, code, count, on, off, status)


def setpoint(index, value, status=0, *, variation=3):
    """A command that gives one output a number, in one of four forms."""
    form = "_ihfd"[variation]
    return bytes((41, variation, 0x28, 1, 0)) + struct.pack(f"<H{form}B", index, value, status)


def iec104(send, receive, kind, cause, objects, *, station=1, count=1, sequence=False, origin=0):
    """An I-format frame. `cause` can have the bits for a refusal, 0x40, and for a test, 0x80."""
    head = (send << 1, receive << 1, kind, count | sequence << 7, cause, origin, station)
    body = struct.pack("<HHBBBBH", *head) + objects
    return bytes((0x68, len(body))) + body


def control(function):
    """A U-format frame."""
    return bytes((0x68, 4, function, 0, 0, 0))


def acknowledge(receive):
    """An S-format frame."""
    return struct.pack("<BBHH", 0x68, 4, 1, receive << 1)


def at(number):
    """The address of an information object."""
    return number.to_bytes(3, "little")


def cp56(ms, minute, hour, day, month, year):
    """The time of a station, with the date."""
    return struct.pack("<HBBBBB", ms, minute, hour, day, month, year)


# The bytes of one value of an object, by its group and variation.
_WIDTHS = {
    (1, 2): 1, (10, 2): 1, (2, 1): 1, (2, 2): 7, (2, 3): 3, (3, 2): 1, (4, 1): 1, (4, 2): 7,
    (4, 3): 3, (11, 1): 1, (11, 2): 7, (13, 1): 1, (13, 2): 7, (20, 1): 5, (20, 2): 3, (20, 5): 4,
    (20, 6): 2, (21, 1): 5, (21, 5): 11, (21, 9): 4, (22, 1): 5, (22, 5): 11, (22, 6): 9,
    (23, 2): 3, (23, 6): 9, (30, 1): 5, (30, 2): 3, (30, 3): 4, (30, 4): 2, (30, 5): 5, (30, 6): 9,
    (31, 1): 5, (31, 3): 11, (32, 1): 5, (32, 2): 3, (32, 3): 11, (32, 5): 5, (32, 7): 11,
    (32, 8): 15, (33, 2): 3, (34, 1): 2, (34, 3): 4, (40, 1): 5, (40, 4): 9, (41, 1): 5, (41, 2): 3,
    (41, 3): 5, (41, 4): 9, (42, 7): 11, (43, 1): 5, (43, 4): 9, (43, 8): 15, (50, 1): 6,
    (50, 4): 11, (51, 1): 6, (51, 2): 6, (52, 1): 2, (52, 2): 2, (102, 1): 1, (110, 5): 5,
    (111, 9): 9,
}  # fmt: skip


# What a center can write: that it knows of a restart, an output, limits for changes, a number,
# a text and the time.
WRITES = (
    bytes((80, 1, 0, 7, 7, 0)),
    bytes((10, 1, 0, 4, 6, 5)),
    points(34, 1, 2, b"\xfa\xff"),
    points(34, 2, 2, b"\1\0\0\x80"),
    points(34, 3, 2, struct.pack("<f", 0.25)),
    points(102, 1, 3, b"\xc8"),
    points(110, 5, 1, b"hello"),
    bytes((50, 1, 7, 1)) + (1_700_000_000_005).to_bytes(6, "little"),
)


def _with_time(rng, group, value):
    """The value with a time of this century at its end, where such objects have one."""
    wide = group in (50, 51) or len(value) >= 7 and group not in (30, 40, 41, 111)
    return value[:-6] + rng.randrange(2**40, 2**41).to_bytes(6, "little") if wide else value


# TShark does not find the second one of these, or shows both in one place.
_ALONE = {(43, 1), (50, 1), (50, 4), (51, 1), (51, 2), (52, 1), (52, 2), (102, 1)}


def every_dnp3_kind(rng):
    """One connection with three values of each kind of object, and commands of each kind."""
    built = Plant().connect("a", service=DNP3)
    told = []
    for (group, variation), width in _WIDTHS.items():
        count = 1 if (group, variation) in _ALONE else 3
        values = [_with_time(rng, group, rng.randbytes(width)) for _ in range(count)]
        before = b""
        if (group, variation) in ((2, 3), (4, 3)):
            before = bytes((51, 1, 7, 1)) + rng.randrange(2**40, 2**41).to_bytes(6, "little")
        told.append((1, EVERYTHING, before + points(group, variation, 5, *values)))
    for group, bits in ((1, 1), (3, 2), (10, 1), (80, 1)):
        values = rng.randbytes((10 * bits + 7) // 8)
        told.append((1, EVERYTHING, bytes((group, 1, 0, 4, 13)) + values))
    for function, code, status in ((3, 0x41, 0), (4, 0x41, 4), (5, 3, 0), (5, 0x81, 7)):
        told.append((function, crob(9, code), crob(9, code, status)))
    for function, variation, value in ((3, 1, -70000), (4, 2, -3), (5, 3, 0.1), (5, 4, 1e300)):
        asked, answer = (setpoint(8, value, s, variation=variation) for s in (0, variation))
        told.append((function, asked, answer))
    told += [(2, asked, b"") for asked in WRITES]
    # A freeze, a freeze with a reset, and which points belong to a class.
    told += [(7, bytes((20, 0, 0, 1, 5)), b""), (9, bytes((20, 0, 6)), b"")]
    told += [(22, bytes((60, 3, 6, 30, 0, 0, 2, 9)), b"")]
    for n, (function, asked, answer) in enumerate(told):
        built.at(1 + n).send("a", 0, dnp3(function, asked, sequence=n))
        built.send("a", 1, dnp3(129, answer, sequence=n, iin=1 << n % 14))
    return built.close("a")


def value_objects(rng):
    """What a response can carry: a few values of one kind, wherever they are."""
    if rng.random() < 0.1:
        count = rng.randrange(1, 20)
        group, bits = rng.choice([(1, 1), (10, 1), (80, 1), (3, 2)])
        return bytes((group, 1, 0, 4, 3 + count)) + rng.randbytes((count * bits + 7) // 8)
    if rng.random() < 0.05:
        kind, value = rng.choice(
            [
                (1, b"demo"),
                (2, b"\7\0"),
                (3, b"\xff"),
                (4, b"\0\0\xc0\x3f"),
                (7, bytes(6)),
                (254, b"\1\0\2\1"),
            ]
        )
        return bytes((0, rng.choice([219, 242, 252]), 0, 0, 0, kind, len(value))) + value
    (group, variation), width = rng.choice(list(_WIDTHS.items()))
    count = rng.choice([1, 1, 2, 3, 8])
    values = [rng.randbytes(width) for _ in range(count)]
    if rng.random() < 0.3:
        # Numbers that are hard to write down, and some that are none.
        special = [0, 1, 0x80000000, 0x7F800000, 0x7FC00000, 0x3DCCCCCD, 0x00000001, 0x7F7FFFFF]
        values = [
            struct.pack("<I", rng.choice(special)).rjust(width, b"\1")[-width:] for _ in values
        ]
    form = rng.choice([0, 1, 7, 0x17, 0x28])
    head = bytes((group, variation, form))
    if form in (0, 1):
        size = "<BB" if form == 0 else "<HH"
        first = rng.randrange(200)
        return head + struct.pack(size, first, first + count - 1) + b"".join(values)
    size, prefix = {7: ("<B", ""), 0x17: ("<B", "<B"), 0x28: ("<H", "<H")}[form]
    names = [struct.pack(prefix, rng.randrange(250)) if prefix else b"" for _ in values]
    return (
        head
        + struct.pack(size, count)
        + b"".join(a + b for a, b in zip(names, values, strict=True))
    )


def dnp3_exchange(rng, sequence):
    """A request and its response, or None for one that never comes."""
    status = rng.choice([0, 0, 0, 4, 7])
    number = dict(sequence=sequence)
    values = b"".join(value_objects(rng) for _ in range(rng.choice([0, 1, 1, 2, 5])))
    index = rng.randrange(20)
    ask, tell = rng.choice(
        [
            ((1, EVERYTHING), values),
            ((1, bytes((30, 0, 0, 2, 9)) + bytes((1, 2, 1, 0, 0, 44, 1))), values),
            ((1, bytes((30, 1, 0x17, 2, 5, 9))), values),
            (
                (3, crob(index, 3) + crob(index + 1, 0x41)),
                crob(index, 3, status) + crob(index + 1, 0x41),
            ),
            ((4, crob(index, 4)), crob(index, 4, status)),
            ((5, crob(1, 3) + crob(1, 4)), crob(1, 3, 0) + crob(1, 4, status)),
            ((5, crob(1, 3) * 2), rng.choice([b"", crob(1, 3, status), crob(1, 3) * 3])),
            ((5, crob(1, 3)), crob(1, 3, status) + crob(1, 3)),
            ((6, crob(index, 1)), None),
            ((5, setpoint(index, 1.5)), setpoint(index, 1.5, status)),
            (
                (3, setpoint(index, -9, variation=1) + crob(index, 3)),
                setpoint(index, -9, status, variation=1) + crob(index, 3),
            ),
            ((2, rng.choice(WRITES)), b""),
            ((2, rng.choice(WRITES) + bytes((1, 2, 0, 0, 0, 1))), b""),
            ((13, b""), bytes((52, 2, 7, 1, 5, 0))),
            ((20, bytes((60, 2, 6))), b""),
            ((7, bytes((20, 0, 6))), b""),
            ((22, bytes((60, 2, 6, 30, 0, 1, 0, 0, 44, 1))), b""),
            ((11, bytes((50, 2, 7, 1)) + bytes(10) + bytes((20, 0, 6))), b""),
            ((23, b""), bytes((52, 2, 7, 1, 5, 0))),
            ((25, bytes((70, 3, 0x5B, 1, 4, 0)) + b"abcd"), b""),
            ((32, b"abcdef"), b""),
            ((77, b""), b""),
        ]
    )
    if rng.random() < 0.05:
        ask = ask[0], ask[1] + rng.randbytes(3)
    if tell is None:
        return dnp3(*ask, **number), None
    iin = rng.choice([0, 0, 0, 0x8000, 0x0100, 0x0400, 0x0002])
    if rng.random() < 0.1:
        # In two fragments, of which each has a header and is confirmed.
        cut = rng.randrange(len(tell) + 1)
        parts = [
            fragment(129, tell[:cut], final=False, flags=0x20, iin=iin, **number),
            fragment(129, tell[cut:], first=False, iin=iin, sequence=sequence + 1),
        ]
        return dnp3(*ask, **number), b"".join(frames(part, asking=False) for part in parts)
    flags = 0x20 if rng.random() < 0.2 else 0
    return dnp3(*ask, **number), dnp3(129, tell, iin=iin, flags=flags, **number)


# The bytes of one object after its address, by its type.
_SIZES = {
    1: 1, 2: 4, 3: 1, 4: 4, 5: 2, 6: 5, 7: 5, 8: 8, 9: 3, 10: 6, 11: 3, 12: 6, 13: 5, 14: 8, 15: 5,
    16: 8, 17: 6, 18: 7, 19: 7, 20: 5, 21: 2, 30: 8, 31: 8, 32: 9, 33: 12, 34: 10, 35: 10, 36: 12,
    37: 12, 38: 10, 39: 11, 40: 11, 70: 1, 99: 4,
}  # fmt: skip
_COMMANDS = {
    45: 1, 46: 1, 47: 1, 48: 3, 49: 3, 50: 5, 51: 4, 58: 8, 59: 8, 60: 8, 61: 10, 62: 10, 63: 12,
    64: 11, 100: 1, 101: 1, 102: 0, 103: 7, 104: 2, 105: 1, 106: 2, 107: 9, 110: 3, 111: 3, 112: 5,
    113: 1,
}  # fmt: skip


def _with_date(rng, value):
    """The value with a time at its end, where an object of this size can have a whole one."""
    date = rng.randrange(60000), rng.randrange(60), 23, 31, 12, 26
    return value[:-7] + cp56(*date) if len(value) >= 7 else value


def every_iec104_kind(rng):
    """One connection with two values of each type, once with one address and once with two, and
    with a command of each type."""
    built = Plant().connect("a", service=IEC104)
    built.send("a", 0, control(0x07))
    built.send("a", 1, control(0x0B))
    sent = 0
    for kind, size in _SIZES.items():
        for together in (False, True):
            values = [_with_date(rng, rng.randbytes(size)) for _ in range(2)]
            objects = at(70000) + b"".join(values)
            if not together:
                objects = b"".join(at(500 + 7 * n) + value for n, value in enumerate(values))
            named = dict(station=300, count=2, sequence=together)
            built.at(1 + sent).send("a", 1, iec104(sent, 0, kind, 3, objects, **named))
            sent += 1
    for n, (kind, size) in enumerate(_COMMANDS.items()):
        objects = at(9) + _with_date(rng, rng.randbytes(size))
        for side, cause in ((0, 6), (1, 7 | (n % 3 == 0) << 6)):
            numbers = (n, sent + n) if side == 0 else (sent + n, n + 1)
            built.at(1 + sent + n).send("a", side, iec104(*numbers, kind, cause, objects, origin=5))
    return built.close("a")


def iec104_report(rng, sent, received):
    """Something that a station tells without being asked, or after an interrogation."""
    kind, size = rng.choice(list(_SIZES.items()))
    count, first = rng.choice([1, 1, 2, 5]), rng.randrange(1, 90000)
    values = [rng.randbytes(size) for _ in range(count)]
    if size >= 7 and rng.random() < 0.8:
        values = [v[:-7] + cp56(rng.randrange(60000), 59, 23, 31, 12, 26) for v in values]
    together = rng.random() < 0.4
    objects = at(first) + b"".join(values)
    if not together:
        objects = b"".join(at(first + 3 * n) + value for n, value in enumerate(values))
    cause = rng.choice([1, 2, 3, 3, 3, 5, 11, 20, 21, 37, 13, 50])
    named = dict(station=rng.choice([1, 1, 7]), count=count, sequence=together)
    return iec104(sent, received, kind, cause, objects, **named)


def wild_dnp3(rng, built, name, exchanges, trouble):
    owed = []
    for n in range(exchanges):
        built.at(1 + n)
        ask, tell = dnp3_exchange(rng, n if rng.random() >= 0.05 * trouble else n - 1)
        if rng.random() < 0.1:
            told = dnp3(130, value_objects(rng), sequence=n, flags=0x20)
            built.send(name, 1, told)
            built.send(name, 0, dnp3(0, sequence=n, flags=0x10))
        built.send(name, 0, ask, lost=rng.random() < 0.03 * trouble)
        if rng.random() < 0.05:
            built.send(name, 0, ask, repeat=True)
        if tell is None or rng.random() < 0.05 * trouble:
            continue
        if rng.random() < 0.05 * trouble:
            owed.append(tell)
            continue
        _pieces(rng, built, name, 1, tell, trouble)
        if owed and rng.random() < 0.3:
            built.send(name, 1, owed.pop())


def wild_iec104(rng, built, name, exchanges, trouble):
    sent = [0, 0]

    def frame(side, *rest, **options):
        made = iec104(sent[side], sent[1 - side], *rest, **options)
        sent[side] += 1
        return made

    built.send(name, 0, control(0x07))
    built.send(name, 1, control(0x0B))
    for n in range(exchanges):
        built.at(1 + n)
        way = rng.random()
        if way < 0.5:
            told = b"".join(
                iec104_report(rng, sent[1] + n, sent[0]) for n in range(rng.choice([1, 1, 3]))
            )
            sent[1] += 1
            _pieces(rng, built, name, 1, told, trouble)
        elif way < 0.6:
            built.send(name, 0, rng.choice([acknowledge(sent[1]), control(0x43)]))
            if rng.random() < 0.5:
                built.send(name, 1, control(0x83))
        else:
            kind, size = rng.choice(list(_COMMANDS.items()))
            objects = at(rng.choice([0, 7, 8, 700])) + rng.randbytes(size)
            origin, test = rng.choice([0, 0, 5]), 0x80 if rng.random() < 0.1 else 0
            ask = rng.choice([6, 6, 6, 8, 5])
            tell = rng.choice([ask + 1] * 6 + [ask + 1 | 0x40, 44, 47, 10])
            named = dict(origin=origin)
            built.send(
                name,
                0,
                frame(0, kind, ask | test, objects, **named),
                lost=rng.random() < 0.02 * trouble,
            )
            if rng.random() < 0.9:
                built.send(name, 1, frame(1, kind, tell | test, objects, **named))
                if rng.random() < 0.2:
                    built.send(name, 1, frame(1, kind, 10 | test, objects, **named))


def _pieces(rng, built, name, side, data, trouble):
    """Send it in one segment or in several. Some are lost, and some come twice."""
    half = rng.randrange(len(data)) if rng.random() < 0.2 else 0
    lost = rng.random() < 0.03 * trouble
    for piece in (data[:half], data[half:]):
        for n in range(0, len(piece), 1400):
            segment = piece[n : n + 1400]
            built.send(name, side, segment, lost=lost)
            if rng.random() < 0.03:
                again = segment if rng.random() < 0.6 or not trouble else bytes(len(segment))
                built.send(name, side, again, repeat=True)


def wild(rng, exchanges=40):
    """Connections of both protocols in which much is refused, repeated or wrong. In some of them
    much is lost and late as well."""
    built, trouble = Plant(), rng.choice([0, 1])
    for name, service, write in (
        ("a", DNP3, wild_dnp3),
        ("b", IEC104, wild_iec104),
        ("c", DNP3, wild_dnp3),
        ("d", IEC104, wild_iec104),
    ):
        built.connect(name, service=service, handshake=rng.random() < 0.8)
        write(rng, built, name, exchanges, trouble)
        if rng.random() < 0.1:
            built.send(name, 1, rng.randbytes(9))
        end = rng.random()
        if end < 0.4:
            built.close(name)
        elif end < 0.6:
            built.send(name, 1, flags=RST)
        else:
            built.send(name, 1, flags=ACK)
    return built
