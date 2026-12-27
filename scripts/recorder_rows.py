"""What each member of each row has to say about a message, by the book of the writer.

There is one table for each kind of row. A test goes through the schemas of the rows and requires
an entry for each member, or a reason in `UNCHECKED` why nobody can say what it has to be. What
the rows say about the pair is more than one member, and `recorder_messages` judges it."""

import json
from typing import NamedTuple

from scripts.recorder_book import Message, Point

RELATIONS = dict(modbus=("exchanges", "items"), dnp3=("points",), iec104=("points",))
# In words that the program uses for a kind of point, by the encoding.
KINDS = dict(
    **dict.fromkeys(("g1", "g2", "1", "30"), "binary_input"),
    **dict.fromkeys(("g12", "45", "46"), "binary_command"),
    **dict.fromkeys(("g30", "g32", "9", "11", "13", "36"), "analog_input"),
    **dict.fromkeys(("g41", "50"), "analog_command"),
    **dict.fromkeys(("g50", "103"), "time"),
    **{"g10": "binary_output", "g20": "counter", "g60": "class", "31": "double_bit_input"},
    **{"100": "interrogation", "U": "link", "": "message"},
)
SPACES = {4: "input_register", 5: "coil", 15: "coil"}
OPERATIONS = {3: "read", 4: "read", 23: "read_write"}


class Told(NamedTuple):
    """One row, and what the book has about it."""

    row: dict
    message: Message
    # The other half, if the row names it.
    partner: object
    ends: tuple
    # The connection's sessions that have the packets of the message, each with the number of its
    # packets that are not in it and come before the message.
    before: dict
    site: object
    # Where the packet of the row is, if anybody knows that packet.
    place: tuple | None
    # What the search says that it looked at.
    looked: list
    point: Point | None = None
    ordinal: int = 0

    @property
    def request(self):
        return self.message if asking(self.message) else self.partner

    @property
    def reply(self):
        return self.partner if asking(self.message) else self.message

    @property
    def head(self):
        return self.message.head


def asking(message):
    """Whether it is a request. DNP3 has a function for those that want no reply."""
    silent = message.protocol == "dnp3" and message.head["function"] == 6
    return message.asks or silent


def end(ends, side):
    address, port = ends[side]
    return dict(address=address, port=port)


def clock(time):
    """The files have nanoseconds, and their clock began in 1970."""
    return time and dict(ticks=str(time), resolution_code=9, offset_seconds="0")


def _time(message):
    return message and str(message.time)


def _spans(told, n):
    spans = told.request and told.request.head["spans"][n]
    return spans and dict(start=spans[0], quantity=spans[1])


def _first_frame(told):
    """The number in the session of the first packet of the pair."""
    first = min(one.nth for one in (told.message, told.partner) if one)
    return str(first - told.before.get(told.row["session"], 0))


def _first_of_message(told):
    return str(told.message.nth - told.before.get(told.row["session"], 0))


def _device_time(told):
    if told.point.time is None:
        return None
    basis, value, invalid = told.point.time
    # A station of the writer knows no summer time, and says so if its format can say it.
    summer = False if basis == "station_clock" else None
    return dict(basis=basis, value=value, invalid=invalid, summer=summer)


def _details(told):
    return sorted([name, value] for name, value in told.point.details.items())


def _function(told):
    return told.head["function"]


def _space(told):
    return SPACES.get(_function(told), "holding_register")


def _first_register(told):
    """A reply does not say of which registers its values are. Only its request does."""
    if told.message.asks:
        return told.point.first
    return told.partner and told.point.first


def _starting(told):
    if told.message.asks:
        return told.head["spans"][1][0]
    return told.partner and told.partner.head["spans"][0][0]


def _basis(told):
    if not told.message.asks:
        return told.partner and "pairing_read_mapping"
    single = _function(told) in (5, 6)
    return "direct_wire_field" if single else "starting_address_plus_record_ordinal"


def _status(told):
    """Only the reply says what became of a command."""
    alone = told.message.asks and told.partner is None
    return None if alone else told.point.status


def _kind(told):
    return KINDS[(told.point.type or "").partition("v")[0]]


_CONTEXT = dict(
    capture_point=lambda told: told.site.capture_point,
    scope=lambda told: told.site.scope,
    # One of those that the connection has. Which one follows from the packet.
    session=lambda told: next((s for s in told.before if s == told.row["session"]), "another"),
)
_TIMES = dict(
    request_clock=lambda told: clock(told.request and told.request.time),
    response_clock=lambda told: clock(told.reply and told.reply.time),
)
_PAIR = dict(
    request_time_ns=lambda told: _time(told.request),
    response_time_ns=lambda told: _time(told.reply),
)
_MODBUS = dict(
    transaction_id=lambda told: told.head["transaction"],
    unit_id=lambda told: told.head["unit"],
    source_function=_function,
    space=_space,
    server=lambda told: end(told.ends, 1),
    exception_code=lambda told: told.reply and told.reply.head["exception"],
    first_frame=_first_frame,
)

# By the relation: what each member has to be.
MEMBERS = dict(
    exchanges=dict(
        schema=lambda told: "pcap-evidence.modbus-exchange.v2",
        **_CONTEXT,
        **_TIMES,
        **_PAIR,
        **_MODBUS,
        role=lambda told: "request" if told.request else "response",
        operation=lambda told: OPERATIONS.get(_function(told), "write"),
        client=lambda told: end(told.ends, 0),
        read=lambda told: _spans(told, 0),
        write=lambda told: _spans(told, 1),
    ),
    items=dict(
        schema=lambda told: "pcap-evidence.transaction-row.v2",
        **_CONTEXT,
        **_TIMES,
        **_PAIR,
        **_MODBUS,
        operation=lambda told: "write" if told.message.asks else "read",
        ordinal=lambda told: told.ordinal,
        address=_first_register,
        address_basis=_basis,
        starting_address=_starting,
        value=lambda told: int(told.point.value),
    ),
    points=dict(
        schema=lambda told: "pcap-evidence.point-row.v2",
        **_CONTEXT,
        **_PAIR,
        role=lambda told: "request" if asking(told.message) else "response",
        ordinal=lambda told: told.ordinal,
        protocol=lambda told: told.message.protocol,
        source=lambda told: end(told.ends, told.message.side),
        destination=lambda told: end(told.ends, 1 - told.message.side),
        station=lambda told: told.head["station"],
        partner=lambda told: told.head["partner"],
        function=_function,
        sequence=lambda told: told.head["sequence"],
        iin=lambda told: told.head.get("iin"),
        item=lambda told: told.point.item,
        type=lambda told: told.point.type,
        kind=_kind,
        operation=lambda told: told.point.operation,
        point=lambda told: told.point.first,
        last_point=lambda told: told.point.last,
        value=lambda told: told.point.value,
        value_type=lambda told: told.point.form,
        quality=lambda told: told.point.quality,
        command_status=_status,
        device_time=_device_time,
        details=_details,
        first_frame=_first_of_message,
        offset=lambda told: told.message.offset,
        time_ns=lambda told: str(told.message.time),
        clock=lambda told: clock(told.message.time),
    ),
)


# `recorder_messages` holds these against each other and against the book.
PAIRING = "outcome", "reply", "association", "framing", "pairing_status", "pairing_reason"
# They are compared together: with the files of the recording, or with what the search says
# that it looked at.
PLACE = "member", "frame"
LOOKED = "epoch", "revision", "session", "analysis_key", "part"
# What names a decoded field in the evidence. Opening a row compares it with the evidence.
_REFERENCES = (
    *("reference", "station_reference", "function_reference", "unit_reference"),
    *("value_reference", "address_reference", "start_reference", "pairing_reference"),
    *("request_reference", "response_reference", "bundle_sha256"),
)
UNCHECKED = dict(
    id="A digest of the program. No two rows may have the same one.",
    flow="A number of the decoder. All rows of a message must have the same one.",
    transaction="A number of the decoder. All rows of a message must have the same one.",
    message="A number of the decoder. All rows of a message must have the same one.",
    **dict.fromkeys(
        _REFERENCES,
        "A digest of the evidence, which only the program makes. It has to be there, or not, "
        "as the book says, and all rows of a message have the same one, if it is about that.",
    ),
)
# These are about the message or the pair, so its rows cannot differ in them. The two kinds of
# rows of Modbus can, because the values of a reply are in a message of their own.
SAME = (
    *("flow", "transaction", "message", "station_reference", "function_reference"),
    *("unit_reference", "start_reference", "pairing_reference", "bundle_sha256"),
    *("request_reference", "response_reference"),
)
# A digest that is there only if something else is.
WITH = dict(
    request_reference="request_time_ns",
    response_reference="response_time_ns",
    address_reference="address",
    start_reference="starting_address",
)
# What a wrong member is counted as. All others are a wrong value.
_WRONG = dict(
    quality="wrong_quality",
    command_status="wrong_quality",
    **dict.fromkeys(("device_time", "clock", "request_clock", "response_clock"), "wrong_time"),
)
# What is about one point and not about the message.
OF_POINT = {
    *("item", "type", "kind", "operation", "point", "last_point", "value", "value_type"),
    *("quality", "command_status", "device_time", "details", "address", "space"),
    *("address_basis", "ordinal"),
}


# What depends on which other half it is.
_OF_PAIR = {
    *(*_PAIR, *_TIMES, "exception_code", "first_frame", "read", "write", "role"),
    *("address", "address_basis", "starting_address", "command_status"),
}


def relation(row):
    """Which table a row belongs to."""
    return "points" if "protocol" in row else "exchanges" if "client" in row else "items"


def _plain(name, value):
    if name == "details":
        return sorted([each["name"], each["value"]] for each in value)
    return sorted(value) if name == "quality" and value else value


def differences(told, *, pair=True):
    """What a row says otherwise than it was sent: the verdict and the member of each. Without
    `pair` it names another half than the right one, and only the message itself is compared."""
    row, table = told.row, MEMBERS[relation(told.row)]
    if extra := row.keys() - {*table, *PAIRING, *PLACE, *LOOKED, *UNCHECKED}:
        yield "wrong_value", min(extra)
    for name, wanted in table.items():
        if not pair and name in _OF_PAIR:
            continue
        if name not in row or _plain(name, row[name]) != wanted(told):
            yield _WRONG.get(name, "wrong_value"), name
    for name, other in WITH.items():
        if name in row and (row[name] is None) != (row[other] is None):
            yield "wrong_value", name
    if {name: row.get(name) for name in LOOKED} not in told.looked:
        yield "wrong_value", "analysis_key"
    if table is not MEMBERS["exchanges"] and told.place not in told.message.packets:
        yield "wrong_value", "frame"
    if part := row.get("part"):
        first, last, frame = (int(n) for n in (part["first"], part["last"], row["first_frame"]))
        if not first <= frame <= last:
            yield "wrong_value", "part"


def disagree(rows):
    """The members in which the rows of one message differ from each other, and must not."""
    for name in SAME:
        values = {json.dumps(row[name], sort_keys=True) for row in rows if name in row}
        if len(values) > 1:
            yield name
