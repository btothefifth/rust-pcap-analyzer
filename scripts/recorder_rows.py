"""What each member of each row has to say about a message, by the book of the writer.

There is one table for each kind of row. A test goes through the schemas of the rows and requires
an entry for each member, or a reason in `UNCHECKED` why nobody can say what it has to be. What
the rows say about the pair is more than one member, and `recorder_messages` judges it."""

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
# The basis of an address that the start of a part says.
_EARLIER = "earlier_request"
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
    # The file of the packet of the row, and its number there. None if there is no such packet.
    place: tuple | None
    # What the search says that it looked at.
    looked: list
    point: Point | None = None
    ordinal: int = 0
    # The epoch and the revision of the session's input, as the list of the snapshot has them.
    version: tuple = (None, None)

    @property
    def request(self):
        return self.message if asking(self.message) else self.partner

    @property
    def reply(self):
        return self.partner if asking(self.message) else self.message

    @property
    def earlier(self):
        """The request of a reply that is in another part of a long connection, if the row says what
        it asked for. It need not say so."""
        row = self.row
        says = row["read"] is not None if "client" in row else row["address_basis"] == _EARLIER
        return self.message.partner if row["outcome"] == "asked_earlier" and says else None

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
    request = told.request or (told.earlier if n == 0 else None)
    spans = request and request.head["spans"][n]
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
    return (told.partner or told.earlier) and told.point.first


def _starting(told):
    if told.message.asks:
        return told.head["spans"][1][0]
    request = told.partner or told.earlier
    return request and request.head["spans"][0][0]


def _basis(told):
    if not told.message.asks:
        return "pairing_read_mapping" if told.partner else told.earlier and _EARLIER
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
    epoch=lambda told: told.version[0],
    revision=lambda told: told.version[1],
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
# `recorder_names` looks whether each is there, has the right form, and stands for one thing.
_DIGEST = (
    "A digest of the evidence, which only the program makes. Whether it is the right one is not "
    "checked. It has to be there, or not, as the book says, and the same digest has to stand for "
)
_NUMBER = (
    "A number that the decoder gives. Whether it is the right one is not checked. The same number "
    "in one analysis has to stand for "
)
UNCHECKED = dict(
    id="A digest that the program makes. Whether it is the right one is not checked. No two rows "
    "may have the same one.",
    flow="A number that the decoder gives. Whether it is the right one is not checked. All rows of "
    "one analysis must have the same one.",
    message=_NUMBER + "one message, and all rows of that must have it.",
    transaction=_NUMBER + "one pair, or one group that nobody can tell apart.",
    **dict.fromkeys(("reference", "value_reference"), _DIGEST + "one point."),
    **dict.fromkeys(
        ("station_reference", "function_reference", "unit_reference", "start_reference"),
        _DIGEST + "one message.",
    ),
    **dict.fromkeys(
        ("request_reference", "response_reference"),
        _DIGEST + "one message. In a row of `points` it is the `function_reference` of that.",
    ),
    address_reference=_DIGEST + "one request. Several registers of that can share it.",
    **dict.fromkeys(
        ("pairing_reference", "bundle_sha256"),
        _DIGEST + "one pair, or one group that nobody can tell apart.",
    ),
)
# Which of them each kind of row has.
_EVERY = (
    *("id", "flow", "message", "transaction", "function_reference", "request_reference"),
    *("response_reference", "pairing_reference", "bundle_sha256"),
)
NAMED = dict(
    exchanges={*_EVERY, "unit_reference"},
    items={
        *_EVERY,
        *("unit_reference", "value_reference", "address_reference", "start_reference"),
    },
    points={*_EVERY, "reference", "station_reference"},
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


def members(kind):
    """What a row of this kind has. `part` is there only if the connection was divided, so it is not
    named here."""
    place = () if kind == "exchanges" else PLACE
    return {*MEMBERS[kind], *PAIRING, *LOOKED, *place, *NAMED[kind]} - {"part"}


def _plain(name, value):
    if name == "details" and value:
        return sorted([each["name"], each["value"]] for each in value)
    return sorted(value) if name == "quality" and value else value


def differences(told, *, pair=True):
    """What a row says otherwise than it was sent: the verdict and the member of each. Without
    `pair` it names another half than the right one, and only the message itself is compared."""
    row, kind = told.row, relation(told.row)
    table = MEMBERS[kind]
    for name, wanted in table.items():
        if not pair and name in _OF_PAIR:
            continue
        if name not in row or _plain(name, row[name]) != wanted(told):
            yield _WRONG.get(name, "wrong_value"), name
    if {name: row.get(name) for name in LOOKED} not in told.looked:
        yield "wrong_value", "analysis_key"
    if kind != "exchanges" and told.place != told.point.place:
        yield "wrong_value", "frame"
    if part := row.get("part"):
        if not int(part["first"]) <= int(row["first_frame"] or 0) <= int(part["last"]):
            yield "wrong_value", "part"
