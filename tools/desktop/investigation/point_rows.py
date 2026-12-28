"""What the messages of DNP3 and IEC 104 say, as rows for a search.

A station of these protocols has numbered points: switches, measured values, counters and
outputs. There is one row for each point that a message names with or without a value, one for
each request for a range or a class of points, and one for each message that names none. An IEC 104
frame that only acknowledges others has no row.

A row says what a message carries, not what a station did. `station` is the number of the
station in the protocol, and `partner` that of the control center. `function` is the function
code of DNP3, or the cause of transmission of IEC 104. `type` names the encoding: `g30v2` for a
group and a variation of DNP3, and the type number of IEC 104.
"""

import math
import struct
from collections import defaultdict
from decimal import Decimal
from functools import partial

SCHEMA = "pcap-evidence.point-row.v2"
# What the identifiers are made of. It stays when a row says more or says it in other words.
_NAME = "pcap-evidence.point-row.v1"
PROTOCOLS = ("dnp3", "iec104")
# The first record of the fields of each message.
_BEGIN = ("primary_link_control", "secondary_link_control", "apci")
_DNP3_KINDS = {
    0: "attribute",
    1: "binary_input",
    2: "binary_input",
    3: "double_bit_input",
    4: "double_bit_input",
    10: "binary_output",
    11: "binary_output",
    12: "binary_command",
    13: "binary_command",
    20: "counter",
    21: "frozen_counter",
    22: "counter",
    23: "frozen_counter",
    30: "analog_input",
    31: "frozen_analog_input",
    32: "analog_input",
    33: "frozen_analog_input",
    34: "parameter",
    40: "analog_output",
    41: "analog_command",
    42: "analog_output",
    43: "analog_command",
    50: "time",
    51: "time",
    52: "time",
    60: "class",
    70: "file",
    80: "internal_indication",
    102: "octets",
    110: "octets",
    111: "octets",
}
_DNP3_OPERATIONS = {0: "confirm", 1: "read", 2: "write", 3: "select"}
_DNP3_OPERATIONS |= dict.fromkeys((4, 5, 6), "command")
# The bits after the first one, which says that the point is online.
_FLAGS = ("restart", "comm_lost", "remote_forced", "local_forced")
_MORE_FLAGS = {
    **dict.fromkeys((1, 2, 3, 4), ("chatter_filter",)),
    **dict.fromkeys((10, 11), ()),
    **dict.fromkeys((20, 21, 22, 23), ("rollover", "discontinuity")),
    **dict.fromkeys((30, 31, 32, 33, 40, 42), ("over_range", "reference_error")),
}
# The kind of an IEC 104 object, and the field that holds its value.
_IEC_KINDS = {
    "single_point": ("binary_input", "spi"),
    "double_point": ("double_bit_input", "dpi"),
    "step_position": ("step_position", "step_value"),
    "bitstring32": ("bitstring", "bitstring32"),
    "normalized": ("analog_input", "numerator"),
    "normalized_no_quality": ("analog_input", "numerator"),
    "scaled": ("analog_input", "scaled"),
    "float32": ("analog_input", "float32_bits"),
    "integrated_total": ("counter", "counter"),
    "protection_event": ("protection", "event_state"),
    "packed_protection_start": ("protection", "flags"),
    "packed_protection_output": ("protection", "flags"),
    "packed_single_point": ("binary_input", "status_bits"),
    "single_command": ("binary_command", "scs"),
    "double_command": ("binary_command", "command_state"),
    "regulating_command": ("binary_command", "command_state"),
    "set_normalized": ("analog_command", "numerator"),
    "set_scaled": ("analog_command", "scaled"),
    "set_float32": ("analog_command", "float32_bits"),
    "bitstring_command": ("bitstring_command", "bitstring32"),
    "end_initialization": ("initialization", None),
    "interrogation": ("interrogation", None),
    "counter_interrogation": ("interrogation", None),
    "read_command": ("interrogation", None),
    "clock_sync": ("time", None),
    "delay_acquisition": ("time", None),
    "test_command": ("test", None),
    "reset_process_command": ("reset", None),
    "param_normalized": ("parameter", "numerator"),
    "param_scaled": ("parameter", "scaled"),
    "param_float32": ("parameter", "float32_bits"),
    "param_activation": ("parameter", None),
}
_REPORTS = {1, 2, 3, 4, 11, 12, *range(20, 42)}
_ANSWERS = {7, 9, 10, 44, 45, 46, 47}
_REFUSALS = {44, 45, 46, 47}
_MONITORED = {
    "binary_input",
    "double_bit_input",
    "step_position",
    "bitstring",
    "analog_input",
    "counter",
    "protection",
    "initialization",
}
_ASKED = {
    "interrogation": "read",
    "time": "write",
    "parameter": "write",
    "reset": "command",
    "binary_command": "command",
    "analog_command": "command",
    "bitstring_command": "command",
}
_QUALITY = ("overflow", "blocked", "substituted", "not_topical", "invalid")
_CLOCK = ("ms", "minute", "hour", "day", "month", "year_two_digits")
# The causes with which a station answers a command (`c`) or a request to stop one (`s`).
_ANSWERED = {7: "c", 9: "s", 44: "cs", 45: "cs", 46: "cs", 47: "cs"}
# What becomes of a message that belongs to no pair, by the reason for that.
_ALONE = {
    "captured_function_explicitly_suppresses_response": "no_response_expected",
    "no_request_required": "reported",
    "interrogation_reply_not_correlated": "reported",
    "activation_termination_not_correlated": "reported",
    "fragment_confirmation_observed_pairing_not_implemented": "no_response_expected",
}


# All that these members of a row can be.
KINDS = tuple(
    sorted(
        {*_DNP3_KINDS.values(), *(kind for kind, _ in _IEC_KINDS.values())}
        | {"message", "link", "other"}
    )
)
OPERATIONS = (
    *("read", "write", "select", "command", "cancel"),
    *("report", "answer", "confirm", "other"),
)
OUTCOMES = (
    *("answered", "rejected", "candidate", "open", "unanswered", "answered_later"),
    *("no_response_expected", "reported", "no_request", "asked_earlier", "ambiguous"),
    "unresolved",
)
# What the reply says. It is not clear if the reply names a point another number of times.
REPLIES = ("accepted", "rejected", "unclear")
VALUE_TYPES = (
    *("boolean", "unsigned", "signed", "float32", "float64"),
    *("normalized", "control_code", "octets"),
)
CLOCKS = ("utc_ms", "common_time_ms", "relative_ms", "station_clock", "minute_of_hour")
QUALITY = tuple(
    dict.fromkeys(
        ("offline", *_FLAGS, *(n for more in _MORE_FLAGS.values() for n in more), *_QUALITY)
    )
)


def _shortest(packed, form, digits):
    """The number with the fewest digits that is read back as the same one."""
    (exact,) = struct.unpack(">" + form, bytes.fromhex(packed))
    if exact in (float("inf"), float("-inf")) or exact != exact:
        return None
    if exact == 0:
        return "-0" if math.copysign(1, exact) < 0 else "0"
    for n in range(digits):
        text = f"{exact:.{n}e}"
        try:
            same = struct.pack(">" + form, float(text)).hex() == packed
        except OverflowError:
            continue
        if same:
            return _plain(Decimal(text))
    raise ValueError(packed)


def _plain(number):
    """Without an exponent, and without zeros at the end."""
    text = f"{number:f}"
    return text.rstrip("0").rstrip(".") if "." in text else text


def _number(field, form):
    """The exact value as a decimal number, and what kind of number the message has."""
    value = field["value"]
    if form in ("boolean", "unsigned", "signed"):
        return str(int(value)), form
    if form == "wire_milliseconds_48":
        return str(int(value)), "unsigned"
    if form == "ieee754_binary32_bits":
        return _shortest(value, "f", 9), "float32"
    if form == "ieee754_binary64_bits":
        return _shortest(value, "d", 17), "float64"
    if form == "octets_sha256":
        return None, "octets"
    raise ValueError(form)


def _detail(name, value):
    return dict(name=name, value=value)


class _Record:
    """The fields that describe one object, one header or one message."""

    def __init__(self, kind):
        self.kind = kind
        self.fields = {}
        self.forms = {}

    def add(self, field, form):
        self.fields[field["name"]] = field
        self.forms[field["name"]] = form

    def get(self, name):
        field = self.fields.get(name)
        return field and field["value"]

    def number(self, name):
        value = self.get(name)
        return None if value is None else int(value)

    def value(self, name):
        if name not in self.fields:
            return None, None
        return _number(self.fields[name], self.forms[name])

    def rest(self, *used):
        """What no other member of the row says."""
        return [_detail(k, f["value"]) for k, f in self.fields.items() if k not in used]

    def reference(self, *names):
        for name in names:
            if name in self.fields:
                return self.fields[name]
        return next(iter(self.fields.values()))


class _Message:
    def __init__(self, role):
        self.role = role
        self.records = []

    def first(self, *kinds):
        return next((r for r in self.records if r.kind in kinds), None)


def _messages(bundle, refs):
    """Divide the fields of a bundle into messages and records. They are in that order."""
    found, last = [], None
    for field in bundle["fields"]:
        said = {p["name"]: p["value"] for p in refs[field["reference"]]["parameters"]}
        kind, position = said["record"], int(said["position"])
        place = field["role"], kind, said["ordinal"]
        if last is None or last[0] != place or last[1] >= position:
            if kind in _BEGIN:
                found.append(_Message(field["role"]))
            found[-1].records.append(_Record(kind))
        last = place, position
        found[-1].records[-1].add(field, said["value_type"])
    return found


def _online(flags, group):
    names = ("offline", *_FLAGS, *_MORE_FLAGS[group])
    return [name for bit, name in enumerate(names) if bool(flags >> bit & 1) != (bit == 0)]


def _clock(record):
    """The time that an IEC 104 station gave to an object. It can lack the date and the hour."""
    if record.get("time_ms") is None:
        return None
    ms, minute, hour, day, month, year = (record.number("time_" + name) for name in _CLOCK)
    right = ms < 60000 and minute < 60
    text = f"{minute:02}:{ms // 1000:02}.{ms % 1000:03}"
    if hour is not None:
        right = right and hour < 24 and day > 0 and 0 < month < 13 and year < 100
        text = f"20{year:02}-{month:02}-{day:02}T{hour:02}:{text}"
    return dict(
        basis="minute_of_hour" if hour is None else "station_clock",
        value=text if right else None,
        invalid=record.get("time_invalid"),
        summer=record.get("time_summer"),
    )


def _device_time(basis, value):
    return dict(basis=basis, value=value, invalid=None, summer=None)


class _Dnp3:
    """The rows of one DNP3 message."""

    def __init__(self, message):
        link = message.first("primary_link_control", "secondary_link_control")
        header = message.first("application_header")
        asking = link.get("direction_bit") is True
        ends = ("destination", "source") if asking else ("source", "destination")
        self.function = header and header.number("function")
        self.common = dict(
            station=link.number(ends[0]),
            partner=link.number(ends[1]),
            function=self.function,
            sequence=header and header.number("sequence"),
            iin=header and header.number("iin"),
        )
        self.station = link.reference(ends[0])
        self.head = header.reference("function") if header else self.station
        self.refused = bool((self.common["iin"] or 0) & 0x0700)
        self.items = list(self._items(message))

    def _operation(self, group):
        if self.function in (129, 130):
            return "answer" if group in (None, 12, 41) else "report"
        return _DNP3_OPERATIONS.get(self.function, "other")

    def _items(self, message):
        header, used, common = None, True, None
        for record in message.records:
            if record.kind == "object_header":
                if not used:
                    yield self._range(header)
                header, used = record, False
            elif record.kind in (
                "object_value",
                "attribute_value",
                "file_object",
                "read_point_selector",
            ):
                used = True
                group = header.number("group")
                if group == 51:
                    common = record.number("time")
                yield self._object(header, group, record, common)
        if not used:
            yield self._range(header)
        if header is None:
            yield dict(self._row("message", None), reference=self.head)

    def _row(self, item, header):
        group = header and header.number("group")
        return dict(
            item=item,
            type=header and f"g{group}v{header.number('variation')}",
            kind=_DNP3_KINDS.get(group, "other") if header else "message",
            operation=self._operation(group),
            point=None,
            last_point=None,
            value=None,
            value_type=None,
            quality=None,
            command_status=None,
            device_time=None,
            details=[],
        )

    def _range(self, header):
        return dict(
            self._row("range", header),
            point=header.number("range_start"),
            last_point=header.number("range_stop"),
            details=header.rest("group", "variation", "qualifier", "range_start", "range_stop"),
            reference=header.reference("range_start"),
        )

    def _object(self, header, group, record, common):
        row = self._row("point", header)
        point = record.number("point_index")
        name = "control_code" if group == 12 else "value"
        value, form = record.value(name)
        status = record.number("status" if group == 12 else "command_status")
        flags, quality = record.number("flags"), None
        if flags is not None and group in (13, 43):
            status = flags & 0x7F
        elif flags is not None:
            quality = _online(flags, group)
        time = None
        if "time" in record.fields:
            number = record.number("time")
            if record.forms["time"] == "wire_milliseconds_48":
                time = _device_time("utc_ms", str(number))
            elif common is None:
                time = _device_time("relative_ms", str(number))
            else:
                time = _device_time("common_time_ms", str(common + number))
        used = ["point_index", "flags", "time", "command_status"]
        if group == 12:
            used.append("status")
        if value is not None:
            used.append(name)
        return dict(
            row,
            point=point,
            last_point=point,
            value=value,
            value_type="control_code" if group == 12 else form,
            quality=quality,
            command_status=status,
            device_time=time,
            details=record.rest(*used),
            reference=record.reference(name, "point_index"),
        )


class _Iec104:
    """The rows of one IEC 104 message."""

    def __init__(self, message):
        self.apci = message.first("apci")
        self.header = message.first("asdu_header")
        said = self.header or self.apci
        self.cause = self.header and self.header.number("cause")
        self.function = self.apci.number("u_function") if self.header is None else self.cause
        self.common = dict(
            station=self.header and self.header.number("common_address"),
            partner=self.header and self.header.number("originator"),
            function=self.function,
            sequence=self.apci.number("send_sequence"),
            iin=None,
        )
        self.station = said.reference("common_address", "u_function")
        self.head = said.reference("cause", "u_function")
        negative = self.header and self.header.get("negative_confirmation")
        self.refused = bool(negative) or self.cause in _REFUSALS
        self.items = list(self._items(message))

    def _operation(self, kind, record):
        if self.header is None:
            return "answer" if self.function in (0x0B, 0x23, 0x83) else "other"
        if self.cause in _ANSWERS:
            return "answer"
        if self.cause == 8:
            return "cancel"
        if self.cause in _REPORTS or self.cause == 5 and kind in _MONITORED:
            return "report"
        if self.cause == 5 and kind == "interrogation":
            return "read"
        if self.cause != 6:
            return "other"
        return "select" if record and record.get("select") else _ASKED.get(kind, "other")

    def _items(self, message):
        if self.header is None and self.function is None:
            return  # It only acknowledges what the other side has sent.
        objects = [r for r in message.records if r.kind in _IEC_KINDS]
        for record in objects:
            yield self._row("point", record)
        if not objects:
            yield self._row("message", None)

    def _row(self, item, record):
        kind, name = _IEC_KINDS[record.kind] if record else ("message", None)
        if self.header is None:
            kind = "link"
        details, value, form, quality = [], None, None, None
        operation = self._operation(kind, record)
        if self.header and self.header.get("test"):
            details.append(_detail("test", True))
        if record and record.get("select") and operation != "select":
            details.append(_detail("select", True))
        if record:
            value, form = record.value(name)
            if name == "numerator":
                # A share of the full range, in steps of 1/32768.
                value, form = _plain(Decimal(int(value)) * Decimal(5) ** 15 / 10**15), "normalized"
            names = [k for k in _QUALITY if k in record.fields]
            if names:
                quality = [k for k in names if record.get(k)]
            elif "qdp" in record.fields:
                bits = record.number("qdp") >> 4
                quality = [k for i, k in enumerate(_QUALITY[1:]) if bits >> i & 1]
            used = {"ioa", "quality_raw", "select", *names}
            used |= {k for k in record.fields if k.startswith("time_")}
            if value is not None:
                used.add(name)
            details += record.rest(*used)
        point = record and record.number("ioa")
        return dict(
            item=item,
            type=str(self.header.number("type_id")) if self.header else "U",
            kind=kind,
            operation=operation,
            point=point,
            last_point=point,
            value=value,
            value_type=form,
            quality=quality,
            command_status=None,
            device_time=record and _clock(record),
            details=details,
            reference=record.reference(name, "ioa") if record else self.head,
        )


_SIDES = dict(request="requests", response="responses", unknown="unclassified_messages")


class Reader:
    """Makes the rows of the bundles of one result."""

    def __init__(self, analysis, packets, origin, require, reported, beside):
        self.analysis = analysis
        self.packets = packets
        self.origin = origin
        self.require = require
        self.reported = reported
        self.beside = beside

    def _place(self, field, refs):
        """The first packet that has these bytes, and where they are in it."""
        spans = [refs[key] for key in field["witnesses"]]
        return min(spans, key=lambda s: (self.packets[self.origin(s)][0], s["packet_offset"]))

    def rows(self, bundle, candidate, base, association, name):
        """`name` gives the identifier of an item of a message that begins at some place."""
        refs = {r["sha256"]: r for r in bundle["references"]}
        messages = _messages(bundle, refs)
        events = [
            (role, event, self.reported(bundle, side, i))
            for role, side in _SIDES.items()
            for i, event in enumerate(candidate.get(side, ()))
        ]
        self.require([m.role for m in messages] == [event[0] for event in events])
        read = _Dnp3 if bundle["protocol"] == "dnp3" else _Iec104
        seen = []
        shown = []
        for message, (role, event, here) in zip(messages, events, strict=True):
            app = self.analysis["applications"][int(event["application"])]
            self.require(app["flow"] == str(bundle["flow"]))
            self.require(app["protocol"] == bundle["protocol"])
            data = app["data"]["messages"][int(event["message"])]
            # Where its first captured bytes are. A later part can have been captured first.
            spans = [span for piece in _pieces(app, data) for span in piece["raw"]["spans"]]
            places = ((*self.packets[self.origin(s)], int(s["packet_start"])) for s in spans)
            first, packet, offset = min(places, key=lambda place: (place[0], place[2]))
            seen.append((role, event, message, read(message), first, packet, data, offset))
            if here:
                shown.append((seen[-1], app))
        pair = bundle["pairing"]
        sides = {}
        if pair["status"] == "paired":
            sides = {one[0]: one for one in seen}
            self.require(len(seen) == 2 and sides.keys() == {"request", "response"})
        for one, app in shown:
            role, event, message, said, first, packet, data, offset = one
            alone = partial(self._alone, pair["reason"], app, data, said)
            # The name of a row has the place of the first byte, whenever that was captured. That is
            # not the first field, which comes some bytes later and can be in another packet.
            (begin,) = (span for span in _begin(app, data)["raw"]["spans"] if span["start"] == "0")
            place = dict(
                member=begin["member"], frame=begin["frame"], offset=int(begin["packet_start"])
            )
            stamp = packet["metadata"]["timestamp"]
            asked, told = sides.get("request"), sides.get("response")
            asked = one if role == "request" else asked
            told = one if role == "response" else told
            echoes = _echoes(said.items, told[3].items) if role == "request" and told else {}
            for ordinal, item in enumerate(said.items):
                item = dict(item)
                field = item.pop("reference")
                span = self._place(field, refs)
                sure = True
                if role == "request":
                    item["command_status"], sure = echoes.get(ordinal, (None, True))
                # The station answers a part of the request, and an error is about the rest of it.
                refused = told and told[3].refused and item["operation"] != "report"
                refused = bool(refused or item["command_status"])
                how = association(pair)
                outcome = _outcome(pair, how, role, refused, sure, alone)
                reply = "rejected" if refused else "accepted" if sure else "unclear"
                yield dict(
                    base,
                    schema=SCHEMA,
                    id=name(_NAME, base, dict(role=role, place=place), ordinal),
                    flow=int(bundle["flow"]),
                    transaction=int(bundle["transaction"]),
                    message=event,
                    role=role,
                    ordinal=ordinal,
                    protocol=bundle["protocol"],
                    source=packet["source"],
                    destination=packet["destination"],
                    **said.common,
                    **item,
                    outcome=outcome,
                    # What a station reports by itself is no reply.
                    reply=reply if told and outcome != "reported" else None,
                    association=how,
                    framing="verified" if data.get("boundary_verified", True) else "candidate",
                    pairing_status=pair["status"],
                    pairing_reason=pair["reason"],
                    pairing_reference=pair["reference"],
                    first_frame=str(first),
                    offset=offset,
                    member=span["member"],
                    frame=span["frame"],
                    time_ns=stamp and stamp["unix_ns"],
                    clock=stamp and stamp["raw"],
                    **{
                        k + "_time_ns": _time(m)
                        for k, m in (("request", asked), ("response", told))
                    },
                    reference=field["reference"],
                    station_reference=said.station["reference"],
                    function_reference=said.head["reference"],
                    request_reference=asked and asked[3].head["reference"],
                    response_reference=told and told[3].head["reference"],
                    bundle_sha256=bundle["bundle_sha256"],
                )

    def _alone(self, reason, app, message, said):
        """What became of a message that belongs to no pair."""
        if reason == "response_not_observed":
            return self.beside.reply_to(app["flow"], self._sequence(app, message))
        if reason == "request_not_observed":
            keys = _answers(message, said, 1 - int(app["direction"]))
            return self.beside.request_of(keys)
        return _ALONE.get(reason, "unresolved")

    def _sequence(self, app, message):
        """The sequence number of the first byte."""
        stream = self.analysis["flows"][int(app["flow"])]["streams"][int(app["direction"])]
        offset = int(_begin(app, message)["stream_offset"])
        return (int(stream["base_sequence"]) + offset) % 2**32


def _pieces(app, message):
    """What has the bytes of a message: the message itself, or its DNP3 link frames."""
    if "stream_offset" in message:
        return [message]
    data = app["data"]
    fragments = (data["application_fragments"][int(i)] for i in message["fragments"])
    return [data["link_frames"][int(i)] for each in fragments for i in each["link_frames"]]


def _begin(app, message):
    """The piece with the first byte of a message."""
    return min(_pieces(app, message), key=lambda piece: int(piece["stream_offset"]))


def _answers(message, said, asker):
    """What the planner calls the requests to which a response can belong."""
    if "format" not in message:
        if message["class"] != "response":
            return
        ends = message["destination"], message["source"], message["first_sequence"]
        yield "d" + ":".join(map(str, ends))
    elif message["format"] != "I":
        pair = {0x0B: 0, 0x23: 1, 0x83: 2}.get(message["u_function"])
        if pair is not None:
            yield f"u{pair}:{asker}"
    else:
        point = said.items[0]["point"]
        for kind in _ANSWERED.get(message["cause"], ""):
            for station in (message["common_address"], 0xFFFF):
                key = [asker, station, message["type_id"], message["originator"]]
                yield kind + ":".join(map(str, key if point is None else [*key, point]))


def _time(one):
    stamp = one and one[5]["metadata"]["timestamp"]
    return stamp and stamp["unix_ns"]


def _echoes(asked, told):
    """What a response says about each item of its request, and whether that is sure.

    Both can name a point more than once. It is not sure if they do so another number of times,
    and the response does not have the same state each time."""
    places, states, found = defaultdict(list), defaultdict(list), {}
    for ordinal, item in enumerate(asked):
        places[item["type"], item["point"]].append(ordinal)
    for item in told:
        states[item["type"], item["point"]].append(item["command_status"])
    for key, ordinals in places.items():
        said = states[key]
        if len(said) == len(ordinals):
            found.update(zip(ordinals, ((state, True) for state in said), strict=True))
        elif said:
            sure = len(set(said)) == 1
            found.update(dict.fromkeys(ordinals, (said[0] if sure else None, sure)))
    return found


def _outcome(pair, association, role, refused, sure, alone):
    """What became of the request that a row is about. A reply that can belong to another one says
    nothing certain about it, but a row of that reply keeps what the reply itself says."""
    if association == "candidate" and not (refused and role == "response"):
        return "candidate"
    if refused:
        return "rejected"
    if not sure:
        return "unresolved"
    if pair["status"] == "paired":
        return "answered"
    if pair["status"] == "ambiguous":
        return "ambiguous"
    if role == "unknown":
        return "unresolved"
    return alone()
