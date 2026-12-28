"""Project verified replay results, retaining their original evidence links.

`rows` hold one item for each register or coil whose value a message carries.
`exchanges` hold one entry for every Modbus request, with or without its
response, and for every response without a request. Reads of packed bits, mask
writes, rejected and unanswered requests appear only there. `gaps` hold the time
of bytes that belong to no message. `points` hold what the messages of the other two protocols
say, which `point_rows` explains, and `unread` why a search of them is not complete.

A long connection is decoded in parts. Each message is in the rows of one part. If the
response is in a later part than its request, both have an entry. Its identifier follows
from the first byte of the message, so it is the same however the connection is divided.
"""

import hashlib
from collections import defaultdict
from pathlib import Path

from . import point_rows
from .common import MAX_REPLAY, Problem, canonical, digest

SCHEMA = "pcap-evidence.transaction-row.v2"
EXCHANGE = "pcap-evidence.modbus-exchange.v2"
# What the identifiers are made of. They name what was seen, so they stay the same when a row says
# more or says it in other words.
_NAME = "pcap-evidence.transaction-row.v1"
_EXCHANGE_NAME = "pcap-evidence.modbus-exchange.v1"
# How sure each reason of a pair is, as `transaction::Verdict` has it. The tests compare the two.
PAIRED = {
    "matching_identifiers_not_causality": "verified",
    "matched_by_order": "verified",
    "candidate_unverified_boundary": "candidate",
    "matched_by_order_unverified_boundary": "candidate",
}
SEVERAL = frozenset(
    (
        "competing_observation",
        "identifier_reuse",
        "request_response_capture_directions_not_opposite",
    )
)
# How a connection ended. After the last one bytes are missing, and the reply can be in them.
_ENDS = ("closed", "reset")
_AFTER_LOSS = "reset_after_loss"
# What each message has before its content.
_HEADER = {"transaction_id", "protocol_id", "length", "unit_id", "function"}
# The field with one entry per item, by function, for each role.
_ITEMS = {
    "request": {
        5: "coil_value",
        6: "wire_value",
        15: "value",
        16: "register_u16",
        23: "register_u16",
    },
    "response": {3: "register_u16", 4: "register_u16", 23: "register_u16"},
}
_SPACES = {1: "coil", 2: "discrete_input", 4: "input_register", 5: "coil", 15: "coil"}
_SPACES |= dict.fromkeys((3, 6, 16, 22, 23), "holding_register")
_READS = {
    1: ("starting_address_zero_based", "quantity"),
    2: ("starting_address_zero_based", "quantity"),
    3: ("starting_address_zero_based", "quantity"),
    4: ("starting_address_zero_based", "quantity"),
    23: ("read_start_zero_based", "read_quantity"),
}
_WRITES = {
    5: ("address_zero_based", None),
    6: ("address_zero_based", None),
    15: ("starting_address_zero_based", "quantity"),
    16: ("starting_address_zero_based", "quantity"),
    22: ("address_zero_based", None),
    23: ("write_start_zero_based", "write_quantity"),
}


def _require(ok):
    if not ok:
        raise Problem("transaction_evidence_mismatch", "replay", "verify_job")


def order(row):
    """Display order uses the first exported frame, irrespective of clock quality."""
    point = row["capture_point"]
    if isinstance(point, str):
        point = (1, point)
    else:
        point = (0, point["store"], point["key"], point["version"])
    return (
        point,
        row["epoch"],
        int(row["revision"]),
        row["session"],
        int(row["first_frame"]),
        row.get("offset", 0),
        row.get("ordinal", 0),
        row["id"],
    )


def _origin(span):
    return span["member"], span["frame"]


def _positions(export, packets):
    """Count packets from the start of the session, also in an export of a part."""
    part = export.get("part") or dict(first="1", first_frame="1")
    start = int(part["first"]) - int(part["first_frame"]) + 1
    return {_origin(p["id"]): (i, p) for i, p in enumerate(packets, start)}


def flow_scopes(result):
    """The scope of each flow. The engine renumbers the sections of connections that follow a
    missing file, so the section comes from the capture."""
    sections = {_origin(p["origin"]): p["logical_section"] for p in result["export"]["packets"]}
    return {
        flow["id"]: dict(
            {"tunnel_path": []},
            **flow["scope"] | dict(section=sections[_origin(flow["packets"][0])]),
        )
        for flow in result["replay"]["analysis"]["flows"]
    }


def _waiting(text):
    """A request that waits at the start of a part, and what it reads if the planner says that.
    Only then the identifiers of Modbus have two more numbers."""
    fields = text.split(":")
    if len(fields) != 5 or not text[0].isdigit():
        return text, None
    return ":".join(fields[:3]), tuple(map(int, fields[3:]))


def _key(message):
    """The identifiers as the planner has them."""
    fields = message["fields"]
    key = [fields[name][0]["value"] for name in ("transaction_id", "unit_id", "function")]
    return ":".join(map(str, (*key[:2], key[2] & 0x7F)))


class _Beside:
    """What is known about a request beyond the messages of its flow: how its connection ended, and
    what the planner says about the packets that a part of a connection does not show."""

    def __init__(self, part, ends):
        self.whole = part is None
        self.ends = {row["flow"]: row["end"] for row in ends}
        _require(len(self.ends) == len(ends))
        _require({*self.ends.values()} <= {*_ENDS, _AFTER_LOSS})
        part = part or dict(first="1", first_frame="1", later="none")
        self.begins = part["first"] == part["first_frame"]
        start, later = part.get("start"), part.get("later")
        # The name of the protocol and two sequence numbers come first. None is an identifier.
        self.open = None if start is None else dict(map(_waiting, start.split(",")))
        self.later = None if later is None else later.split(",")

    def reply_to(self, flow, sequence):
        """What became of the request without a reply whose first byte has this sequence number.
        Only the end of the connection says that no reply comes any more."""
        name = str(sequence)
        if self.later is None or "?" + name in self.later:
            return "unresolved"
        if name in self.later:
            return "answered_later"
        # A part does not show the whole end, and its planner has read all of the connection.
        end = self.ends.get(str(flow)) if self.whole else self.later[0]
        if end == _AFTER_LOSS:
            return "unresolved"
        return "unanswered" if end in _ENDS else "open"

    def request_of(self, keys):
        """Where the request is to which a response with one of these identifiers belongs."""
        if self.begins:
            return "no_request"
        if self.open is None:
            return "unresolved"
        return "no_request" if self.open.keys().isdisjoint(keys) else "asked_earlier"

    def request_of_message(self, response):
        return self.request_of([_key(response)])

    def read_earlier(self, pair, message):
        """The first item and the number of items that the request of a response reads, if an
        earlier part has it and the planner says so."""
        if self.begins or not self.open or pair["reason"] != "request_not_observed":
            return None
        return self.open.get(_key(message))


def _reported(bundle, side, message):
    """Whether this part has the rows of a message, and not one of the parts next to it."""
    reported = bundle.get("reported", {}).get(side)
    return reported is None or str(message) in reported


def _messages(bundle, candidate, analysis, packets):
    # #13 emits one MBAP header per ADU, in the candidate's message order.
    # Keep repeated requests separate even when their transaction IDs match.
    groups = defaultdict(list)
    for field in bundle["fields"]:
        role = field["role"]
        if role not in ("request", "response"):
            continue
        if field["name"] == "transaction_id":
            groups[role].append(defaultdict(list))
        groups[role][-1][field["name"]].append(field)
    for role, fields in groups.items():
        for i, (values, event) in enumerate(zip(fields, candidate[role + "s"], strict=True)):
            app = analysis["applications"][int(event["application"])]
            msg = app["data"]["messages"][int(event["message"])]
            _require(app["flow"] == str(bundle["flow"]) and app["protocol"] == "modbus")
            _require(msg["transaction"] == values["transaction_id"][0]["value"])
            _require(msg["unit"] == values["unit_id"][0]["value"])
            first, packet = min(
                (packets[_origin(p)] for p in msg["raw"]["packets"]), key=lambda p: p[0]
            )
            (begin,) = (span for span in msg["raw"]["spans"] if span["start"] == "0")
            stream = analysis["flows"][int(bundle["flow"])]["streams"][int(app["direction"])]
            yield dict(
                role=role,
                event=event,
                fields=values,
                first=first,
                place=dict(
                    member=begin["member"], frame=begin["frame"], offset=begin["packet_start"]
                ),
                sequence=(int(stream["base_sequence"]) + int(msg["stream_offset"])) % 2**32,
                timestamp=packet["metadata"]["timestamp"],
                server=packet["destination" if role == "request" else "source"],
                client=packet["source" if role == "request" else "destination"],
                reference=values["transaction_id"][0]["reference"],
                reported=_reported(bundle, role + "s", i),
                framing="verified" if msg["boundary_verified"] else "candidate",
            )


def _address(word, function, ordinal, request, response, pair, candidate, refs):
    """A response cannot borrow a request's address without the read verdict."""
    reading = word["role"] == "response"
    if reading:
        mapping = candidate.get("read_mapping")
        if not request or not mapping or word["address_reference"] is None:
            return dict(
                address=None,
                address_basis=None,
                address_reference=None,
                starting_address=None,
                start_reference=None,
            )
        _require(
            mapping["request"] == request["event"] and mapping["response"] == response["event"]
        )
        _require(mapping["address_rule"] == "starting_address_plus_zero_based_value_index")
        _require(ordinal < mapping["quantity"])
    name = "starting_address_zero_based"
    if function == 23:
        name = "read_start_zero_based" if reading else "write_start_zero_based"
    elif function in (5, 6):
        name = "address_zero_based"
    (start,) = request["fields"][name]
    first = start["value"]
    if function in (5, 6):
        _require(ordinal == 0)
        reference = start["reference"]
        basis = "direct_wire_field"
    elif function == 15:
        # The bundle derives no reference for each of up to 1,968 coils.
        reference = start["reference"]
        basis = "starting_address_plus_record_ordinal"
    else:
        reference = word["address_reference"]
        derived = refs[reference]
        _require(derived["kind"] == "address")
        _require(
            {p["name"]: p["value"] for p in derived["parameters"]}
            == {"role": word["role"], "ordinal": str(ordinal)}
        )
        inputs = [start["reference"]]
        basis = "starting_address_plus_record_ordinal"
        if reading:
            _require(mapping["starting_address_zero_based"] == first)
            inputs.append(pair["reference"])
            basis = "pairing_read_mapping"
        _require(derived["inputs"] == inputs and word["address"] == first + ordinal)
    _require(0 <= first <= first + ordinal <= 65535)
    return dict(
        address=first + ordinal,
        address_basis=basis,
        address_reference=reference,
        starting_address=first,
        start_reference=start["reference"],
    )


def _address_earlier(first, ordinal):
    """No bundle of this part has the request, so there is nothing to refer to."""
    _require(0 <= first <= first + ordinal <= 65535)
    return dict(
        address=first + ordinal,
        address_basis="earlier_request",
        address_reference=None,
        starting_address=first,
        start_reference=None,
    )


def _time(message):
    timestamp = message and message["timestamp"]
    return (timestamp["unix_ns"], timestamp["raw"]) if timestamp else (None, None)


def _first(fields, name):
    return fields[name][0]["value"] if name in fields else None


def association(pair):
    """How sure it is that this reply belongs to this request. It is verified only if the start
    of the connection and all packets before the reply were captured, and each request with the
    same identifier has one reply until then. Otherwise the reply is a candidate, because it could
    belong to another request."""
    status, reason = pair["status"], pair["reason"]
    if status == "paired" and reason in PAIRED:
        return PAIRED[reason]
    # Whoever does not know a reason cannot say how sure the pair is.
    _require(status == ("ambiguous" if reason in SEVERAL else "unpaired"))
    _require(reason not in PAIRED)
    return "ambiguous" if reason in SEVERAL else "none"


def _id(name, base, msg, ordinal=None):
    """The name of what was seen: the message that begins with this byte of this packet, or an
    item of it. It stays the same with later files, another division and a newer decoder."""
    seen = {k: base[k] for k in ("capture_point", "epoch", "session")}
    return digest(dict(seen, schema=name, role=msg["role"], ordinal=ordinal, **msg["place"]))


def _outcome(bundle, role, request, response, beside):
    """What became of the request, and what the reply says. An exception rejects the request that
    it belongs to, and an echo or a value reports success. If the reply can also belong to another
    request, nothing certain follows for this one. A row of the reply keeps what the reply says."""
    pair = bundle["pairing"]
    code = _first(response["fields"], "exception_code") if response else None
    reply = None
    if response:
        # If it says nothing after its function, nobody can read what does come there.
        said = response["fields"].keys() - _HEADER
        reply = "exception" if code is not None else "accepted" if said else "unclear"
    candidate = association(pair) == "candidate"
    if code is not None and not (candidate and role == "request"):
        outcome = "exception"
    elif pair["status"] == "paired":
        outcome = "candidate" if candidate else "answered"
    elif pair["status"] == "ambiguous":
        outcome = "ambiguous"
    elif pair["reason"] == "captured_function_explicitly_suppresses_response":
        outcome = "no_response_expected"
    elif pair["reason"] == "response_not_observed":
        outcome = beside.reply_to(bundle["flow"], request["sequence"])
    elif pair["reason"] == "request_not_observed":
        outcome = beside.request_of_message(response)
    else:
        # Loss and unverified messages leave the other side undetermined.
        outcome = "unresolved"
    return dict(outcome=outcome, reply=reply, exception_code=code)


def _span(fields, names, function):
    if fields is None or function not in names:
        return None
    start, quantity = names[function]
    if start not in fields:
        return None
    return dict(start=_first(fields, start), quantity=_first(fields, quantity) if quantity else 1)


def _exchanges(bundle, messages, matched, base, beside):
    """One entry per request with its response. A response stands alone if its request was not
    captured, or if another part has the entry of that."""
    pair = bundle["pairing"]
    for msg in messages:
        asking = msg["role"] == "request"
        if matched and not asking and matched["request"]["reported"]:
            continue
        request = msg if asking else matched.get("request")
        response = matched.get("response") if asking else msg
        fields = msg["fields"]
        function = fields["function"][0]["value"] & 0x7F
        asked = request and request["fields"]
        read, write = (_span(asked, names, function) for names in (_READS, _WRITES))
        if not asking and (earlier := beside.read_earlier(pair, msg)):
            read = dict(zip(("start", "quantity"), earlier, strict=True))
        kinds = [k for k, names in (("read", _READS), ("write", _WRITES)) if function in names]
        identity = dict(
            schema=EXCHANGE,
            **base,
            flow=int(bundle["flow"]),
            transaction=int(bundle["transaction"]),
            message=msg["event"],
            role=msg["role"],
            transaction_id=fields["transaction_id"][0]["value"],
            source_function=function,
            operation="_".join(kinds) or "other",
            space=_SPACES.get(function),
            client=msg["client"],
            server=msg["server"],
            unit_id=fields["unit_id"][0]["value"],
        )
        yield dict(
            identity,
            id=_id(_EXCHANGE_NAME, base, msg),
            **_outcome(bundle, msg["role"], request, response, beside),
            read=read,
            write=write,
            first_frame=str(min(m["first"] for m in (request, response) if m)),
            **_times(request, response),
            association=association(pair),
            framing=msg["framing"],
            pairing_status=pair["status"],
            pairing_reason=pair["reason"],
            pairing_reference=pair["reference"],
            unit_reference=fields["unit_id"][0]["reference"],
            function_reference=fields["function"][0]["reference"],
            bundle_sha256=bundle["bundle_sha256"],
        )


def _times(request, response):
    req_ns, req_raw = _time(request)
    rsp_ns, rsp_raw = _time(response)
    return dict(
        request_time_ns=req_ns,
        request_clock=req_raw,
        response_time_ns=rsp_ns,
        response_clock=rsp_raw,
        request_reference=request and request["reference"],
        response_reference=response and response["reference"],
    )


def _items(bundle, messages, matched, candidate, packets, base, beside):
    refs = {r["sha256"]: r for r in bundle["references"]}
    pair = bundle["pairing"]
    for msg in messages:
        fields = msg["fields"]
        function = fields["function"][0]["value"]
        writing = msg["role"] == "request"
        if function not in _ITEMS[msg["role"]]:
            continue
        request = msg if writing else matched.get("request")
        response = matched.get("response") if writing else msg
        outcome = _outcome(bundle, msg["role"], request, response, beside)
        first = min(m["first"] for m in (request, response) if m)
        words = fields[_ITEMS[msg["role"]][function]]
        earlier = None if writing else beside.read_earlier(pair, msg)
        space = _SPACES[function]
        for ordinal, word in enumerate(words):
            value = word["value"]
            _require(word["status"] == "observed")
            if space == "coil":
                _require(type(value) is bool)
                value = int(value)
            _require(type(value) is int and 0 <= value <= 65535)
            span = min(
                (refs[ref] for ref in word["witnesses"]), key=lambda s: packets[_origin(s)][0]
            )
            identity = dict(
                schema=SCHEMA,
                **base,
                flow=int(bundle["flow"]),
                transaction=int(bundle["transaction"]),
                message=msg["event"],
                ordinal=ordinal,
                transaction_id=fields["transaction_id"][0]["value"],
                operation="write" if writing else "read",
                source_function=function,
                server=msg["server"],
                unit_id=fields["unit_id"][0]["value"],
            )
            if earlier and earlier[1] == len(words):
                address = _address_earlier(earlier[0], ordinal)
            else:
                address = _address(
                    word, function, ordinal, request, response, pair, candidate, refs
                )
            yield dict(
                **identity,
                id=_id(_NAME, base, msg, ordinal),
                **address,
                first_frame=str(first),
                member=span["member"],
                frame=span["frame"],
                space=space,
                value=value,
                value_reference=word["reference"],
                **_times(request, response),
                **outcome,
                association=association(pair),
                framing=msg["framing"],
                pairing_status=pair["status"],
                pairing_reason=pair["reason"],
                pairing_reference=pair["reference"],
                unit_reference=fields["unit_id"][0]["reference"],
                function_reference=fields["function"][0]["reference"],
                bundle_sha256=bundle["bundle_sha256"],
            )


def _region(bundle, region, refs, packets, extent):
    """Bytes that no message accounts for, and the times of the packets around them."""
    times = [
        packets[_origin(refs[ref])][1]["metadata"]["timestamp"]["unix_ns"]
        for ref in refs[region["reference"]]["inputs"]
        if "frame" in refs[ref]
    ]
    if region["reason"] == "missing_capture_bytes":
        observed = bundle["observations"]
        edges = [
            [(r["direction"], at) for at in (int(r["offset"]), int(r["offset"]) + int(r["length"]))]
            for r in observed
        ]
        missing = [edges[i] for i in region["ranges"]]
        starts, ends = ({edge[side] for edge in edges} for side in (0, 1))
        # Without a packet on one side the gap can last from the start of the connection
        # or to its end.
        if any(start not in ends for start, _ in missing):
            times.append(extent[0])
        if any(end not in starts for _, end in missing):
            times.append(extent[1])
    start = end = None
    if times and None not in times:
        start, end = (str(edge(map(int, times))) for edge in (min, max))
    return dict(reason=region["reason"], start_ns=start, end_ns=end)


def _build(result, entry, services_only):
    analysis = result["replay"]["analysis"]
    candidates = defaultdict(list)
    for candidate in analysis["transaction_candidates"]:
        if candidate["protocol"] in ("modbus", *point_rows.PROTOCOLS):
            candidates[candidate["flow"]].append(candidate)
    packets = _positions(result["export"], analysis["packets"])
    part = result["export"].get("part")
    scopes = flow_scopes(result)
    base = dict(
        capture_point=entry["capture_point"],
        epoch=entry["epoch"],
        revision=entry["revision"],
        session=result["inputs"]["session"],
        analysis_key=result["key"],
    )
    if "part" in result["inputs"]:
        # With the session it is enough to make the replay again.
        base["part"] = result["inputs"]["part"]
    _require(result["export"]["snapshot_sha256"] == base["analysis_key"])
    beside = _Beside(part, result["replay"]["connection_ends"])
    rows, exchanges, maps, replied, units, points = [], [], [], [], {}, []
    # The engine decodes nothing when a connection could be two protocols.
    regions = {
        ("flow", app["flow"]): "protocol_ambiguous"
        for app in analysis["applications"]
        if app["protocol"] == "ambiguous"
    }
    if part and "modbus" in part["protocols"][:-1] + part["protocols"][1:]:
        # The start could be one of several protocols. Nothing here may say which.
        if not analysis["applications"]:
            regions["part"] = "protocol_ambiguous"
    for edge in result["replay"]["applied_boundaries"]:
        # Packets that could belong to another connection as well were left out.
        if edge["reason"] in ("ambiguous_excluded", "fragment_unassigned"):
            regions[edge["reason"]] = edge["reason"]
    unread = dict(regions)
    clocks = [p["metadata"]["timestamp"]["unix_ns"] for p in analysis["packets"]]
    known = [int(t) for t in clocks if t is not None]
    extent = (min(known), max(known)) if known else (None, None)
    gaps = {}
    remaining = MAX_REPLAY

    def charge(item, artifact):
        nonlocal remaining
        remaining -= len(canonical(item)) + 1
        if remaining < 0:
            raise Problem("view_limit", artifact, "reduce_input", limit=MAX_REPLAY)

    reader = point_rows.Reader(analysis, packets, _origin, _require, _reported, beside)
    for bundle in result["bundles"]:
        _require(bundle["snapshot_sha256"] == base["analysis_key"])
        if bundle["protocol"] in point_rows.PROTOCOLS:
            unread |= {item["reference"]: item["reason"] for item in bundle["undecoded"]}
            if bundle["fields"]:
                flow = str(bundle["flow"])
                candidate = candidates[flow][int(bundle["transaction"])]
                _require(candidate["protocol"] == bundle["protocol"])
                scoped = dict(base, scope=scopes[flow])
                for row in reader.rows(bundle, candidate, scoped, association, _id):
                    charge(row, "point_rows")
                    if not services_only:
                        points.append(row)
            continue
        if bundle["protocol"] != "modbus":
            continue
        references = {r["sha256"]: r for r in bundle["references"]}
        for item in bundle["undecoded"]:
            regions[item["reference"]] = item["reason"]
            gaps[item["reference"]] = _region(bundle, item, references, packets, extent)
        if not bundle["fields"]:
            continue
        flow = str(bundle["flow"])
        candidate = candidates[flow][int(bundle["transaction"])]
        _require(candidate["protocol"] == "modbus")
        if candidate.get("unclassified_messages"):
            regions[bundle["pairing"]["reference"]] = "message_role_unknown"
        messages = list(_messages(bundle, candidate, analysis, packets))
        matched = {}
        if bundle["pairing"]["status"] == "paired":
            matched = {msg["role"]: msg for msg in messages}
            _require(len(messages) == len(matched) == 2)
        messages = [m for m in messages if m["reported"]]
        scoped = dict(base, scope=scopes[flow])
        rest = matched, candidate, packets, scoped, beside
        for exchange in _exchanges(bundle, messages, matched, scoped, beside):
            server, unit = exchange["server"], exchange["unit_id"]
            units[digest(server), unit] = dict(server=server, unit_id=unit)
            charge(exchange, "exchanges")
            if not services_only:
                exchanges.append(exchange)
        ids = {}
        for row in _items(bundle, messages, *rest):
            charge(row, "transaction_rows")
            if not services_only:
                rows.append(row)
            ids[row["value_reference"]] = row["id"]
        if matched and [m["role"] for m in messages] == ["response"]:
            for row in _items(bundle, [matched["request"]], *rest):
                charge(row, "transaction_rows")
                if not services_only:
                    replied.append(row)
        # Multi-word interpretations apply at their starting address once.
        for model in bundle["interpretations"]:
            row_id = ids.get(model["field_references"][0])
            if row_id:
                projected = dict(model, row_id=row_id)
                charge(projected, "transaction_maps")
                if not services_only:
                    maps.append(projected)
    if services_only:
        return list(units.values())
    return dict(
        rows=sorted(rows, key=order),
        exchanges=sorted(exchanges, key=order),
        maps=maps,
        # What a write of an earlier part carries, to which only this part has the reply.
        replied=sorted(replied, key=order),
        undecoded=list(regions.values()),
        gaps=list(gaps.values()),
        points=sorted(points, key=order),
        unread=list(unread.values()),
    )


def build(result, data):
    """Read only a verified result of Replay and its pinned workspace dataset."""
    return _validated(result, data, services_only=False)


def service_units(result, data):
    """Charge and validate the same evidence as build, retaining only server/unit pairs."""
    return _validated(result, data, services_only=True)


def services(result, data):
    """Whether a result has Modbus at all, and the units that answered in it."""
    observed = (
        field["name"] == "function" and field["status"] == "observed"
        for bundle in result["bundles"]
        if bundle["protocol"] == "modbus"
        for field in bundle["fields"]
    )
    return dict(modbus=any(observed), units=service_units(result, data))


def _validated(result, data, *, services_only):
    try:
        return _build(result, data["entry"], services_only)
    except Problem:
        raise
    except (KeyError, IndexError, ValueError, TypeError, AttributeError) as exc:
        raise Problem("transaction_evidence_mismatch", "replay", "verify_job") from exc


def identity():
    """The snapshot names the code that emits these typed rows."""
    code = hashlib.sha256()
    for path in (__file__, point_rows.__file__):
        code.update(hashlib.sha256(Path(path).read_bytes()).digest())
    return dict(schema_version=2, builder_sha256=code.hexdigest())
