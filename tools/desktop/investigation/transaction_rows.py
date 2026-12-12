"""Project verified replay results to wire items, retaining their original evidence links."""

from collections import defaultdict

from .common import MAX_DOC, Problem, canonical, digest

SCHEMA = "pcap-evidence.transaction-row.v1"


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
        row["ordinal"],
        row["id"],
    )


def _origin(span):
    return span["member"], span["frame"]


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
        for values, event in zip(fields, candidate[role + "s"], strict=True):
            app = analysis["applications"][int(event["application"])]
            msg = app["data"]["messages"][int(event["message"])]
            _require(app["flow"] == str(bundle["flow"]) and app["protocol"] == "modbus")
            _require(msg["transaction"] == values["transaction_id"][0]["value"])
            _require(msg["unit"] == values["unit_id"][0]["value"])
            first, packet = min(
                (packets[_origin(p)] for p in msg["raw"]["packets"]), key=lambda p: p[0]
            )
            yield dict(
                role=role,
                event=event,
                fields=values,
                first=first,
                timestamp=packet["metadata"]["timestamp"],
                server=packet["destination" if role == "request" else "source"],
                reference=values["transaction_id"][0]["reference"],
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
    elif function == 6:
        name = "address_zero_based"
    (start,) = request["fields"][name]
    first = start["value"]
    if function == 6:
        _require(ordinal == 0)
        reference = start["reference"]
        basis = "direct_wire_field"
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


def _time(message):
    timestamp = message and message["timestamp"]
    return (timestamp["unix_ns"], timestamp["raw"]) if timestamp else (None, None)


def _items(bundle, candidate, analysis, packets, base):
    refs = {r["sha256"]: r for r in bundle["references"]}
    pair = bundle["pairing"]
    messages = list(_messages(bundle, candidate, analysis, packets))
    matched = {}
    if pair["status"] == "paired":
        matched = {msg["role"]: msg for msg in messages}
        _require(len(messages) == len(matched) == 2)
    for msg in messages:
        fields = msg["fields"]
        function = fields["function"][0]["value"]
        writing = msg["role"] == "request"
        if function not in ((6, 16, 23) if writing else (3, 4, 23)):
            continue
        request = msg if writing else matched.get("request")
        response = matched.get("response") if writing else msg
        req_ns, req_raw = _time(request)
        rsp_ns, rsp_raw = _time(response)
        first = min(m["first"] for m in (request, response) if m)
        words = fields["wire_value" if function == 6 else "register_u16"]
        for ordinal, word in enumerate(words):
            _require(
                word["status"] == "observed"
                and type(word["value"]) is int
                and 0 <= word["value"] <= 65535
            )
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
            address = _address(word, function, ordinal, request, response, pair, candidate, refs)
            yield dict(
                **identity,
                id=digest(identity),
                **address,
                first_frame=str(first),
                member=span["member"],
                frame=span["frame"],
                space="input_register" if function == 4 else "holding_register",
                value=word["value"],
                value_reference=word["reference"],
                request_time_ns=req_ns,
                request_clock=req_raw,
                response_time_ns=rsp_ns,
                response_clock=rsp_raw,
                request_reference=request and request["reference"],
                response_reference=response and response["reference"],
                pairing_status=pair["status"],
                pairing_reason=pair["reason"],
                pairing_reference=pair["reference"],
                unit_reference=fields["unit_id"][0]["reference"],
                function_reference=fields["function"][0]["reference"],
                bundle_sha256=bundle["bundle_sha256"],
            )


def _build(result, entry, services_only):
    analysis = result["replay"]["analysis"]
    candidates = defaultdict(list)
    for candidate in analysis["transaction_candidates"]:
        if candidate["protocol"] in ("modbus", "dnp3"):
            candidates[candidate["flow"]].append(candidate)
    packets = {_origin(p["id"]): (i, p) for i, p in enumerate(analysis["packets"], 1)}
    scopes = {flow["id"]: dict({"tunnel_path": []}, **flow["scope"]) for flow in analysis["flows"]}
    base = dict(
        capture_point=entry["capture_point"],
        epoch=entry["epoch"],
        revision=entry["revision"],
        session=result["inputs"]["session"],
        analysis_key=result["key"],
    )
    _require(result["export"]["snapshot_sha256"] == base["analysis_key"])
    rows, maps, regions, units = [], [], {}, {}
    remaining = MAX_DOC
    for bundle in result["bundles"]:
        if bundle["protocol"] != "modbus":
            continue
        _require(bundle["snapshot_sha256"] == base["analysis_key"])
        for item in bundle["undecoded"]:
            regions[item["reference"]] = item["reason"]
        if not bundle["fields"]:
            continue
        flow = str(bundle["flow"])
        candidate = candidates[flow][int(bundle["transaction"])]
        _require(candidate["protocol"] == "modbus")
        ids = {}
        for row in _items(bundle, candidate, analysis, packets, dict(base, scope=scopes[flow])):
            remaining -= len(canonical(row)) + 1
            if remaining < 0:
                raise Problem("view_limit", "transaction_rows", "reduce_input")
            if services_only:
                server, unit = row["server"], row["unit_id"]
                units[digest(server), unit] = dict(server=server, unit_id=unit)
            else:
                rows.append(row)
            ids[row["value_reference"]] = row["id"]
        # Multi-word interpretations apply at their starting address once.
        for model in bundle["interpretations"]:
            row_id = ids.get(model["field_references"][0])
            if row_id:
                projected = dict(model, row_id=row_id)
                remaining -= len(canonical(projected)) + 1
                if remaining < 0:
                    raise Problem("view_limit", "transaction_maps", "reduce_input")
                if not services_only:
                    maps.append(projected)
    if services_only:
        return list(units.values())
    return dict(rows=sorted(rows, key=order), maps=maps, undecoded=list(regions.values()))


def build(result, data):
    """Read only a verified Replay.read_result and its pinned workspace dataset."""
    return _validated(result, data, services_only=False)


def service_units(result, data):
    """Charge and validate the same rows as build, retaining only distinct server/unit pairs."""
    return _validated(result, data, services_only=True)


def _validated(result, data, *, services_only):
    try:
        return _build(result, data["entry"], services_only)
    except Problem:
        raise
    except (KeyError, IndexError, ValueError, TypeError, AttributeError) as exc:
        raise Problem("transaction_evidence_mismatch", "replay", "verify_job") from exc


def identity():
    """The snapshot names the code that emits these typed rows."""
    import hashlib
    from pathlib import Path

    return dict(
        schema_version=1, builder_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    )
