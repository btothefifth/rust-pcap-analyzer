"""Wire observations with independent map overlays from verified session results."""

from . import transaction_rows
from .common import digest


def _clock(row, side):
    return dict(
        basis=side + "_first_packet", unix_ns=row[side + "_time_ns"], raw=row[side + "_clock"]
    )


def _row(base, kind, time, references, *, reason=None, **extra):
    refs = list(dict.fromkeys(x for x in references if x))
    return dict(
        **base,
        id=digest([base["input"], base["analysis_key"], base["transaction_row_id"], kind, refs]),
        kind=kind,
        status=kind,
        physical_effect_verified=False,
        time=time,
        references=refs,
        reason=reason,
        previous=None,
        intervals=[],
        **extra,
    )


def _events(base, row, bundle):
    write = row["operation"] == "write"
    references = [v for k, v in row.items() if k.endswith("_reference")]
    if not write:
        known = row["address"] is not None
        yield _row(
            base,
            "value_reported" if known else "raw_value",
            _clock(row, "response"),
            references,
            reason=None if known else "address_not_established",
        )
        return
    yield _row(base, "write_requested", _clock(row, "request"), references)
    if row["pairing_status"] != "paired":
        yield _row(
            base,
            "write_unconfirmed",
            _clock(row, "request"),
            references,
            reason=row["pairing_reason"],
        )
        return
    fields = [f for f in bundle["fields"] if f["role"] == "response"]
    references.extend(
        f["reference"]
        for f in fields
        if f["name"]
        in (
            "function",
            "exception_code",
            "wire_value",
            "address_zero_based",
            "starting_address_zero_based",
            "quantity",
        )
    )
    exception = next((f["value"] for f in fields if f["name"] == "exception_code"), None)
    if exception is not None:
        kind, basis = "write_rejected", "exception"
    elif row["source_function"] == 23:
        kind, basis = "write_response_observed", "read_response"
    else:
        kind = "write_acknowledged"
        basis = "address_value_echo" if row["source_function"] in (5, 6) else "start_quantity_echo"
    yield _row(
        base, kind, _clock(row, "response"), references, basis=basis, exception_code=exception
    )


def _packets(bundle, region):
    """The packets that show where a region begins and ends, in their order."""
    refs = {r["sha256"]: r for r in bundle["references"]}
    spans = [refs[k] for k in refs[region["reference"]]["inputs"] if "frame" in refs[k]]
    return sorted({(s["member"], s["frame"]) for s in spans}, key=lambda p: (p[0], int(p[1])))


def _marker(bundle, region, stamp, base):
    pair = bundle["pairing"]
    return _row(
        dict(
            base,
            transaction_row_id=None,
            transaction_id=None,
            source_function=None,
            pairing_status=pair["status"],
            pairing_reason=pair["reason"],
            address=None,
            space=None,
            raw_words=[],
        ),
        "undecoded",
        dict(
            basis="first_witness_packet",
            unix_ns=stamp and stamp["unix_ns"],
            raw=stamp and stamp["raw"],
        ),
        [region["reference"], pair["reference"]],
        reason=region["reason"],
    )


def observations(name, data, result, clocks, regions):
    """Emit one wire word per ordinal. A multi-word overlay attaches to the first. `regions` has
    what earlier parts of the same connection could not decode. Neighbors share some packets."""
    projected = transaction_rows.build(result, data)
    items = {r["value_reference"]: r["value"] for r in projected["rows"]}
    models = {r["row_id"]: r for r in projected["maps"]}
    bundles = {b["bundle_sha256"]: b for b in result["bundles"] if b["protocol"] == "modbus"}
    analysis = result["replay"]["analysis"]
    for p in analysis["packets"]:
        clocks[(p["id"]["member"], p["id"]["frame"])] = p["metadata"]["timestamp"]
    entry = data["entry"]

    def context(bundle, scope, server, unit):
        device = dict(
            input=name,
            capture_point=entry["capture_point"],
            scope=scope,
            server=server,
            unit_id=unit,
        )
        return dict(
            input=name,
            session=result["inputs"]["session"],
            # The page needs it to open the replay.
            **({"part": result["inputs"]["part"]} if "part" in result["inputs"] else {}),
            analysis_key=result["key"],
            flow=int(bundle["flow"]),
            transaction=int(bundle["transaction"]) if bundle["transaction"] is not None else None,
            bundle_sha256=bundle["bundle_sha256"],
            scope=scope,
            device=device,
            coverage=bundle["pairing"]["boundaries"],
        )

    for r in projected["rows"]:
        bundle = bundles[r["bundle_sha256"]]
        base = context(bundle, r["scope"], r["server"], r["unit_id"])
        base.update(
            transaction_row_id=r["id"],
            transaction_id=r["transaction_id"],
            source_function=r["source_function"],
            pairing_status=r["pairing_status"],
            pairing_reason=r["pairing_reason"],
            address=r["address"],
            space=r["space"],
            raw_words=[r["value"]],
        )
        model = models.get(r["id"])
        for event in _events(base, r, bundle):
            overlay = None
            if model and event["kind"] in ("value_reported", "write_requested", "raw_value"):
                overlay = dict(
                    model,
                    row_id=event["id"],
                    physical_effect_verified=False,
                    raw_words=[items[k] for k in model["field_references"]],
                )
            yield event, overlay, r["request_time_ns"]
    seen = set()
    regions.enter(result)
    scopes = transaction_rows.flow_scopes(result)
    for bundle in bundles.values():
        for region in bundle["undecoded"]:
            if region["reference"] in seen:
                continue
            seen.add(region["reference"])
            if not regions.new(bundle, region):
                continue
            packets = _packets(bundle, region)
            base = context(bundle, scopes[str(bundle["flow"])], None, None)
            yield _marker(bundle, region, clocks[packets[0]] if packets else None, base), None, None
