"""Turn stored write requests into evidence, and check statements against it.

A sentence about a write is always rendered here from the evidence. A provider
only says which evidence it means and what it believes, so its own numbers and
prose never appear as a checked statement.
"""

from datetime import datetime, timedelta

from . import transaction_rows
from .common import HEX, Problem, canonical

# The Modbus application protocol names these codes.
_EXCEPTIONS = {
    1: "illegal function",
    2: "illegal data address",
    3: "illegal data value",
    4: "server device failure",
    5: "acknowledge, still processing",
    6: "server device busy",
    8: "memory parity error",
    10: "gateway path unavailable",
    11: "gateway target failed to respond",
}
_REPLIES = {
    "answered": "The device replied that it accepted the request.",
    "unanswered": "No reply was captured.",
    "answered_later": "The device replied, but so much later that a search lists that reply on "
    "its own.",
    "ambiguous": "Other messages share its transaction ID, so its reply is uncertain.",
    "unresolved": "Its reply is unknown, because packets are missing or could not be decoded, or "
    "because several requests with its transaction ID waited at the same time.",
}
_SHOWN = 8


def _require(ok):
    if not ok:
        raise Problem("invalid_model_output", "claims", "check_provider")


def utc(ns):
    seconds, nanos = divmod(int(ns), 10**9)
    try:
        time = datetime(1970, 1, 1) + timedelta(seconds=seconds)
    except OverflowError:
        return f"Unix time {ns} ns"
    fraction = f".{nanos:09}".rstrip("0") if nanos else ""
    return f"{time.isoformat(sep=' ')}{fraction} UTC"


def _spans(refs, *keys):
    """Where these fields are, as one range per packet. The fields follow each other on the wire."""
    found = {}
    for key in keys:
        for span in (refs[k] for k in refs[key]["inputs"]):
            place = {k: span[k] for k in ("member", "frame", "record_sha256", "record_offset")}
            start = span["data_offset"] + span["packet_offset"]
            ranges = found.setdefault(canonical(place), (place, []))[1]
            ranges.append((start, start + span["length"]))
    return [
        dict(place, start=min(ranges)[0], length=max(end for _, end in ranges) - min(ranges)[0])
        for place, ranges in found.values()
    ]


def _fields(bundle, name):
    return [f for f in bundle["fields"] if f["role"] == "request" and f["name"] == name]


def _item(pin, exchange, projection, bundle):
    """One write request, its items in address order, and the reply it received."""
    refs = {r["sha256"]: r for r in bundle["references"]}
    same = ("bundle_sha256", "message")
    items = [
        row
        for row in projection["rows"]
        if row["operation"] == "write" and all(row[k] == exchange[k] for k in same)
    ]
    maps = {m["row_id"]: m for m in projection["maps"]}
    masks = None
    values = [row["value"] for row in items]
    evidence = [row["value_reference"] for row in items]
    starts = [row["start_reference"] for row in items[:1]]
    if exchange["source_function"] == 22:
        fields = [_fields(bundle, name) for name in ("and_mask", "or_mask")]
        if all(fields):
            masks = {name: f[0]["value"] for name, f in zip(("and", "or"), fields, strict=True)}
            evidence = [f[0]["reference"] for f in fields]
            starts = [f["reference"] for f in _fields(bundle, "address_zero_based")]
    readings = [
        dict(address=row["address"], **{k: maps[row["id"]][k] for k in ("name", "value", "unit")})
        for row in items
        if row["id"] in maps and maps[row["id"]]["status"] == "interpreted"
    ]
    return dict(
        row=exchange["id"],
        citation=dict(snapshot=pin, row=exchange["id"]),
        write=dict(
            {
                k: exchange[k]
                for k in (
                    "request_time_ns",
                    "client",
                    "server",
                    "unit_id",
                    "transaction_id",
                    "source_function",
                    "space",
                    "outcome",
                    "exception_code",
                    "association",
                    "framing",
                )
            },
            span=exchange["write"],
            values=values or None,
            masks=masks,
            readings=readings,
        ),
        **{
            k: exchange[k]
            for k in (
                *({"part"} & exchange.keys()),
                "session",
                "analysis_key",
                "bundle_sha256",
                "first_frame",
                "response_time_ns",
                "pairing_status",
                "pairing_reason",
            )
        },
        references={
            k: exchange[k + "_reference"]
            for k in ("request", "response", "unit", "function", "pairing")
        },
        spans=dict(address=_spans(refs, *starts), value=_spans(refs, *evidence)),
    )


def evidence(workspace, inputs, pin, rows, jobs, room, checkpoint):
    """Reopen the replays of `rows`, latest first, and keep what fits in `room` bytes."""
    sessions = {}
    for row in rows:
        sessions.setdefault(row["analysis_key"], []).append(row)
    items = {}
    for selected in sessions.values():
        checkpoint()
        first = selected[0]
        (data,) = [
            d
            for d in inputs.values()
            if all(d["entry"][k] == first[k] for k in ("epoch", "capture_point", "revision"))
        ]
        result = workspace.replays.reopen(jobs[first["analysis_key"]])
        projection = transaction_rows.build(result, data)
        bundles = {b["bundle_sha256"]: b for b in result["bundles"]}
        for row in selected:
            items[row["id"]] = _item(pin, row, projection, bundles[row["bundle_sha256"]])
    kept = []
    for row in rows:
        room -= len(canonical(items[row["id"]]))
        if room < 0:
            break
        kept.append(items[row["id"]])
    return sorted(
        kept, key=lambda i: (int(i["write"]["request_time_ns"]), int(i["first_frame"]), i["row"])
    )


def _place(space, span):
    name = "coil" if space == "coil" else "holding register"
    if span is None:
        return f"an unknown {name}"
    first, count = span["start"], span["quantity"]
    return f"{name} {first}" if count == 1 else f"{name}s {first} to {first + count - 1}"


def sentence(write):
    """Say what was asked and what the device replied, never what happened to the plant."""
    span, values, masks = write["span"], write["values"], write["masks"]
    place = _place(write["space"], span)
    if masks:
        action = f"change {place} with masks AND 0x{masks['and']:04x} OR 0x{masks['or']:04x}"
    elif not values:
        action = f"write to {place} (values not decoded)"
    else:
        listed = ", ".join(map(str, values[:_SHOWN]))
        if len(values) > _SHOWN:
            listed += f" and {len(values) - _SHOWN} more values"
        action = f"write {listed} to {place}"
    named = [f"{r['name']} {r['value']} {r['unit']}".strip() for r in write["readings"][:_SHOWN]]
    if named:
        action += f" ({', '.join(named)})"
    code = write["exception_code"]
    exception = f"exception {code}" + (f" ({_EXCEPTIONS[code]})" if code in _EXCEPTIONS else "")
    if write["association"] == "candidate":
        reply = "A matching reply " + (
            "accepts it" if code is None else f"rejects it with {exception}"
        )
        reply += ". Packets are missing, or another request with its transaction ID got no reply "
        reply += "or two, so this reply could belong to another request."
    elif code is not None:
        reply = f"The device rejected it with {exception}."
    else:
        reply = _REPLIES.get(write["outcome"], _REPLIES["unresolved"])
    if write["framing"] == "candidate":
        reply += " It is also not certain where this message begins."
    return (
        f"{utc(write['request_time_ns'])}: {write['client']['address']} asked "
        f"{write['server']['address']} unit {write['unit_id']} to {action} "
        f"(function {write['source_function']}). {reply}"
    )


def _certain(write):
    """Whether the evidence shows what the sentence is about, and does not only suggest it."""
    return write["framing"] == "verified" and write["association"] != "candidate"


def _resolve(answer, citation, items):
    """Return how a citation resolved, and what it names in this answer."""
    if citation is None:
        return "uncited", None
    if (
        not isinstance(citation, dict)
        or citation.keys() not in ({"snapshot", "row"}, {"snapshot", "result_sha256"})
        or not all(isinstance(v, str) and HEX.fullmatch(v) for v in citation.values())
    ):
        return "malformed", None
    if citation["snapshot"] != answer["snapshot"]:
        return "out_of_scope", None
    if "row" in citation:
        item = items.get(citation["row"])
        return ("resolved", item) if item else ("unresolvable", None)
    if citation["result_sha256"] != answer["result_sha256"]:
        return "unresolvable", None
    return "resolved", answer["coverage"]["counts"]


def _check(answer, claim, items):
    _require(isinstance(claim, dict) and claim.get("kind") in ("write", "count", "prose"))
    kind = claim["kind"]
    typed = kind != "prose"
    _require(claim.keys() - {"citation"} == {"kind", "asserted" if typed else "text"})
    resolution, cited = _resolve(answer, claim.get("citation"), items)
    if not typed:
        text = claim["text"]
        _require(isinstance(text, str) and text.strip() and len(text) <= 4096)
        _require(text.replace("\n", " ").isprintable())
        label = "citation-resolved only" if resolution == "resolved" else resolution
        return dict(claim, resolution=resolution, outcome="unchecked", label=label)
    if resolution == "resolved" and ("write" in cited) != (kind == "write"):
        resolution = "unresolvable"
    if resolution != "resolved":
        text = f"The provider stated a {kind} without evidence from this answer."
        return dict(claim, text=text, resolution=resolution, outcome="unchecked", label=resolution)
    if kind == "write":
        actual, basis, text = cited["write"], "stored_bundle", sentence(cited["write"])
    else:
        actual, basis = cited["matched"], "search_result"
        text = f"The search matched {actual} write request{'' if actual == 1 else 's'}."
    # The bytes are checked either way. A candidate says that they may belong to something else.
    outcome = "verified" if kind == "count" or _certain(actual) else "candidate"
    if canonical(claim["asserted"]) != canonical(actual):
        outcome, text = "contradicted", "The provider stated something else. Evidence: " + text
    label = f"{outcome} ({basis})"
    return dict(claim, text=text, resolution=resolution, outcome=outcome, label=label)


def check(answer, completion):
    """Check every claim, and list the evidence which no claim that agrees with it reports."""
    _require(isinstance(completion, dict) and completion.keys() == {"claims"})
    claims = completion["claims"]
    _require(isinstance(claims, list) and len(claims) <= 512)
    items = {item["row"]: item for item in answer["evidence"]}
    checked = [_check(answer, claim, items) for claim in claims]
    reported = {
        c["citation"]["row"]
        for c in checked
        if c["kind"] == "write" and c["outcome"] in ("verified", "candidate")
    }
    omitted = [
        dict(row=row, text=sentence(item["write"]))
        for row, item in items.items()
        if row not in reported
    ]
    return checked, omitted
