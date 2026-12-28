"""Turn stored write requests into evidence, and check statements against it.

A sentence about a write is always rendered here from the evidence. A provider
only says which evidence it means and what it believes, so its own numbers and
prose never appear as a checked statement.

What was asked, what became of it, and whether the list is all there is are different
statements. Each says for itself how sure it is.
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
# What is certain about the reply if the message itself is.
_KNOWN = {
    "answered": "The device replied that it accepted the request.",
    "answered_later": "The device replied, but so much later that a search lists that reply on "
    "its own.",
    "no_response_expected": "This request asks for no reply.",
}
_UNKNOWN = {
    "ambiguous": "Other messages share its transaction ID, so its reply is uncertain.",
    "unresolved": "Its reply is unknown, because packets are missing or could not be decoded, or "
    "because several requests with its transaction ID waited at the same time.",
}
# Why a reply that fits could belong to another request.
_DOUBT = "Packets are missing, or another request with its transaction ID got no reply or two"
_DOUBTS = {
    "response_time_before_request": "The reply has an earlier time than the request, because the "
    "clock was set back or files are in the wrong order"
}
# What came when nobody could see a reply any more.
_UNTIL = {
    "connection_end": "the end of the connection",
    "recording_end": "the end of the recording",
    "group_end": "the end of this group of its files",
    "not_followed": "the last packet that was seen of the connection",
}
# Why a reply can still have come.
_OPEN = {
    "recording_end": "The connection had not ended, so one can still have come.",
    "group_end": "The recording goes on in a later group, and nobody looked for one there.",
    "not_followed": "Nobody knows whether the connection ended then, so one can still have come.",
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


def _item(pin, exchange, projection, bundle, waited):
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
                    "reply",
                    "exception_code",
                    "association",
                    "framing",
                )
            },
            no_reply=waited and {k: waited[k] for k in ("until_ns", "until", "waited_ns")},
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


def evidence(workspace, inputs, pin, rows, jobs, waited, room, checkpoint):
    """Reopen the replays of `rows`, latest first, and keep what fits in `room` bytes. A row only
    says where to look, so each has to come out of its evidence again."""
    waited = {item["row"]: item for item in waited}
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
        made = {exchange["id"]: exchange for exchange in projection["exchanges"]}
        for row in selected:
            if made.get(row["id"]) != row:
                raise Problem("transaction_evidence_mismatch", "rows", "rebuild")
            bundle = bundles[row["bundle_sha256"]]
            items[row["id"]] = _item(pin, row, projection, bundle, waited.get(row["id"]))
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


def asked(write):
    """Say what was asked, never what happened to the plant."""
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
    return (
        f"{utc(write['request_time_ns'])}: {write['client']['address']} asked "
        f"{write['server']['address']} unit {write['unit_id']} to {action} "
        f"(function {write['source_function']})."
    )


def exception(code):
    return f"exception {code}" + (f" ({_EXCEPTIONS[code]})" if code in _EXCEPTIONS else "")


def _long(ns):
    """A time span in a unit that a person can read."""
    seconds = int(ns) / 10**9
    for size, unit in ((86400, "days"), (3600, "hours"), (60, "minutes")):
        if seconds >= 2 * size:
            return f"{seconds / size:.0f} {unit}"
    return f"{seconds:.3g} seconds"


def _nothing(write):
    """Until when nobody replied."""
    waited = write["no_reply"]
    if not waited or waited["until_ns"] is None:
        text = "No reply was recorded" + (f" up to {_UNTIL[waited['until']]}." if waited else ".")
    else:
        text = f"No reply was recorded up to {utc(waited['until_ns'])}, {_UNTIL[waited['until']]}"
        text += f", {_long(waited['waited_ns'])} later." if waited["waited_ns"] else "."
    if write["outcome"] == "open":
        text += " " + _OPEN[waited["until"] if waited else "not_followed"]
    return text


def _reply(write, reason):
    """What became of the request, and how sure that is."""
    outcome, code = write["outcome"], write["exception_code"]
    if outcome == "candidate":
        said = (
            "accepts it" if write["reply"] == "accepted" else f"rejects it with {exception(code)}"
        )
        why = _DOUBTS.get(reason, _DOUBT)
        return (
            f"A matching reply {said}. {why}, so this reply could belong to another request.",
            "candidate",
        )
    if outcome in _UNKNOWN:
        return _UNKNOWN[outcome], "unknown"
    waited = write["no_reply"]
    if outcome == "open" and not (waited and waited["until"] == "recording_end"):
        # Nobody looked at what came after that.
        return _nothing(write), "unknown"
    if outcome == "exception":
        text = f"The device rejected it with {exception(code)}."
    else:
        text = _nothing(write) if outcome in ("open", "unanswered") else _KNOWN[outcome]
    return text, "verified" if write["framing"] == "verified" else "candidate"


def _statement(about, text, outcome, basis):
    return dict(about=about, text=text, outcome=outcome, label=f"{outcome} ({basis})")


def statements(item):
    """What was asked, and what became of it. The first can be a fact if the second is not."""
    write = item["write"]
    text = asked(write)
    if write["framing"] != "verified":
        text += " It is not certain where this message begins."
    return [
        _statement("request", text, write["framing"], "stored_bundle"),
        _statement("reply", *_reply(write, item["pairing_reason"]), "stored_bundle"),
    ]


def _counted(answer):
    """How many there are, how many of them were checked, and whether there can be more."""
    n, listed = answer["coverage"]["counts"]["matched"], len(answer["evidence"])
    found = f"The search found {n} write request{'' if n == 1 else 's'}."
    if listed < n:
        found += f" {listed} of them are listed here and were checked. The others were not."
        count = _statement("count", found, "candidate", "search_result")
    else:
        count = _statement("count", found, "verified", "stored_bundle")
    coverage, excluded = answer["coverage"], answer["excluded"]
    doubts = ("functions", "reply_without_request", "request_time_unknown")
    if (
        coverage["coverage"] != "complete"
        or coverage["counts"]["unknown_predicate"]
        or any(excluded[name] for name in doubts)
    ):
        rest = "The search did not see everything, so there can be more."
        return [count, _statement("search", rest, "unknown", "search_result")]
    rest = "The search read all that this question is about and found no other. No second program "
    rest += "checked that."
    return [count, _statement("search", rest, "candidate", "search_result")]


def _text(parts):
    return " ".join(part["text"] for part in parts)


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


def _unchecked(claim, resolution, text, label):
    return dict(
        claim, text=text, resolution=resolution, outcome="unchecked", label=label, statements=[]
    )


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
        return _unchecked(claim, resolution, text, label)
    if resolution == "resolved" and ("write" in cited) != (kind == "write"):
        resolution = "unresolvable"
    if resolution != "resolved":
        text = f"The provider stated a {kind} without evidence from this answer."
        return _unchecked(claim, resolution, text, resolution)
    if kind == "write":
        actual, parts = cited["write"], statements(cited)
    else:
        actual, parts = cited["matched"], _counted(answer)
    outcome, text = "supported", _text(parts)
    if canonical(claim["asserted"]) != canonical(actual):
        outcome, text = "contradicted", "The provider stated something else. Evidence: " + text
    return dict(
        claim, text=text, resolution=resolution, outcome=outcome, label=outcome, statements=parts
    )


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
        if c["kind"] == "write" and c["outcome"] == "supported"
    }
    omitted = [
        dict(row=row, text=_text(statements(item)))
        for row, item in items.items()
        if row not in reported
    ]
    return checked, omitted
