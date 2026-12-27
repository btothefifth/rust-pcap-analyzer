"""What the first version of an answer said. Cases have such answers. They still say the same, so
one can still check that their words follow from their own evidence. No program writes them now."""

from .question_claims import asked, exception

SCHEMA = "pcap-evidence.investigation-answer.v1"
_REPLIES = {
    "answered": "The device replied that it accepted the request.",
    "unanswered": "No reply was captured.",
    "answered_later": "The device replied, but so much later that a search lists that reply on "
    "its own.",
    "ambiguous": "Other messages share its transaction ID, so its reply is uncertain.",
}
_UNRESOLVED = (
    "Its reply is unknown, because packets are missing or could not be decoded, or because several "
    "requests with its transaction ID waited at the same time."
)


def _sentence(write):
    code = write["exception_code"]
    if write["association"] == "candidate":
        reply = "A matching reply "
        reply += "accepts it" if code is None else f"rejects it with {exception(code)}"
        reply += ". Packets are missing, or another request with its transaction ID got no reply "
        reply += "or two, so this reply could belong to another request."
    elif code is not None:
        reply = f"The device rejected it with {exception(code)}."
    else:
        reply = _REPLIES.get(write["outcome"], _UNRESOLVED)
    if write["framing"] == "candidate":
        reply += " It is also not certain where this message begins."
    return f"{asked(write)} {reply}"


def _claim(kind, asserted, citation, text, outcome, basis):
    label = f"{outcome} ({basis})"
    return dict(
        kind=kind,
        asserted=asserted,
        citation=citation,
        text=text,
        resolution="resolved",
        outcome=outcome,
        label=label,
    )


def claims(answer):
    """The statements of an answer with this evidence. One word stood for the request and for its
    reply, so `verified` says less there than it seems to."""
    result = []
    for item in answer["evidence"]:
        write = item["write"]
        certain = write["framing"] == "verified" and write["association"] != "candidate"
        outcome = "verified" if certain else "candidate"
        text = _sentence(write)
        result.append(_claim("write", write, item["citation"], text, outcome, "stored_bundle"))
    n = answer["coverage"]["counts"]["matched"]
    citation = dict(snapshot=answer["snapshot"], result_sha256=answer["result_sha256"])
    text = f"The search matched {n} write request{'' if n == 1 else 's'}."
    return [*result, _claim("count", n, citation, text, "verified", "search_result")]
