"""Resolve free-text citations locally against one selected transaction bundle.

Use a trusted bundle from the evidence producer. This operation checks membership
of reference IDs only. It never reads a source, runs a derivation, follows a URI,
or judges the truth of a statement. Even a fabricated statement can cite a real
field. Use the separate typed check for assertions about a value and its support.

Example with a selected bundle and its first decoded field::

    from tools.evidence.citations import resolve

    field = bundle["fields"][0]
    summary = {"claims": [{"text": "A read was requested.",
                           "references": [field["reference"]]}]}
    report = resolve(bundle, summary)
    print(report["citations_resolved"], report["uncited_spans"])

A retrieve-and-generate response can be passed directly as the second argument.
Each citation uses generatedResponsePart.textResponsePart and retrievedReferences.
The location URI is exactly evidence:// followed by the 64 lowercase hex digits
of a reference ID. Retrieved content and metadata are never citation targets.
"""

from __future__ import annotations

from typing import Any

from tools.evidence.common import InvalidEvidence, digest_hex

MAX_REFERENCES = 4096
MAX_CLAIMS = 4096
MAX_CITATIONS = 16384
MAX_TEXT_CHARS = 1 << 20

_URI = "evidence://"


def _object(value: Any) -> dict:
    if not isinstance(value, dict):
        raise InvalidEvidence("expected an object")
    return value


def _array(value: Any, remaining: int, limit: str) -> list:
    if not isinstance(value, list):
        raise InvalidEvidence("expected an array")
    if len(value) > remaining:
        raise InvalidEvidence(f"limit_exceeded {limit}")
    return value


def _text(value: Any, remaining: int) -> str:
    if not isinstance(value, str):
        raise InvalidEvidence("expected claim text")
    if len(value) > remaining:
        raise InvalidEvidence("limit_exceeded text_characters")
    if not value.strip():
        raise InvalidEvidence("empty claim text")
    return value


def _index(bundle: dict) -> set[str]:
    if _object(bundle).get("schema") not in (
        "pcap-evidence.transaction-evidence.v1",
        "pcap-evidence.transaction-evidence.v2",
    ):
        raise InvalidEvidence("transaction bundle required")
    digest_hex(bundle.get("bundle_sha256"))
    ids = set()
    for ref in _array(bundle.get("references"), MAX_REFERENCES, "references_per_request"):
        if _object(ref).get("schema") != "pcap-evidence.evidence-ref.v1" or ref.get("type") not in (
            "span",
            "derived",
        ):
            raise InvalidEvidence("malformed_reference")
        key = ref.get("sha256")
        digest_hex(key)
        if key in ids:
            raise InvalidEvidence("duplicate reference")
        ids.add(key)
    return ids


def _location(reference: Any) -> str | None:
    """Accept a URI location or the nested S3 and web location shapes."""
    loc = _object(reference).get("location")
    if not isinstance(loc, dict):
        return None
    if "s3Location" in loc and loc.get("type") == "S3" and len(loc) == 2:
        uri = _object(loc["s3Location"]).get("uri")
    elif "webLocation" in loc and loc.get("type") == "WEB" and len(loc) == 2:
        uri = _object(loc["webLocation"]).get("url")
    else:
        uri = loc.get("uri") if len(loc) == 1 else None
    if isinstance(uri, str) and len(uri) == len(_URI) + 64 and uri.startswith(_URI):
        return uri[len(_URI) :]
    return None


def _span(part: dict, text: str, answer: str) -> tuple[int, int]:
    """Normalize inclusive or exclusive ends using the exact cited text."""
    span = _object(part.get("span"))
    start, end = span.get("start"), span.get("end")
    if type(start) is not int or type(end) is not int or not 0 <= start <= end <= len(answer):
        raise InvalidEvidence("invalid citation span")
    stop = start + len(text)
    if end not in (stop - 1, stop) or not answer.startswith(text, start):
        raise InvalidEvidence("citation span does not match generated text")
    return start, stop


def _uncovered(length: int, covered: list[tuple[int, int]]) -> list[dict]:
    gaps = []
    position = 0
    for start, stop in sorted(covered):
        if start > position:
            gaps.append({"start": position, "end": start})
        position = max(position, stop)
    if position < length:
        gaps.append({"start": position, "end": length})
    return gaps


def resolve(bundle: dict, summary: dict) -> dict:
    """Report citation coverage and rejected references in input order.

    Inputs are already parsed JSON objects. Bound input bytes before parsing.
    The output names the selected bundle and the zero-based claim and reference
    positions. Generated-text spans are half-open Python Unicode character offsets.
    An uncited span has no retrieved references. A span with a broken citation
    has a claim issue instead. No retrieved text or location is echoed.

    Malformed structures, inconsistent spans and aggregate limit violations
    raise InvalidEvidence without returning a partial report. All counts include
    duplicates. A missing or empty reference list is an uncited claim.
    """
    ids = _index(bundle)
    selected = bundle["bundle_sha256"]
    if _object(summary).get("bundle_sha256", selected) != selected:
        raise InvalidEvidence("wrong bundle")
    native = "claims" in summary
    if native and ("citations" in summary or "output" in summary):
        raise InvalidEvidence("mixed summary shapes")
    if native:
        answer = ""
        entries = summary["claims"]
    else:
        answer = _text(_object(summary.get("output")).get("text"), MAX_TEXT_CHARS)
        entries = summary.get("citations", [])

    remaining = MAX_CITATIONS
    remaining_text = MAX_TEXT_CHARS
    claims = []
    covered = []
    for index, claim in enumerate(_array(entries, MAX_CLAIMS, "claims")):
        part = _object(claim)
        if not native:
            part = _object(_object(part.get("generatedResponsePart")).get("textResponsePart"))
        text = _text(part.get("text"), remaining_text)
        remaining_text -= len(text)
        links = claim.get("references" if native else "retrievedReferences", [])
        refs = _array(links, remaining, "citations")
        remaining -= len(refs)
        row = {"index": index, "references": [], "issues": []}
        if not native:
            start, stop = _span(part, text, answer)
            row["span"] = {"start": start, "end": stop}
            if refs:
                covered.append((start, stop))
        if not refs:
            row["issues"].append({"reason": "uncited"})
        for i, link in enumerate(refs):
            key = link if native else _location(link)
            try:
                digest_hex(key)
            except InvalidEvidence:
                row["issues"].append({"index": i, "reason": "invalid_reference"})
            else:
                if key in ids:
                    row["references"].append(key)
                else:
                    row["issues"].append({"index": i, "reason": "unknown_reference"})
        claims.append(row)
    gaps = _uncovered(len(answer), covered)
    return {
        "bundle_sha256": selected,
        "citations_resolved": bool(claims) and not gaps and all(not r["issues"] for r in claims),
        "claims": claims,
        "uncited_spans": gaps,
    }
