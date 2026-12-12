"""Validate one assertion at a time against pinned write evidence.

Prose never becomes a typed claim. A typed sentence is rendered by the reader
from exactly the assertion it checked, so extra prose cannot inherit a verdict.
"""

import hashlib
import re

from . import case_writer, derivations, job_key, replay
from .common import MAX_DOC, Problem, canonical, checked, read
from .repository import file_hash

WRITE = (
    "transaction_id",
    "source_function",
    "address",
    "value",
    "pairing_status",
    "pairing_reason",
)
BASES = ("stored_bundle", "source_records", "reproduced_derivation")
_DEPTH = 32


def _require(ok):
    if not ok:
        raise Problem("invalid_model_output", "claims", "check_provider")


def _span_refs(refs, key):
    """The start address may be a derived field. Cite its actual wire witnesses."""
    ref = refs[key]
    if ref["kind"] == "address":
        (key,) = ref["inputs"]
        ref = refs[key]
    return [refs[k] for k in ref["inputs"]]


def evidence(workspace, snapshot, inputs, rows, checkpoint):
    """Reopen only committed jobs. Do not trust arbitrary references from the provider."""
    by_job = {}
    for row in rows:
        by_job.setdefault(row["analysis_key"], []).append(row)
    details = {}
    remaining = MAX_DOC
    for key, selected in by_job.items():
        checkpoint()
        first = selected[0]
        (data,) = [
            d
            for d in inputs.values()
            if all(d["entry"][k] == first[k] for k in ("epoch", "capture_point", "revision"))
        ]
        job = job_key.envelope(snapshot, data, first["session"])
        if job["key"] != key:
            raise Problem("snapshot_mismatch", "analysis_key", "refresh")
        result = workspace.replays.read_result(job)
        bundles = {b["bundle_sha256"]: b for b in result["bundles"]}
        for row in selected:
            bundle = bundles[row["bundle_sha256"]]
            refs = {r["sha256"]: r for r in bundle["references"]}
            ref = row["value_reference"]
            model = next(
                (i for i in bundle["interpretations"] if i["field_references"][0] == ref), None
            )
            # Only decoded values and original coordinates leave the evidence reader.
            item = dict(
                row=row["id"],
                bundle_sha256=row["bundle_sha256"],
                analysis_key=key,
                session=row["session"],
                request_time_ns=row["request_time_ns"],
                ordinal=row["ordinal"],
                address_basis=row["address_basis"],
                starting_address=row["starting_address"],
                references={
                    k: row[k + "_reference"]
                    for k in ("address", "value", "pairing", "request", "function")
                },
                spans={k: _span_refs(refs, row[k + "_reference"]) for k in ("address", "value")},
                write={k: row[k] for k in WRITE},
                interpretation=(
                    {k: model[k] for k in ("reference", "value", "status", "map_sha256", "version")}
                    if model
                    else None
                ),
                citation=dict(
                    snapshot=job["snapshot"],
                    epoch=row["epoch"],
                    revision=row["revision"],
                    profile_sha256=refs[ref]["profile_sha256"],
                    row=row["id"],
                    reference=ref,
                ),
            )
            remaining -= len(canonical(item))
            if remaining < 0:
                raise Problem("view_limit", "evidence", "reduce_input")
            details[row["id"]] = item
    return [details[r["id"]] for r in rows]


def _chain(rows, root):
    # Optional flat v1 graph supplied with a citation. It may describe a
    # reference, never add it to the trusted set. Check depth without recursion
    # over unbounded input or repeatedly walking shared subgraphs.
    if not isinstance(rows, list) or not 1 <= len(rows) <= 4096:
        raise ValueError
    refs = derivations._References(rows, {}).refs
    depths = {}

    def depth(key, n):
        if n > _DEPTH:
            raise Problem("limit_exceeded", "reference_depth", "check_provider")
        if key in depths:
            return depths[key]
        ref = refs[key]
        value = 1 + max((depth(k, n + 1) for k in ref.get("inputs", ())), default=0)
        if n + value - 1 > _DEPTH:
            raise Problem("limit_exceeded", "reference_depth", "check_provider")
        depths[key] = value
        return value

    depth(root, 1)
    if len(depths) != len(rows):
        raise ValueError


def _resolve(answer, citation, items, kind):
    if citation is None:
        return "uncited", None
    if not isinstance(citation, dict):
        raise ValueError
    pin = checked(citation["snapshot"])
    if citation.keys() == {"snapshot", "result_sha256"}:
        result = checked(citation["result_sha256"])
        if pin != answer["snapshot"]:
            return "out_of_scope", None
        if kind in ("count", "prose") and result == answer["result_sha256"]:
            return "resolved", None
        return "unresolvable", None
    if citation.keys() - {"graph"} != {
        "snapshot",
        "epoch",
        "revision",
        "profile_sha256",
        "row",
        "reference",
    }:
        raise ValueError
    ref = checked(citation["reference"])
    item = items.get(checked(citation["row"]))
    epoch = checked(citation["epoch"])
    profile = checked(citation["profile_sha256"])
    revision = citation["revision"]
    if not re.fullmatch("[1-9][0-9]{0,19}", revision) or int(revision) >= 2**64:
        raise ValueError
    if "graph" in citation:
        _chain(citation["graph"], ref)
    if not any(
        i["epoch"] == epoch and i["revision"] == revision for i in answer["investigation"]["inputs"]
    ):
        return "revision_mismatch", None
    if pin != answer["snapshot"]:
        return "out_of_scope", None
    if not item:
        return "unresolvable", None
    expected = item["citation"]
    if epoch != expected["epoch"] or revision != expected["revision"]:
        return "out_of_scope", None
    if profile != expected["profile_sha256"]:
        return "profile_mismatch", None
    if kind == "interpretation":
        allowed = [(item["interpretation"] or {}).get("reference")]
    elif kind == "prose":
        allowed = item["references"].values()
    elif kind == "write":
        allowed = [expected["reference"]]
    else:
        allowed = []
    return ("resolved", item) if ref in allowed else ("unresolvable", None)


def _render(claim):
    _require(isinstance(claim, dict))
    kind = claim.get("kind")
    if kind == "prose":
        _require(claim.keys() - {"citation"} == {"kind", "text"})
        text = claim["text"]
        _require(isinstance(text, str) and text.strip() and len(text) <= 4096)
        return text
    _require(claim.keys() - {"basis"} == {"kind", "citation", "asserted"})
    _require(claim.get("basis", "stored_bundle") in BASES)
    asserted = claim["asserted"]
    if kind == "count":
        _require(type(asserted) is int and 0 <= asserted < 2**32)
        return f"The query matched {asserted} register write items."
    _require(isinstance(asserted, dict))
    if kind == "interpretation":
        _require(asserted.keys() == {"value", "status"})
        _require(asserted["status"] == "interpreted" and isinstance(asserted["value"], str))
        _require(re.fullmatch(r"[0-9+./eE-]{1,128}", asserted["value"]))
        return f"The mapped value was {asserted['value']}."
    _require(kind == "write" and asserted.keys() == set(WRITE))
    for key in WRITE[:4]:
        _require(type(asserted[key]) is int and 0 <= asserted[key] <= 65535)
    for key in WRITE[4:]:
        _require(isinstance(asserted[key], str) and re.fullmatch("[a-z_]{1,128}", asserted[key]))
    return (
        "Transaction {transaction_id} (FC{source_function}) requested {value} at wire address "
        "{address} ({pairing_status}, {pairing_reason})."
    ).format(**asserted)


def _check(answer, claim, items, verify):
    text = _render(claim)
    kind = claim["kind"]
    out = dict(claim, text=text)
    try:
        resolution, item = _resolve(answer, claim.get("citation"), items, kind)
    except (KeyError, ValueError, AttributeError, TypeError, ArithmeticError) as error:
        if isinstance(error, Problem) and error.code == "limit_exceeded":
            return dict(
                out,
                failure=error.code,
                limit=error.artifact,
                label="limit_exceeded (reference_depth)",
            )
        return dict(out, failure="malformed_reference", label="malformed_reference")
    out["resolution"] = resolution
    if kind == "prose":
        label = "citation-resolved only" if resolution == "resolved" else resolution
        return dict(out, outcome="not_typed", label=label)
    basis = out.setdefault("basis", "stored_bundle")
    if resolution != "resolved":
        return dict(out, outcome="unavailable", reason=resolution, label=resolution)
    if kind == "count":
        actual = answer["coverage"]["counts"]["matched"]
    elif kind == "interpretation":
        actual = {k: item["interpretation"][k] for k in ("status", "value")}
    else:
        actual = item["write"]
    outcome, reason = "verified", None
    if basis != "stored_bundle":
        if not item:
            outcome, reason = "unavailable", "search_result"
        else:
            outcome, reason = verify(basis, item)
            if outcome == "unavailable" and basis == "source_records":
                out["resolution"] = "source_unavailable"
    if outcome == "verified" and canonical(actual) != canonical(claim["asserted"]):
        outcome, reason = "contradicted", "assertion_mismatch"
    return dict(out, outcome=outcome, reason=reason, label=f"{outcome} ({basis})")


def check(answer, completion, verify):
    _require(isinstance(completion, dict) and completion.keys() == {"claims"})
    claims = completion["claims"]
    _require(isinstance(claims, list) and len(claims) <= 512)
    items = {hit["row"]: hit for hit in answer["evidence"]}
    return [_check(answer, claim, items, verify) for claim in claims]


def verifier(workspace, snapshot, inputs, checkpoint):
    """Check only trusted locators and the locally registered producer."""
    reproduced = {}
    records = {}

    def verify(basis, item):
        checkpoint()
        key = item["analysis_key"]
        (data,) = [
            d
            for d in inputs.values()
            if job_key.envelope(snapshot, d, item["session"])["key"] == key
        ]
        if basis == "source_records":
            # The pairing reason can depend on records beyond the displayed
            # value and address. Include every original span of this bundle.
            folder = workspace.repo.path / "results" / checked(key)
            (bundle,) = [
                b
                for b in read(folder / "bundles.json")
                if b["bundle_sha256"] == item["bundle_sha256"]
            ]
            for span in bundle["references"]:
                if span["type"] != "span":
                    continue
                identity = span["source_sha256"], span["member"], span["frame"]
                if identity not in records:
                    path = data["directory"] / "sources" / f"{span['member']}.pcap"
                    try:
                        with path.open("rb") as stream:
                            stream.seek(int(span["record_offset"]))
                            raw = stream.read(span["record_length"])
                    except OSError:
                        return "unavailable", span["object"] or span["source_sha256"]
                    records[identity] = hashlib.sha256(raw).hexdigest()
                if records[identity] != span["record_sha256"]:
                    return "contradicted", "record_sha256"
            return "verified", None
        expected = snapshot["analysis"]["executables"]["pcap-bundle"]
        path = workspace.native.paths.get("pcap-bundle")
        if not path or not path.is_file() or file_hash(path) != expected:
            return "unavailable", dict(producer="pcap-bundle", sha256=expected)
        try:
            model = replay.model(workspace.repo, snapshot)
        except Problem as error:
            if error.code != "snapshot_dependency_missing":
                raise
            return "unavailable", dict(register_map=error.details["missing"][0])
        if key not in reproduced:
            indexes = {
                int(n): data["directory"] / run / "range-index.bin"
                for n, run in data["runs"].items()
                if (data["directory"] / run / "range-index.bin").is_file()
            }
            point = data["entry"]["capture_point"]
            fresh = case_writer.build(
                workspace.native,
                workspace.repo.path / "results" / key / "export",
                key,
                indexes,
                model,
                point=point if isinstance(point, str) else "local",
            )
            reproduced[key] = {b["bundle_sha256"] for b in fresh}
        if item["bundle_sha256"] not in reproduced[key]:
            return "contradicted", "bundle_sha256"
        return "verified", None

    return verify
