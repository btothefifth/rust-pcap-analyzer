"""Run the trusted local bundle producer against one completed desktop capture."""

from __future__ import annotations

import os
import re
from pathlib import Path

from tools.research.adapters import execute
from tools.research.contract import canonical, decode_json

BUILD = "/api/bundles"
CHECK = "/api/bundles/check"
REQUEST_BYTES = 1 << 20
OUTPUT_BYTES = 8 << 20
SOURCE_BYTES = 64 << 20
BASES = {"stored_bundle", "source_records", "reproduced_derivation"}
OUTCOMES = {"verified", "contradicted", "unavailable"}


def configure(engine, explicit):
    if explicit is not None:
        binary = Path(explicit).resolve(strict=True)
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise ValueError("bundle engine is not executable")
        return binary
    if engine is not None:
        sibling = engine.with_name("pcap-bundle.exe" if os.name == "nt" else "pcap-bundle")
        if sibling.is_file() and not sibling.is_symlink() and os.access(sibling, os.X_OK):
            return sibling
    return None


def _digest(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def _claim(item):
    return (
        type(item) is dict
        and item.keys() == {"reference", "asserted_value", "asserted_status"}
        and _digest(item["reference"])
        and type(item["asserted_value"]) in (str, int, bool)
        and type(item["asserted_status"]) is str
    )


def request(data, *, check):
    omitted = data.get("payload_bytes_omitted", False)
    if type(omitted) is not bool:
        raise ValueError("boolean payload_bytes_omitted required")
    body = {k: v for k, v in data.items() if k not in {"job", "payload_bytes_omitted"}}
    if not check:
        if body:
            raise ValueError("unexpected bundle options")
        return omitted, None
    if not _digest(body.get("bundle_sha256")) or body.keys() - {
        "bundle_sha256",
        "references",
        "bases",
        "claims",
    }:
        raise ValueError("invalid bundle check request")
    for key, valid in (
        ("references", _digest),
        ("bases", lambda basis: type(basis) is str and basis in BASES),
        ("claims", _claim),
    ):
        values = body.get(key, [])
        if not isinstance(values, list) or not all(valid(item) for item in values):
            raise ValueError("invalid bundle " + key)
    raw = canonical(body)
    if len(raw) > REQUEST_BYTES:
        raise ValueError("request body budget")
    return omitted, raw


def _failure(result):
    # Never return stdout from a failed check, or leak paths from stderr.
    if result.status == "TOOL_ERROR":
        try:
            error = decode_json(result.stderr, limit=65536)["error"]
            code, field = error["code"], error["field"]
            if all(re.fullmatch("[a-z][a-z0-9_]{0,63}", text) for text in (code, field)):
                return ValueError(f"{code} ({field})")
        except (ValueError, KeyError, TypeError):
            pass
    return ValueError("bundle engine " + result.status.lower())


def _result(item):
    return (
        type(item) is dict
        and _digest(item.get("reference"))
        and type(item.get("basis")) is str
        and item["basis"] in BASES
        and type(item.get("outcome")) is str
        and item["outcome"] in OUTCOMES
        and type(item.get("reason")) is str
    )


def run(binary, source, state, omitted, request_path):
    digest = state.get("source_sha256")
    if (
        state.get("state") != "complete"
        or state.get("source_binding") != "bytes_and_spans_checked"
        or not _digest(digest)
    ):
        raise ValueError("completed job with checked source required")
    size = source.stat().st_size
    if size > SOURCE_BYTES:
        raise ValueError("bundle source byte budget")
    if state.get("source_bytes") != str(size):
        raise ValueError("bundle source length changed")
    check = request_path is not None
    command = [str(binary), "check" if check else "build", str(source), "--source-sha256", digest]
    if omitted:
        command.append("--omit-payload")
    if check:
        command.extend(["--request", str(request_path)])
    result = execute(command, timeout=25, output_limit=OUTPUT_BYTES)
    if result.status != "PASS":
        raise _failure(result)
    doc = decode_json(result.stdout, limit=OUTPUT_BYTES)
    key = "results" if check else "bundles"
    if type(doc) is not dict or doc.keys() != {key} or type(doc[key]) is not list:
        raise ValueError("invalid bundle response")
    for item in doc[key]:
        if check:
            if not _result(item):
                raise ValueError("invalid check result")
        elif (
            type(item) is not dict
            or item.get("schema") != "pcap-evidence.transaction-evidence.v1"
            or not _digest(item.get("bundle_sha256"))
            or item.get("payload_bytes_omitted") is not omitted
            or type(item.get("packets")) is not list
            or (
                omitted
                and any(
                    type(packet) is not dict or packet.get("hex") is not None
                    for packet in item["packets"]
                )
            )
        ):
            raise ValueError("invalid transaction bundle")
    return doc
