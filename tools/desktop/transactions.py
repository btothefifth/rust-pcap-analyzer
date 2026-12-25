"""Run the trusted local bundle producer against one completed desktop capture."""

from __future__ import annotations

import os
import re
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path

from tools.evidence.incoming import Held, beside
from tools.research.adapters import execute
from tools.research.contract import canonical, decode_json, file_identity

BUILD = "/api/bundles"
CHECK = "/api/bundles/check"
REQUEST_BYTES = 1 << 20
OUTPUT_BYTES = 8 << 20
SOURCE_BYTES = 64 << 20
MAP_BYTES = 1 << 20
BASES = {"stored_bundle", "source_records", "reproduced_derivation"}
OUTCOMES = {"verified", "contradicted", "unavailable"}


@dataclass(frozen=True)
class RegisterMap:
    path: Path
    sha256: str
    capture_point: str

    def public(self):
        return {"sha256": self.sha256, "capture_point": self.capture_point}


def configure_map(path, capture_point):
    if path is None:
        if capture_point is not None:
            raise ValueError("--capture-point requires --register-map")
        return None
    point = "local" if capture_point is None else capture_point
    if not isinstance(point, str) or not 1 <= len(point.encode("utf-8")) <= 4096 or "\0" in point:
        raise ValueError("invalid capture point")
    path = Path(path).resolve(strict=True)
    with beside(path).held() as file:
        if not 0 < file.stat().st_size <= MAP_BYTES:
            raise ValueError("register map must be a regular file of 1 to 1048576 bytes")
        digest = file_identity(file, max_bytes=MAP_BYTES)["sha256"]
    return RegisterMap(path, digest, point)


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


def request(data, *, check, register_map=None):
    omitted = data.get("payload_bytes_omitted", False)
    if type(omitted) is not bool:
        raise ValueError("boolean payload_bytes_omitted required")
    body = {k: v for k, v in data.items() if k not in {"job", "payload_bytes_omitted"}}
    selected = None
    if "register_map_sha256" in body:
        if register_map is None or body.pop("register_map_sha256") != register_map.sha256:
            raise ValueError("register map unavailable or selection changed")
        selected = register_map
    if not check:
        if body:
            raise ValueError("unexpected bundle options")
        return omitted, selected, None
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
    return omitted, selected, raw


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


def run(binary, source, state, omitted, request_path, register_map=None):
    """`source` is the open capture."""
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
    command = [binary, "check" if check else "build", source, "--source-sha256", digest]
    if omitted:
        command.append("--omit-payload")
    with nullcontext() if register_map is None else beside(register_map.path).held() as model:
        if model:
            # The producer checks the digest against exactly the bytes it parses.
            command.extend(
                [
                    "--register-map",
                    model,
                    "--register-map-sha256",
                    register_map.sha256,
                    "--capture-point",
                    register_map.capture_point,
                ]
            )
        if check:
            command.extend(["--request", request_path])
        files = [item for item in command if isinstance(item, Held)]
        result = execute(command, timeout=25, output_limit=OUTPUT_BYTES, files=files)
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
            or item.get("schema")
            not in (
                "pcap-evidence.transaction-evidence.v1",
                "pcap-evidence.transaction-evidence.v2",
            )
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
