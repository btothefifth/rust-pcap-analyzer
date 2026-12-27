"""Path-free identities for an offline investigation.

Producers supply the committed receipt digests and the canonical chain header.
This module binds them to the analysis and projection versions. The workspace
persists the canonical JSON under digest(snapshot) and keeps locators separately.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from . import service_ports
from .common import Problem, canonical, digest

SCHEMA = "pcap-evidence.investigation-snapshot.v1"
ENTRY = ("capture_point", "epoch", "header_sha256", "revision", "head", "receipts_sha256")
_HASH = re.compile("[0-9a-f]{64}")
_ROLE = re.compile("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def _need(ok):
    if not ok:
        raise Problem("invalid_snapshot", "snapshot", "refresh")


def _hash(value):
    _need(isinstance(value, str) and _HASH.fullmatch(value))
    return value


def _text(value):
    _need(isinstance(value, str) and 1 <= len(value.encode()) <= 4096)
    return value


def _revision(value, *, zero=False):
    _need(isinstance(value, str) and re.fullmatch("0|[1-9][0-9]{0,19}", value))
    _need(int(value) < 2**64 and (zero or value != "0"))
    return value


def _version(value):
    _need(type(value) is int and 0 < value < 2**32)
    return value


def _object(obj):
    return {key: _text(obj[key]) for key in ("store", "key", "version")}


def _receipts(members):
    """Hash the committed prefix in order, retaining each gap's position and seal."""
    _need(isinstance(members, list) and 1 <= len(members) <= 16384)
    rows = []
    for n, row in enumerate(members, 1):
        _need(type(row["member"]) is int and row["member"] == n)
        status = row["status"]
        _need(status in ("committed", "gap"))
        _need(row.get("reason") == ("chain_gap" if status == "gap" else None))
        rows.append(dict(member=n, status=status, receipt_sha256=_hash(row["receipt_sha256"])))
    return digest(rows)


def chain_entry(header: dict, manifest: dict) -> dict:
    """Bind an ordered native search manifest to its declared chain."""
    _need(manifest["schema"] == "pcap-evidence.projection-manifest.v1")
    _need(header["capture_point"] == manifest["capture_point"])
    _need(header["epoch"] == manifest["epoch"])
    return dict(
        capture_point=_text(header["capture_point"]),
        epoch=_hash(header["epoch"]),
        header_sha256=_hash(header["sha256"]),
        revision=_revision(manifest["revision"]),
        head=len(manifest["members"]),
        receipts_sha256=_receipts(manifest["members"]),
    )


def lone_entry(receipt: dict, receipt_sha256: str) -> dict:
    """Keep the v1 index's two capture-point forms distinct via their JSON types."""
    _need(receipt["schema"] == "pcap-evidence.ingest-receipt.v1")
    point = receipt["capture_point"]["declared"]
    row = dict(member=0, status="committed", receipt_sha256=_hash(receipt_sha256))
    return dict(
        capture_point=_object(receipt["object"]) if point is None else _text(point),
        epoch=_hash(receipt["source"]["sha256"]),
        header_sha256=None,
        revision="1",
        head=0,
        receipts_sha256=digest([row]),
    )


def executable_hashes(paths: dict[str, Path]) -> dict[str, str]:
    """Stream the bytes of each configured executable. Paths stay out of the result."""
    result = {}
    for role, path in paths.items():
        _need(isinstance(role, str) and _ROLE.fullmatch(role))
        path = Path(path)
        try:
            if not path.is_file():
                raise FileNotFoundError
            with path.open("rb") as source:
                result[role] = hashlib.file_digest(source, "sha256").hexdigest()
        except OSError as error:
            raise Problem(
                "snapshot_dependency_missing", "executable", "restore_dependency", role=role
            ) from error
    return result


def analysis(
    executables: dict, profile_sha256: str, maps=(), annotation_revision="0", ports=None
) -> dict:
    """Select stable identities only. A map revision must bind to exactly one file."""
    _need(executables)
    roles = {}
    for role, value in executables.items():
        _need(isinstance(role, str) and _ROLE.fullmatch(role))
        roles[role] = _hash(value)
    versions = {}
    for item in maps:
        key = (_text(item["id"]), _text(item["version"]))
        _need(key not in versions)
        versions[key] = dict(id=key[0], version=key[1], sha256=_hash(item["sha256"]))
    return dict(
        executables=roles,
        profile_sha256=_hash(profile_sha256),
        maps=[versions[key] for key in sorted(versions)],
        annotation_revision=_revision(annotation_revision, zero=True),
        **service_ports.member(ports and service_ports.checked(ports)),
    )


def search_identity(manifest: dict) -> dict:
    """The shared search identity survives index compaction and relocation."""
    return dict(
        template_revision=_version(manifest["template_revision"]),
        template_sha256=_hash(manifest["template_sha256"]),
        builder=_text(manifest["builder"]),
        index_format=_version(manifest["index_format"]),
    )


def _derived(item):
    return dict(
        schema_version=_version(item["schema_version"]),
        builder_sha256=_hash(item["builder_sha256"]),
    )


def _input(item):
    point = item["capture_point"]
    header = item["header_sha256"]
    if header is None:
        _need(type(item["head"]) is int and item["head"] == 0 and item["revision"] == "1")
        point = _object(point) if isinstance(point, dict) else _text(point)
    else:
        _hash(header)
        _text(point)
        _need(_version(item["head"]) <= 16384)
    return dict(
        capture_point=point,
        epoch=_hash(item["epoch"]),
        header_sha256=header,
        revision=_revision(item["revision"]),
        head=item["head"],
        receipts_sha256=_hash(item["receipts_sha256"]),
    )


def _key(item):
    point = item["capture_point"]
    # Match the two tags used by capture_point_bytes. Compare text in UTF-8 order.
    if isinstance(point, str):
        return 1, point, item["epoch"]
    return 0, (point["store"], point["key"], point["version"]), item["epoch"]


def build(entries, analysis: dict, session_search=None, derived=None) -> dict:
    """Build a detached snapshot. Its identity is digest(result), without a newline."""
    inputs = sorted((_input(item) for item in entries), key=_key)
    _need(len({_key(item) for item in inputs}) == len(inputs))
    views = {}
    for name, spec in (derived or {}).items():
        _need(isinstance(name, str) and _ROLE.fullmatch(name))
        views[name] = _derived(spec)
    return dict(
        schema=SCHEMA,
        inputs=inputs,
        analysis=_copy_analysis(analysis),
        projections=dict(
            session_search=None if session_search is None else search_identity(session_search),
            derived=views,
        ),
    )


def _copy_analysis(item):
    return analysis(
        item["executables"],
        item["profile_sha256"],
        item["maps"],
        item["annotation_revision"],
        item.get("ports"),
    )


def matches_search(snapshot: dict, entry: dict, manifest: dict) -> bool:
    """Only matching committed coverage can be displayed. A mismatch is pending."""
    try:
        if snapshot["schema"] != SCHEMA or entry["header_sha256"] is None:
            return False
        if entry not in snapshot["inputs"]:
            return False
        header = dict(
            capture_point=entry["capture_point"],
            epoch=entry["epoch"],
            sha256=entry["header_sha256"],
        )
        if chain_entry(header, manifest) != entry:
            return False
        projection = snapshot["projections"]["session_search"]
        if projection is None or search_identity(manifest) != projection:
            return False
        # Compaction can group adjacent entries. Their ordered coverage is unchanged.
        receipts = [m["receipt_sha256"] for m in manifest["members"]]
        return [r for part in manifest["indices"] for r in part["receipts"]] == receipts
    except (KeyError, TypeError, ValueError):
        return False


def matches_derived(snapshot: dict, name: str, manifest: dict) -> bool:
    """Derived views additionally bind their own builder and full analysis identity."""
    try:
        return (
            snapshot["schema"] == SCHEMA
            and manifest["snapshot_sha256"] == digest(snapshot)
            and canonical(manifest["analysis"]) == canonical(snapshot["analysis"])
            and _derived(manifest) == snapshot["projections"]["derived"][name]
        )
    except (KeyError, TypeError, ValueError):
        return False


def require_snapshot(expected: str, supplied: str, artifact: str) -> None:
    """Check the view binding before resolving a cursor, link or export request."""
    if expected != supplied or not isinstance(expected, str) or not _HASH.fullmatch(expected):
        raise Problem(
            "snapshot_mismatch",
            artifact,
            "reopen_under_snapshot",
            expected=expected,
            supplied=supplied,
        )
