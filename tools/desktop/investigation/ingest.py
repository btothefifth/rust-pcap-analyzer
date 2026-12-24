"""Build one private, unpublished workspace generation with the native producers.

The caller supplies immutable N.pcap files and, on extension, a copy of the
prior ledger. The native source registrations point to these files for the
lifetime of the generation. Only the workspace publishes the resulting view.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import snapshots
from .common import MAX_LINES, MAX_SESSIONS, MAX_SOURCE, MIB, Problem, checked, seal

INDEX_FLAGS = (
    "--source-bytes",
    str(MAX_SOURCE),
    # The import watches the space it reserved, which is less.
    "--work-bytes",
    str(4 * MAX_SOURCE),
    "--max-sessions",
    str(MAX_SESSIONS),
    "--sort-memory",
    str(16 * MIB),
)
SEARCH_FLAGS = (
    *INDEX_FLAGS,
    "--projection-bytes",
    str(MAX_LINES),
    "--documents",
    str(MAX_SESSIONS),
)


def _mismatch(member):
    return Problem(
        "source_mismatch", "member", "replace_member", field="object_version", member=member
    )


def _too_many():
    return Problem("import_sessions", "source", "reduce_input", limit=MAX_SESSIONS)


def _counted(call):
    """Name the limit on connections. A rotation has a document for each connection and file."""

    def run(*args):
        try:
            return call(*args)
        except Problem as error:
            if error.details.get("field") in (
                "index_sessions",
                "projection_documents",
                "projection_bytes",
            ):
                raise _too_many() from error
            raise

    return run


def _receipt(path: Path):
    # Ingest receipts are limited to 1 MiB and chain receipts to 256 KiB.
    with path.open("rb") as source:
        data = source.read((1 << 20) + 1)
    if len(data) > 1 << 20:
        raise Problem("invalid_index", "receipt", "retry_import")
    return json.loads(data), hashlib.sha256(data).hexdigest()


def _single(call, directory, objects, point):
    if len(objects) != 1 or objects[0]["member"] != 0 or objects[0]["status"] != "committed":
        raise _mismatch(0)
    item = objects[0]
    obj = item["object"]
    extra = () if point is None else ("--capture-point", point)
    try:
        result = call(
            "pcap-index",
            "build",
            directory / "sources/0.pcap",
            directory / "ledger",
            "--object-store",
            obj["store"],
            "--object-key",
            obj["key"],
            "--object-version",
            obj["version"],
            *extra,
            *INDEX_FLAGS,
        )
    except Problem as error:
        if error.action == "replace_member":
            error.details["member"] = 0
        raise
    run = "ledger/runs/" + checked(result["run"])
    receipt, receipt_hash = _receipt(directory / run / "receipt.json")
    if (
        result != receipt
        or receipt["object"] != obj
        or receipt["source"]["sha256"] != item["sha256"]
        or receipt["source"]["bytes"] != str(item["bytes"])
        or receipt["capture_point"]["declared"] != point
    ):
        raise _mismatch(0)
    if int(receipt["sessions"]["records"]) > MAX_SESSIONS:
        # Nothing that reads the sessions could open this capture.
        raise _too_many()
    return dict(
        entry=snapshots.lone_entry(receipt, receipt_hash),
        objects=objects,
        projection=None,
        pin=None,
        runs={"0": run},
    )


def _advance(call, directory, objects, previous):
    """Repair existing gaps before extending the head. No file implies no commitment."""
    chain = (directory / "chain.json", directory / "ledger")
    sources = directory / "sources"
    catalog = directory / "catalog"
    prior = previous["objects"] if previous else []
    if len(objects) < len(prior):
        raise _mismatch(len(objects) + 1)

    for n, old in enumerate(prior, 1):
        new = objects[n - 1]
        if old["object"] != new["object"] or (
            old["status"] == "committed" and old["sha256"] != new["sha256"]
        ):
            raise _mismatch(n)
        if old["status"] == "gap" and new["status"] == "committed":
            try:
                cursor = call("pcap-index", "repair-chain", *chain, sources, str(n), *INDEX_FLAGS)
            except Problem as error:
                if error.action == "replace_member":
                    error.details["member"] = n
                raise
            if cursor.get("reason") == "late_member_outside_horizon":
                raise Problem(cursor["reason"], "member", "import_standalone", member=n)

    # Ingest every contiguous run through search so indexing and projection
    # staging precede the cursor swap. Only explicitly declared gaps may skip a file.
    view = None
    for n in range(len(prior) + 1, len(objects) + 1):
        if objects[n - 1]["status"] == "gap":
            call("pcap-index", "chain-gap", *chain, str(n), "1", "1", *INDEX_FLAGS)
            view = None
        elif view is None:
            try:
                view = call("pcap-search", "ingest", *chain, catalog, sources, *SEARCH_FLAGS)
            except Problem as error:
                if error.action == "replace_member":
                    # Read the committed cursor with an empty source location.
                    # The next position identifies which packet walk failed.
                    try:
                        cursor = call(
                            "pcap-index", "chain", *chain, directory / "empty", *INDEX_FLAGS
                        )
                    except Problem as diagnostic:
                        if diagnostic.code == "import_cancelled":
                            raise
                    else:
                        if cursor["next_member"] <= len(objects):
                            error.details["member"] = cursor["next_member"]
                raise
    if view is None:
        view = call("pcap-search", "sync", *chain, catalog, sources, *SEARCH_FLAGS)
    if not view:
        raise Problem("invalid_index", "projection", "retry_import")
    pin = [view["visibility_sequence"], checked(view["projection_manifest_sha256"])]
    projection = call("pcap-search", "manifest", *chain, catalog, "--pin", *pin, *SEARCH_FLAGS)
    return pin, projection


def index(
    call,
    directory: Path,
    declaration: dict | None,
    objects: list[dict],
    previous: dict | None,
    capture_point: str | None,
) -> dict:
    """Return receipt-backed snapshot inputs and generation-relative run locators."""
    call = _counted(call)
    if declaration is None:
        return _single(call, directory, objects, capture_point)

    if not objects or len(objects) > len(declaration["members"]):
        raise Problem("invalid_index", "declaration", "replace_member")
    for n, item in enumerate(objects, 1):
        path = directory / "sources" / f"{n}.pcap"
        if (
            item["member"] != n
            or item["object"] != declaration["members"][n - 1]["object"]
            or item["status"] not in ("gap", "committed")
        ):
            raise _mismatch(n)
        if item["status"] == "gap":
            if item["sha256"] is not None or path.exists():
                raise _mismatch(n)
        elif not path.is_file():
            raise Problem("chain_member_missing", "member", "supply_member", member=n)
        elif path.stat().st_size != item["bytes"]:
            raise _mismatch(n)

    seal(directory / "chain.json", declaration)
    pin, projection = _advance(call, directory, objects, previous)
    rows = projection["members"]
    if len(rows) != len(objects):
        raise Problem("invalid_index", "projection", "retry_import")
    header = dict(declaration["header"])
    runs = {}
    for row, item in zip(rows, objects, strict=True):
        n = item["member"]
        run = "ledger/prepared/" + checked(row["receipt_sha256"])
        receipt, receipt_hash = _receipt(directory / run / "member.json")
        context = receipt["context"]
        header.setdefault("sha256", context["header_sha256"])
        if (
            receipt_hash != row["receipt_sha256"]
            or receipt["checkpoint_sha256"] != row["checkpoint_sha256"]
            or context["header_sha256"] != header["sha256"]
            or context["member"] != n
            or context["object"] != item["object"]
            or context["source_sha256"] != item["sha256"]
            or row["status"] != item["status"]
        ):
            raise _mismatch(n)
        runs[str(n)] = run
    return dict(
        entry=snapshots.chain_entry(header, projection),
        objects=objects,
        projection=projection,
        pin=pin,
        runs=runs,
    )
