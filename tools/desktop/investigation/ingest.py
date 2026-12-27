"""Index captures with the native producers. Only the workspace publishes the result."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import rotation, snapshots
from .common import MAX_LINES, MAX_SESSIONS, MAX_SOURCE, MIB, Problem, checked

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


def unreadable(error, directory):
    """Whether a search command failed on the damaged search documents of a store. They are made
    from the rest of it, so it is enough to make them again."""
    if error.code == "io":
        # Something else can say that too, unless a directory has the place of a file.
        return any(path.is_dir() for path in directory.glob(rotation.CATALOG + "/indices/*/*"))
    return error.code in ("invalid_index", "output_exists") and error.details.get("field") in (
        "generation_seal",
        "projection_content",
        "projection_digest",
        "projection_receipt",
        "run_receipt",
        "object_conflict",
        "object_entry",
    )


def _mismatch(member):
    return Problem(
        "source_mismatch", "member", "replace_member", field="object_version", member=member
    )


def _too_many():
    return Problem("import_sessions", "source", "reduce_input", limit=MAX_SESSIONS)


def counted(call):
    """Name the limit on connections. A rotation has a document for each connection and file."""

    def run(*args, **options):
        try:
            return call(*args, **options)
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


def single(call, directory, objects, point):
    """Return the receipt-backed snapshot input of one capture and where its run is."""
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


def advance(call, directory, declaration, objects, previous, *, search=True):
    """Repair existing gaps before extending the head. No file implies no commitment.
    Return the projection of the history that is committed in the end. Without `search` only the
    ledger is made, which has the same files."""
    chain = (declaration, directory / "ledger")
    sources = directory / "sources"
    ingest = ("pcap-search", "ingest", *chain, directory / "catalog", sources, "--committed")

    def commit():
        if not search:
            return call("pcap-index", "chain", *chain, sources, *INDEX_FLAGS)
        try:
            return call(*ingest, *SEARCH_FLAGS, limit=MAX_LINES)
        except Problem as error:
            if not unreadable(error, directory):
                raise
        # This makes the search documents of the earlier files again too.
        rotation.empty(directory)
        return call(*ingest, *SEARCH_FLAGS, limit=MAX_LINES)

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
                view = commit()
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
    return view or commit()


def check_members(directory, header, rows):
    """Compare what the ledger recorded about each new member with what was asked for.
    Return the header as the ledger names it."""
    for row in rows:
        entry = row["entry"]
        n = entry["member"]
        run = directory / "ledger/prepared" / checked(entry["receipt_sha256"])
        receipt, receipt_hash = _receipt(run / "member.json")
        context = receipt["context"]
        header = dict(header, sha256=header.get("sha256", context["header_sha256"]))
        if (
            receipt_hash != entry["receipt_sha256"]
            or receipt["checkpoint_sha256"] != entry["checkpoint_sha256"]
            or context["header_sha256"] != header["sha256"]
            or context["member"] != n
            or context["object"] != row["declared"]["object"]
            or context["source_sha256"] != row["sha256"]
            or (entry["status"] == "committed") != (row["sha256"] is not None)
        ):
            raise _mismatch(n)
    return header
