"""Resolve an investigation link only under the export and producer pins that own it."""

from pathlib import Path
from tempfile import TemporaryDirectory

from .. import transactions
from . import job_key, snapshots, views
from .common import MAX_BYTES, MAX_DOC, MAX_REPLAY, Problem, checked, digest
from .ingest import INDEX_FLAGS

INPUT = ("--max-packets", "16384", "--max-bytes", str(MAX_BYTES))
LIMITS = (*INPUT, "--document-bytes", str(MAX_DOC))


def replay(call, out, pin):
    limits = (*INPUT, "--document-bytes", str(MAX_REPLAY))
    return call("pcap-session", "replay-session", out, "--snapshot", pin, *limits, limit=MAX_REPLAY)


def export(call, data, session, pin, out, *, options=()):
    folder = data["directory"]
    source = folder / "sources"
    if data["projection"] is None:
        run = folder / data["runs"]["0"]
        source = source / "0.pcap"
        flags = ()
    else:
        run = folder / "ledger"
        flags = (
            "--chain",
            folder / "chain.json",
            "--revision",
            str(data["entry"]["revision"]),
            "--cursor-sequence",
            str(data["projection"]["cursor_sequence"]),
            *INDEX_FLAGS,
        )
    manifest = call(
        "pcap-session",
        "export-session",
        run,
        source,
        out,
        session,
        "--snapshot",
        pin,
        "--max-ranges",
        "16384",
        *LIMITS,
        *options,
        *flags,
    )
    if manifest["verification"] != "record_verified" or manifest["snapshot_sha256"] != pin:
        raise Problem("identity_mismatch", "export", "reopen_under_snapshot")
    return manifest


def resolve(call, snapshot, inputs, operation, request, scratch, model=None):
    pin = digest(snapshot)
    link = request["link"]
    if not isinstance(link, dict) or link.keys() != {"input", "session", "snapshot"}:
        raise Problem("invalid_request", "link", "check_request")
    snapshots.require_snapshot(pin, link["snapshot"], "link")
    session = checked(link["session"])
    data = inputs.get(checked(link["input"]))
    if data is None:
        raise Problem("snapshot_mismatch", "input", "reopen_under_snapshot")
    if not views.matches_projection(call, snapshot, data):
        raise Problem("projection_pending", "session_search", "rebuild")
    body = {k: v for k, v in request.items() if k not in ("snapshot", "link")}
    check = operation == "evidence"
    # A #21 row was built with the replay key as its bundle pin. Recreate
    # that pin only after validating both the investigation and selection.
    bundle_pin = pin
    if check and "analysis_key" in body:
        bundle_pin = job_key.envelope(snapshot, data, session)["key"]
        snapshots.require_snapshot(bundle_pin, body.pop("analysis_key"), "analysis_key")
    omitted, _, raw = transactions.request(body, check=check)
    if omitted or "job" in body:
        raise Problem("invalid_request", "evidence", "check_request")
    with TemporaryDirectory(dir=scratch) as tmp:
        out = Path(tmp) / "session"
        out.mkdir()
        manifest = export(call, data, session, bundle_pin, out)
        if operation == "replay":
            result = replay(call, out, pin)
        else:
            flags = []
            if model:
                flags.extend(
                    (
                        "--register-map",
                        model,
                        "--register-map-sha256",
                        snapshot["analysis"]["maps"][0]["sha256"],
                    )
                )
                point = data["entry"]["capture_point"]
                if isinstance(point, str):
                    flags.extend(("--capture-point", point))
            for receipt in manifest["pins"]["receipts"]:
                member = str(receipt["member"])
                folder = data["directory"]
                flags.extend(("--index", member, folder / data["runs"][member] / "range-index.bin"))
                if check:
                    flags.extend(("--source", member, folder / "sources" / (member + ".pcap")))
            if check:
                path = Path(tmp) / "check.json"
                path.write_bytes(raw)
                flags.extend(("--request", path))
            result = call(
                "pcap-bundle",
                "check" if check else "build",
                out,
                "--export",
                "--snapshot",
                bundle_pin,
                *flags,
                limit=MAX_REPLAY,
            )
        return dict(
            result,
            snapshot=pin,
            link=link,
            verification=manifest["verification"],
            boundaries=manifest.get("boundaries", []),
        )
