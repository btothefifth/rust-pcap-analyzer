"""Canonical incident package identity, distinct from the research bundle format."""

from hashlib import sha256

from tools.research.contract import decode_json

from . import archive
from .common import MAX_DOC, Problem, canonical, checked

SCHEMA = "pcap-evidence.case-manifest.v1"
MANIFEST = "manifest.json"
WARNING = (
    "Decoded values, addresses, timing, sizes and hashes of short ranges remain "
    "and can be sensitive, even when payload bytes are omitted."
)
MODES = ("self_contained", "references_only", "selected_records")
MAX_FINDINGS = 32


def checksum(raw):
    return sha256(raw).hexdigest()


def require(ok, member, layer="manifest"):
    if not ok:
        raise Problem("case_mismatch", member, "check_package", layer=layer)


def document(files, name, layer="manifest"):
    require(name in files, name, layer)
    try:
        return decode_json(files[name], MAX_DOC)
    except ValueError as exc:
        raise Problem("case_document", name, "check_package", layer=layer) from exc


def inventory(files):
    return [dict(path=p, bytes=len(files[p]), sha256=checksum(files[p])) for p in sorted(files)]


def encode(fields, files):
    if MANIFEST in files:
        raise ValueError("reserved member")
    raw = canonical(dict(fields, inventory=inventory(files)))
    decode_json(raw, MAX_DOC)
    return checksum(raw), archive.encode({**files, MANIFEST: raw})


def _inventory_mismatch(manifest, files, path):
    from . import closure

    if path.endswith("/model.json") and "timeline.json" in files:
        closure._unsupported({"map"})
    claims = manifest.get("findings")
    if "/attachments/" in path and isinstance(claims, list) and len(claims) <= MAX_FINDINGS:
        for i, item in enumerate(claims):
            if not isinstance(item, dict) or not isinstance(item.get("extensions"), dict):
                continue
            for kind in ("correlation", "baseline"):
                ids = item["extensions"].get(kind)
                if isinstance(ids, list) and any(
                    path == f"findings/{i}/attachments/{sha}" for sha in ids if isinstance(sha, str)
                ):
                    closure._unsupported({kind})
    raise Problem("case_mismatch", path, "check_package", layer="inventory")


def unpack(raw, expected=None):
    files = archive.decode(raw)
    manifest = document(files, MANIFEST)
    require(isinstance(manifest, dict) and manifest.get("schema") == SCHEMA, MANIFEST)
    data = files.pop(MANIFEST)
    require(data == canonical(manifest), MANIFEST)
    identity = checksum(data)
    if expected is not None:
        require(identity == checked(expected), MANIFEST)
    claimed = manifest.get("inventory")
    require(isinstance(claimed, list) and len(claimed) <= archive.MAX_MEMBERS, MANIFEST)
    actual = inventory(files)
    if canonical(claimed) != canonical(actual):
        require(
            all(isinstance(row, dict) and isinstance(row.get("path"), str) for row in claimed),
            MANIFEST,
            "inventory",
        )
        expected_rows = {row["path"]: row for row in claimed}
        for row in actual:
            if expected_rows.pop(row["path"], None) != row:
                _inventory_mismatch(manifest, files, row["path"])
        _inventory_mismatch(manifest, files, next(iter(expected_rows), MANIFEST))
    if "notes" in manifest:
        from .question_notes import verify

        verify(manifest, files)
    require(
        manifest.keys() - {"notes"}
        == {
            "schema",
            "snapshot",
            "workspace",
            "mode",
            "findings",
            "payload_bytes_omitted",
            "warning",
            "previous",
            "inventory",
            "note_sha256",
        },
        MANIFEST,
    )
    require(manifest["warning"] == WARNING and manifest["mode"] in MODES, MANIFEST)
    require(manifest["payload_bytes_omitted"] is (manifest["mode"] == "references_only"), MANIFEST)
    require(
        isinstance(manifest["findings"], list) and 1 <= len(manifest["findings"]) <= MAX_FINDINGS,
        MANIFEST,
    )
    checked(manifest["workspace"])
    if manifest["previous"] is not None:
        checked(manifest["previous"])
    require(
        "note.txt" in files and checksum(files["note.txt"]) == manifest["note_sha256"], "note.txt"
    )
    return identity, manifest, files


def note_bytes(note):
    if not isinstance(note, str) or len(note.encode()) > 65536:
        raise Problem("invalid_request", "note", "reduce_input")
    return note.encode()


def revise(raw, expected, note):
    identity, manifest, files = unpack(raw, expected)
    files["note.txt"] = note_bytes(note)
    manifest.update(previous=identity, note_sha256=checksum(files["note.txt"]))
    return encode(manifest, files)
