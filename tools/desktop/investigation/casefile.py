"""Canonical incident package identity, distinct from the research bundle format."""

from hashlib import sha256

from . import archive
from .common import HEX, LATER, MAX_DOC, START, Problem, canonical, checked, document_limit, parse

SCHEMA = "pcap-evidence.case-manifest.v1"
MANIFEST = "manifest.json"
WARNING = (
    "Decoded values, addresses, timing, sizes and hashes of short ranges remain "
    "and can be sensitive, even when payload bytes are omitted."
)
# A case names the inputs behind it of which nobody had read all captures as they were then.
UNREAD = "unchecked_inputs"
MODES = ("self_contained", "references_only", "selected_records")
# How sure it is that a reply belongs to its request.
ASSOCIATIONS = ("verified", "candidate", "ambiguous", "none")
MAX_FINDINGS = 32
MAX_NOTE = 65536
# The records of a longer session are together in one member, in the same archive format.
RECORDS = "records.zip"
LOOSE = 128
_FINDING = {
    "link",
    "query",
    "query_sha256",
    "result_sha256",
    "input_entry",
    "manifest_sha256",
    "bundle_sha256",
    "bundle_document_sha256",
    "pairing",
    "replay_sha256",
    "map_sha256",
    "references",
    "citations",
    "extensions",
    "closure",
    "dependencies",
}


def checksum(raw):
    return sha256(raw).hexdigest()


def require(ok, member, layer="manifest"):
    if not ok:
        raise Problem("case_mismatch", member, "check_package", layer=layer)


def document(files, name, layer="manifest"):
    require(name in files, name, layer)
    try:
        return parse(files[name], document_limit(name))
    except ValueError as exc:
        raise Problem("case_document", name, "check_package", layer=layer) from exc


def inventory(files):
    return [dict(path=p, bytes=len(files[p]), sha256=checksum(files[p])) for p in sorted(files)]


def record_path(files, member, frame):
    """The name of a record below its finding. In `records.zip` it is the name in that archive."""
    return f"{RECORDS if RECORDS in files else 'records'}/{member}/{frame}"


def pack(records):
    """The members that hold the records of a finding."""
    names = {f"{member}/{frame}": raw for (member, frame), raw in records.items()}
    if len(names) > LOOSE:
        return {RECORDS: archive.encode(names, archive.MAX_NESTED)}
    return {f"records/{name}": raw for name, raw in names.items()}


def packed(files):
    """The records of a finding as (member, frame) with their bytes."""
    names = {
        name.partition("/")[2]: raw for name, raw in files.items() if name.startswith("records/")
    }
    if RECORDS in files:
        require(not names, RECORDS, "records")
        names = archive.decode(files[RECORDS], archive.MAX_NESTED)
    records = {}
    for name, raw in names.items():
        member, _, frame = name.partition("/")
        require(
            member.isascii()
            and member.isdigit()
            and str(int(member)) == member
            and "/" not in frame,
            f"records/{name}",
            "records",
        )
        records[int(member), frame] = raw
    return records


def encode(fields, files):
    if MANIFEST in files:
        raise ValueError("reserved member")
    raw = canonical(dict(fields, inventory=inventory(files)))
    parse(raw, MAX_DOC)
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


def _link(link):
    if not isinstance(link, dict) or link.keys() - {"part"} != {"snapshot", "session", "input"}:
        return False
    part = link.get("part", {"first": "1", "last": "1"})
    names = [link[k] for k in ("snapshot", "session", "input")]
    return (
        all(isinstance(name, str) and HEX.fullmatch(name) for name in names)
        and isinstance(part, dict)
        and part.keys() - {"start", "later"} == {"first", "last"}
        and all(
            isinstance(n, str) and n.isascii() and n.isdigit() and len(n) < 21
            for n in (part["first"], part["last"])
        )
        and all(
            isinstance(text, str) and pattern.fullmatch(text)
            for text, pattern in (
                (part.get("start", "0,0"), START),
                (part.get("later", "none"), LATER),
            )
        )
    )


def _certainty(stated):
    return (
        isinstance(stated, dict)
        and stated.keys() == {"association", "pairing_status", "pairing_reason"}
        and all(isinstance(text, str) and 0 < len(text) <= 200 for text in stated.values())
        and stated["association"] in ASSOCIATIONS
    )


def _unread(row):
    """How many captures of an input that was."""
    return (
        isinstance(row, dict)
        and row.keys() == {"input", "capture_point", "unchecked"}
        and HEX.fullmatch(str(row["input"]))
        and isinstance(row["capture_point"], str | dict)
        and type(row["unchecked"]) is int
        and row["unchecked"] > 0
    )


def unread(manifest):
    """What a case says of that, for an answer about it."""
    return {UNREAD: manifest[UNREAD]} if UNREAD in manifest else {}


def check(manifest, note):
    """What can be said about a case from its manifest and its note alone."""
    require(isinstance(manifest, dict) and manifest.get("schema") == SCHEMA, MANIFEST)
    require(
        manifest.keys() - {"notes", UNREAD}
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
    findings = manifest["findings"]
    require(isinstance(findings, list) and 1 <= len(findings) <= MAX_FINDINGS, MANIFEST)
    for item in findings:
        if isinstance(item, dict) and item.keys() == _FINDING - {"pairing"}:
            # Saved before a case said how sure its pair of request and reply is.
            raise Problem("case_older_format", MANIFEST, "save_case_again")
        require(
            isinstance(item, dict)
            and item.keys() == _FINDING
            and _link(item["link"])
            and _certainty(item["pairing"])
            and isinstance(item["extensions"], dict),
            MANIFEST,
        )
        checked(item["bundle_sha256"])
    if UNREAD in manifest:
        rows = manifest[UNREAD]
        require(isinstance(rows, list) and rows and all(map(_unread, rows)), MANIFEST)
    checked(manifest["workspace"])
    checked(manifest["snapshot"])
    if manifest["previous"] is not None:
        checked(manifest["previous"])
    require(note is not None and checksum(note) == manifest["note_sha256"], "note.txt")
    try:
        require(len(note) <= MAX_NOTE and note.decode() is not None, "note.txt")
    except UnicodeDecodeError:
        require(False, "note.txt")


def stored(raw, expected=None):
    """The parts of a case whose digest and inventory are right, whatever its format says."""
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
    return identity, manifest, files


def unpack(raw, expected=None):
    identity, manifest, files = stored(raw, expected)
    if "notes" in manifest:
        from .question_notes import verify

        verify(manifest, files)
    check(manifest, files.get("note.txt"))
    return identity, manifest, files


def note_bytes(note):
    if not isinstance(note, str) or len(note.encode()) > MAX_NOTE:
        raise Problem("invalid_request", "note", "reduce_input")
    return note.encode()


def revise(raw, expected, note):
    identity, manifest, files = unpack(raw, expected)
    files["note.txt"] = note_bytes(note)
    manifest.update(previous=identity, note_sha256=checksum(files["note.txt"]))
    return encode(manifest, files)
