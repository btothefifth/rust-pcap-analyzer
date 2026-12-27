"""The bytes behind every object name, for as long as anything here may use the name.

Snapshots, cases and rotations cite a capture by its name. So a name never gets other bytes
while one of them is left, also after the input itself was removed. This record holds the names.
The manifest cites the record by its digest, and one replacement of the pointer publishes both.
A commit that is killed leaves at most a record that no manifest cites.

Nothing in it is new. `gather` finds the same in all that is kept, but reads every stored
version and every case for it. That happens once for a workspace from before the record, and
when a discard gives names up.
"""

import zipfile

from . import casefile
from .common import HEX, MAX_DOC, Problem, checked

SCHEMA = "pcap-evidence.object-identities.v1"
NAMED = 20
_FIELDS = dict(sha256="object_version", bytes="object_version", live_receipt="live_receipt")


def name(obj):
    return tuple(sorted(obj.items()))


def pack(names):
    return dict(schema=SCHEMA, objects=[names[key] for key in sorted(names)])


def unpack(doc):
    return {name(row["object"]): row for row in doc["objects"]}


def add(names, obj, sha256, size=None, live=None):
    """Note what one source says about a name. Return the field in which it contradicts the
    others, or None. A case does not say how long a capture is."""
    said = dict(sha256=sha256, bytes=size, live_receipt=live)
    old = names.get(name(obj), {})
    for field, code in _FIELDS.items():
        if None not in (said[field], old.get(field)) and said[field] != old[field]:
            return code
    new = {field: value for field, value in said.items() if value is not None} | old
    if len(new) > len(old):
        names[name(obj)] = dict(new, object=obj)
    return None


def _versions(repo, state):
    """One version for each store of a rotation, because the newest has the names of all the
    earlier ones, and every other version."""
    from .repository import versions

    found = versions(state)
    grown = repo.lineages(found)
    for version in [rows[0] for rows in grown] + sorted(set(found).difference(*grown)):
        yield repo.dataset(version)


def _stated(data):
    live = data.get("live", {}).get("receipt_sha256")
    for item in data["objects"]:
        if item["sha256"]:
            yield item["object"], item["sha256"], item["bytes"], live


def _read(package, member):
    info = package.getinfo(member)
    casefile.require(info.compress_type == 0 and info.file_size <= MAX_DOC, member)
    return package.read(info)


def _cited(repo, state):
    """The captures that a case names and no snapshot here does. A case that came from another
    workspace names the captures there."""
    from .case_operations import _UNREADABLE

    for path in sorted((repo.path / "cases").glob("*.zip")):
        if not HEX.fullmatch(path.stem):
            continue
        try:
            casefile.require(not path.is_symlink(), path.name)
            with zipfile.ZipFile(path) as package:
                files = {casefile.MANIFEST: _read(package, casefile.MANIFEST)}
                casefile.require(
                    casefile.checksum(files[casefile.MANIFEST]) == path.stem, path.name
                )
                manifest = casefile.document(files, casefile.MANIFEST)
                pin = checked(manifest["snapshot"])
                if pin in state["snapshots"] or not (repo.path / "snapshots" / pin).is_file():
                    continue
                for row in manifest["inventory"]:
                    folder, _, rest = row["path"].partition("/")
                    if folder != "findings" or not rest.endswith("/" + casefile.MANIFEST):
                        continue
                    files = {row["path"]: _read(package, row["path"])}
                    casefile.require(
                        casefile.checksum(files[row["path"]]) == row["sha256"], row["path"]
                    )
                    for item in casefile.document(files, row["path"])["pins"]["receipts"]:
                        if item["source_sha256"]:
                            yield path.stem, item["object"], item["source_sha256"]
        except _UNREADABLE as error:
            code = error.code if isinstance(error, Problem) else "invalid_case"
            raise Problem(
                "case_unreadable", f"cases/{path.name}", "restore_dependency", reason=code
            ) from error


def _conflict(repo, state, obj):
    """Say who uses a name for which bytes. Only a version from before this record allowed it."""
    from .repository import versions

    found = {}

    def row(sha256, live=None):
        empty = dict(sha256=sha256, live_receipt=live, inputs=[], snapshots=[], cases=[])
        return found.setdefault((sha256, live), empty)

    for version in versions(state):
        for item, sha256, _, live in _stated(repo.dataset(version)):
            if item == obj:
                used = row(sha256, live)
                used["inputs"] += [k for k, v in state["inputs"].items() if v == version]
                used["snapshots"] += [
                    pin for pin, inputs in state["snapshots"].items() if version in inputs.values()
                ]
    for case, item, sha256 in _cited(repo, state):
        if item == obj:
            row(sha256)["cases"].append(case)
    contents = [
        dict(used, snapshots=used["snapshots"][:NAMED], snapshot_count=len(used["snapshots"]))
        for used in found.values()
    ]
    return Problem(
        "object_conflict", "workspace", "discard_snapshots", object=obj, contents=contents
    )


def gather(repo, state, known=None):
    """The names in use, from all that is kept. `known` adds what only the record can tell of a
    capture that is left in nothing but a case."""
    names = {}
    for data in _versions(repo, state):
        for obj, *said in _stated(data):
            if add(names, obj, *said):
                raise _conflict(repo, state, obj)
    for _, obj, sha256 in _cited(repo, state):
        row = (known or {}).get(name(obj), {})
        if add(names, obj, sha256, row.get("bytes"), row.get("live_receipt")):
            raise _conflict(repo, state, obj)
    return names


def settle(repo, state):
    """What a discard makes of the names: the record if it changes, how many names it gives up,
    and why it cannot tell. Without an answer every name stays."""
    key, known = state.get("identities"), None
    if key is not None:
        try:
            known = unpack(repo.record("identities", key))
        except Problem:
            pass  # All that is kept says the same, so make it again.
    try:
        names = gather(repo, state, known)
    except Problem as problem:
        return None, 0, problem.as_dict()
    if names == (known if key else {}):
        return None, 0, None
    if key and known is None:
        (repo.path / "identities" / key).unlink(missing_ok=True)
    return names, len((known or {}).keys() - names.keys()), None
