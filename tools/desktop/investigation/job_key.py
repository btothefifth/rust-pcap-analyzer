"""Immutable replay requests. Only inputs that determine result bytes enter the key."""

import hashlib
import struct

from . import basis, service_ports, snapshots
from .common import HEX, LATER, MAX_MEMBERS, MAX_RESULT, START, Problem, canonical, digest

SCHEMA = "pcap-evidence.replay-job.v1"
DOMAIN = b"pcap-evidence.replay-key.v1\0"
# Before the ports of the devices, if they are not the usual ones.
WITH_PORTS = b"pcap-evidence.replay-key.v1+ports\0"
ROLES = ("pcap-bundle", "pcap-session")
FLAGS = ("with_predecessors", "include_ambiguous", "payload_bytes_omitted")
_FIELDS = {
    "session",
    "header_sha256",
    "receipts",
    "gaps",
    "executables",
    "profile_sha256",
    "maps",
    *FLAGS,
}


def _need(ok):
    if not ok:
        raise Problem("invalid_replay_job", "replay-job", "check_request")


def _shape(value, fields):
    _need(isinstance(value, dict) and value.keys() == set(fields))


def _hash(value):
    _need(isinstance(value, str) and HEX.fullmatch(value))
    return bytes.fromhex(value)


def _number(value):
    _need(
        isinstance(value, str) and 1 <= len(value) <= 20 and value.isascii() and value.isdecimal()
    )
    n = int(value)
    _need(str(n) == value and 0 < n < 2**64)
    return struct.pack("<Q", n)


def _text(value):
    _need(isinstance(value, str) and 0 < len(value) <= 4096)
    try:
        raw = value.encode()
    except UnicodeError:
        raise Problem("invalid_replay_job", "replay-job", "check_request") from None
    _need(len(raw) <= 4096)
    return struct.pack("<I", len(raw)) + raw


def _part(inputs):
    part = inputs["part"]
    # What the packets before and after say. The replay does not have them.
    around = {"start": START, "later": LATER}
    known = around.keys() & part.keys() if isinstance(part, dict) else set()
    _shape(part, {"first", "last"} | known)
    _need(not inputs["with_predecessors"] and not inputs["include_ambiguous"])
    first, last = _number(part["first"]), _number(part["last"])
    _need(int(part["first"]) <= int(part["last"]))
    raw = first + last
    for name, pattern in around.items() if known else ():
        raw += bytes([name in known])
        if name in known:
            _need(isinstance(part[name], str) and pattern.fullmatch(part[name]))
            raw += _text(part[name])
    return raw


def encode(inputs):
    """core::codec order, including the version domain. Hashes are raw 32-byte arrays.
    A whole session has no member `part`."""
    extra = {"part", "ports"}
    _shape(inputs, _FIELDS | (inputs.keys() & extra if isinstance(inputs, dict) else set()))
    raw = bytearray(DOMAIN)
    if "ports" in inputs:
        ports = inputs["ports"]
        _need(ports is not None and service_ports.checked(ports) == ports)
        raw = bytearray(WITH_PORTS) + _text(canonical(ports).decode())
    raw += _hash(inputs["session"])
    header = inputs["header_sha256"]
    raw.append(header is not None)
    if header is not None:
        raw += _hash(header)

    seen = set()
    for name in ("receipts", "gaps"):
        rows = inputs[name]
        _need(isinstance(rows, list) and len(rows) <= MAX_MEMBERS)
        raw += struct.pack("<I", len(rows))
        previous = -1
        for row in rows:
            _shape(row, ("member", "sha256"))
            n = row["member"]
            _need(type(n) is int and previous < n <= MAX_MEMBERS and n not in seen)
            _need((header is None) == (n == 0))
            seen.add(n)
            previous = n
            raw += struct.pack("<I", n) + _hash(row["sha256"])
    _need(inputs["receipts"])

    roles = inputs["executables"]
    _shape(roles, ROLES)
    raw += struct.pack("<I", len(ROLES))
    for role in ROLES:
        raw += _text(role) + _hash(roles[role])
    raw += _hash(inputs["profile_sha256"])

    maps = inputs["maps"]
    _need(isinstance(maps, list) and len(maps) <= 64)
    raw += struct.pack("<I", len(maps))
    previous = ("", "")
    for model in maps:
        _shape(model, ("id", "version", "sha256"))
        raw += _text(model["id"]) + _text(model["version"]) + _hash(model["sha256"])
        identity = (model["id"], model["version"])
        _need(identity > previous)
        previous = identity
    for flag in FLAGS:
        _need(type(inputs[flag]) is bool)
        raw.append(inputs[flag])
    if "part" in inputs:
        raw += _part(inputs)
    return bytes(raw)


def key(inputs):
    return hashlib.sha256(encode(inputs)).hexdigest()


def _limits(limits):
    _shape(limits, ("max_bytes", "timeout_ms"))
    _need(all(type(n) is int and 0 < n < 2**64 for n in limits.values()))
    return dict(limits)


def validate(job):
    """Recheck the envelope and its key after loading it from disk."""
    _shape(job, ("schema", "snapshot", "key", "inputs", "limits"))
    _need(job["schema"] == SCHEMA)
    _hash(job["snapshot"])
    _limits(job["limits"])
    inputs = job["inputs"]
    _need(job["key"] == key(inputs))
    first, last = members(inputs)
    _need(last - first + 1 == len(inputs["receipts"]) + len(inputs["gaps"]))


def members(inputs):
    """The first and the last file that the replay reads. All between them belong to it."""
    numbers = [row["member"] for name in ("receipts", "gaps") for row in inputs[name]]
    return min(numbers), max(numbers)


def _pins(snapshot, data, chosen):
    entry = data["entry"]
    if snapshot["schema"] != snapshots.SCHEMA or entry not in snapshot["inputs"]:
        raise Problem("snapshot_mismatch", "input", "reopen_under_snapshot")
    dependencies = data["dependencies"]
    if entry["header_sha256"] is None:
        _need(data["projection"] is None and entry["head"] == 0)
        sha = dependencies[data["runs"]["0"] + "/receipt.json"]
        row = dict(member=0, status="committed", receipt_sha256=sha)
        _need(digest([row]) == entry["receipts_sha256"])
        return [dict(member=0, sha256=sha)], []

    receipts, gaps = [], []
    first, last = chosen
    for row in data["projection"]["members"][first - 1 : last]:
        n, sha = row["member"], row["receipt_sha256"]
        _need(dependencies[data["runs"][str(n)] + "/member.json"] == sha)
        target = gaps if row["status"] == "gap" else receipts
        target.append(dict(member=n, sha256=sha))
    return receipts, gaps


def envelope(
    snapshot,
    data,
    session,
    *,
    with_predecessors=False,
    include_ambiguous=False,
    payload_bytes_omitted=False,
    part=None,
    limits=None,
    members=None,
):
    """Build a detached request from the dataset returned by Repository.open_snapshot.

    It names the files that the replay follows from, and nothing about what came later. So
    snapshots of a growing rotation share the key and the result. `members` are the first and
    last of these files, for a verifier that has only their receipts."""
    if members is None:
        members = basis.members(data, session, part=part, linked=with_predecessors)
    try:
        receipts, gaps = _pins(snapshot, data, members)
        analysis = snapshot["analysis"]
        inputs = dict(
            session=session,
            header_sha256=data["entry"]["header_sha256"],
            receipts=receipts,
            gaps=gaps,
            executables={role: analysis["executables"][role] for role in ROLES},
            profile_sha256=analysis["profile_sha256"],
            maps=[dict(item) for item in analysis["maps"]],
            with_predecessors=with_predecessors,
            include_ambiguous=include_ambiguous,
            payload_bytes_omitted=payload_bytes_omitted,
            **service_ports.member(analysis.get("ports")),
        )
        if part is not None:
            inputs["part"] = dict(part)
    except (KeyError, TypeError, AttributeError) as exc:
        raise Problem("snapshot_mismatch", "replay-job", "reopen_under_snapshot") from exc
    if limits is None:
        limits = dict(max_bytes=MAX_RESULT, timeout_ms=30000)
    return dict(
        schema=SCHEMA,
        snapshot=digest(snapshot),
        key=key(inputs),
        inputs=inputs,
        limits=_limits(limits),
    )
