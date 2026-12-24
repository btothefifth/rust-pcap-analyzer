"""Local evidence retention. Hold the workspace writer lock through cleanup.

The caller resolves the complete dependency graph, including references. Logical
keys name whole immutable versions or results, never paths to delete. Only an
explicit release cancels a pin. The journal survives deletion of those versions
so that a workspace verifier can still name a lost item.
"""

import hashlib
from collections import defaultdict

from tools.research.contract import MAX_ROWS, decode_json

from ..resources import publish_state
from .common import MAX_DOC, Problem, canonical, checked, digest, seal, sync

PIN = "pcap-evidence.retention-pin.v1"
RELEASE = "pcap-evidence.retention-release.v1"
KINDS = frozenset(
    """
    case_revision case_note snapshot object_version version_binding revision declaration receipt
    range_index checkpoint history_page session_frames sessions unassigned export
    export_manifest scope_map bundle replay_result map annotation_revision
    correlation_result clock_model correlation_profile anomaly_run rule_set
    analysis_profile executable
    """.split()
)
PROJECTIONS = frozenset(
    ("session_search", "transaction_projection", "quality_view", "topology", "timelines")
)
_MAX_HISTORY = 64 << 20
_ALLOWED = KINDS | PROJECTIONS


def _key(kind, key):
    if (
        not isinstance(kind, str)
        or kind not in _ALLOWED
        or not isinstance(key, str)
        or not 1 <= len(key) <= 512
    ):
        raise Problem("invalid_dependency", "retention", "check_request")
    return kind, key


def _item(row):
    return _key(row["kind"], row["key"])


def _pin(previous, snapshot, dependencies, case):
    holder = {"kind": "snapshot", "sha256": checked(snapshot)}
    rows = {("snapshot", snapshot): snapshot}
    if case is not None:
        holder = {"kind": "case_revision", "sha256": checked(case)}
        rows["case_revision", case] = case
    if not isinstance(dependencies, list):
        raise Problem("invalid_dependency", "retention", "check_request")
    if len(dependencies) > MAX_ROWS:
        raise Problem("retention_limit", "dependencies", "reduce_input")
    for row in dependencies:
        if not isinstance(row, dict) or row.keys() != {"kind", "key", "sha256"}:
            raise Problem("invalid_dependency", "retention", "check_request")
        item = _item(row)
        if item[0] in PROJECTIONS or rows.setdefault(item, checked(row["sha256"])) != row["sha256"]:
            raise Problem("invalid_dependency", "retention", "check_request")
    if len(rows) > MAX_ROWS:
        raise Problem("retention_limit", "dependencies", "reduce_input")
    return dict(
        schema=PIN,
        previous_sha256=previous,
        holder=holder,
        snapshot_sha256=snapshot,
        dependencies=[
            dict(kind=kind, key=key, sha256=value) for (kind, key), value in sorted(rows.items())
        ],
    )


def _head(tail):
    return {"tail": tail, "sha256": digest({"tail": tail})}


def head_digest(tail):
    """Identity of the canonical pointer file at a given journal position."""
    return digest(_head(tail))


def _exists(path):
    # Permission failures must not look like a new workspace.
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _events(root):
    directory = root / "retention"
    head = root / "retention-head"
    if not root.is_dir() or directory.is_symlink() or head.is_symlink():
        raise ValueError
    if not _exists(head) and not _exists(directory):
        return
    pointer, _ = _read(head, 1024)
    cursor = pointer["tail"]
    if pointer != _head(cursor) or (_exists(directory) and not directory.is_dir()):
        raise ValueError
    remaining = _MAX_HISTORY
    events = {}
    while cursor is not None:
        if checked(cursor) in events:
            raise ValueError
        event, size = _read(directory / cursor, min(remaining, MAX_DOC), cursor)
        remaining -= size
        events[cursor] = event
        cursor = event["previous_sha256"]
    yield from reversed(events.items())


def _read(path, limit, expected=None):
    if path.is_symlink() or not path.is_file():
        raise ValueError
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if expected is not None and hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError
    value = decode_json(raw, limit)
    if not isinstance(value, dict) or raw != canonical(value):
        raise ValueError
    return value, len(raw)


class _Journal:
    """Validate the whole committed chain once, including release effects."""

    def __init__(self, root):
        self.root = root
        self.pins = {}
        self.releases = {}
        self.active = {}
        self.holders = defaultdict(set)
        self.chain = []
        self.reserved = 0
        try:
            for token, event in _events(root):
                self._apply(token, event)
                self.chain.append(token)
        except (ValueError, OSError, TypeError, KeyError) as exc:
            raise Problem("retention_corrupt", "retention", "restore_dependency") from exc

    @property
    def tail(self):
        return self.chain[-1] if self.chain else None

    def _apply(self, token, event):
        holder = event["holder"]
        name = holder["kind"], holder["sha256"]
        if event["schema"] == PIN:
            case = holder["sha256"] if holder["kind"] == "case_revision" else None
            expected = _pin(self.tail, event["snapshot_sha256"], event["dependencies"], case)
            if expected != event or name in self.active:
                raise ValueError
            self.reserve(event)
            self.pins[token] = event
            self.active[name] = token
            for row in event["dependencies"]:
                self.holders[_item(row)].add(name)
        else:
            pin_id = event["pin_sha256"]
            if self.active.pop(name) != pin_id or event != self.release_record(pin_id):
                raise ValueError
            self.releases[pin_id] = event
            for row in event["dependencies"]:
                self.holders[_item(row)].remove(name)

    def reserve(self, event):
        # A release may repeat the entire list twice, plus both digest links.
        size = len(canonical(event))
        self.reserved += 3 * size + 512
        if len(self.active) >= MAX_ROWS or 2 * size + 512 > MAX_DOC or self.reserved > _MAX_HISTORY:
            raise Problem("retention_limit", "journal", "reduce_input")

    def original(self, pin_id):
        if checked(pin_id) not in self.pins:
            raise Problem("pin_missing", "retention", "check_request")
        return self.pins[pin_id]

    def release_record(self, pin_id):
        original = self.original(pin_id)
        rows = original["dependencies"]
        return dict(
            schema=RELEASE,
            previous_sha256=self.tail,
            holder=original["holder"],
            pin_sha256=pin_id,
            outcome="released_by_policy",
            dependencies=rows,
            unpinned=[row for row in rows if len(self.holders[_item(row)]) == 1],
        )

    def commit(self, event):
        directory = self.root / "retention"
        head = self.root / "retention-head"
        if not _exists(head):
            publish_state(head, _head(None))
        if not _exists(directory):
            directory.mkdir()
            sync(self.root)
        token = digest(event)
        seal(directory / token, event)
        # A retry can encounter an orphan sealed before the previous head switch.
        # Require its exact bytes and the same bounded decoder as subsequent reads.
        try:
            _read(directory / token, MAX_DOC, token)
        except (ValueError, OSError) as exc:
            raise Problem("retention_corrupt", "retention", "restore_dependency") from exc
        publish_state(head, _head(token))
        return token


def pin(root, snapshot, dependencies, *, case_revision=None):
    """Pin a case revision or user snapshot and return its immutable pin digest."""
    journal = _Journal(root)
    event = _pin(journal.tail, snapshot, dependencies, case_revision)
    holder = event["holder"]
    existing = journal.active.get((holder["kind"], holder["sha256"]))
    if existing is not None:
        original = journal.original(existing)
        if original != dict(event, previous_sha256=original["previous_sha256"]):
            raise Problem("pin_mismatch", "retention", "check_request")
        return existing
    journal.reserve(event)
    return journal.commit(event)


def verify_journal(root):
    """Check the committed chain, including releases, without recording a decision."""
    return _Journal(root).tail


def active(root):
    """Return each pin in force with its record, in the order they were made."""
    journal = _Journal(root)
    held = set(journal.active.values())
    return [(token, event) for token, event in journal.pins.items() if token in held]


def verified_chain(root):
    """Return committed record digests in order, excluding any sealed orphans."""
    return _Journal(root).chain


def held_results(root, identity):
    """Carry analysis dependencies to a new revision of the same finding."""
    journal = _Journal(root)
    pin_id = journal.active.get(("case_revision", checked(identity)))
    if pin_id is None:
        return []
    return [
        r
        for r in journal.original(pin_id)["dependencies"]
        if r["kind"] == "replay_result" and r["key"] != r["sha256"]
    ]


def record(root, pin_id):
    """Return the original pin even after it is released."""
    return _Journal(root).original(pin_id)


def release(root, pin_id):
    """Release only this pin. A retry cannot release a later pin by the same holder."""
    journal = _Journal(root)
    if checked(pin_id) in journal.releases:
        return journal.releases[pin_id]
    event = journal.release_record(pin_id)
    journal.commit(event)
    return event


def decisions(root, keys):
    """Return one decision per (kind, key). Persist each retention before cleanup."""
    requested = {_key(kind, key) for kind, key in keys}
    result = {item: dict(outcome="unprotected", holders=[]) for item in requested}
    evidence = {item for item in requested if item[0] not in PROJECTIONS}
    if not evidence:
        return result
    journal = _Journal(root)
    checks = root / "retention" / "checks"
    for item in sorted(evidence):
        holders = journal.holders.get(item)
        if not holders:
            continue
        result[item] = dict(
            outcome="retained_pinned_by_case",
            holders=[dict(kind=kind, sha256=value) for kind, value in sorted(holders)],
        )
        decision = dict(kind=item[0], key=item[1], tail=journal.tail, **result[item])
        if checks.is_symlink():
            raise Problem("retention_corrupt", "checks", "restore_dependency")
        if not checks.exists():
            checks.mkdir()
            sync(checks.parent)
        seal(checks / digest(decision), decision)
    return result


def guard(root, kind, key):
    """Check a single item. A pinned source is an explicit cleanup refusal."""
    decision = decisions(root, [(kind, key)])[kind, key]
    if kind == "object_version" and decision["holders"]:
        raise Problem("pinned_by_case", kind, "release_pin", key=key, **decision)
    return decision


def impact(root, pin_id, lookup, behind=()):
    """Recheck each original dependency using lookup(kind, key) -> SHA-256 or None. `behind`
    has the digests of what they stand for."""
    missing, mismatched = [], []
    rows = list(record(root, pin_id)["dependencies"])
    named = {_item(row) for row in rows}
    rows += [
        dict(kind=kind, key=key, sha256=behind[kind, key])
        for kind, key in sorted(set(behind) - named)
    ]
    for row in rows:
        actual = lookup(*_item(row))
        if actual is None:
            missing.append(row)
        elif actual != row["sha256"]:
            mismatched.append(row)
    outcome = (
        "dependency_missing" if missing else "dependency_mismatch" if mismatched else "available"
    )
    return dict(outcome=outcome, missing=missing, mismatched=mismatched)
