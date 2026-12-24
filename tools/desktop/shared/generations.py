"""A durable native cursor, private resumable copies and one CAS visibility point."""

from __future__ import annotations

import os
from dataclasses import dataclass

from tools.research.contract import decode_json

from ..investigation import retention
from ..investigation.common import (
    MAX_BYTES,
    MAX_DOC,
    MIB,
    Problem,
    canonical,
    check_cancel,
    checked,
    confined,
    digest,
    need,
    parse,
    sync,
)
from .objects import MAX_FILES, EvidenceStore, sha, verify
from .state import State, conflict

LEGACY_SCHEMA = "pcap-evidence.shared-generation.v1"
SCHEMA = "pcap-evidence.shared-generation.v2"
MAX_TOTAL = 256 * MIB
MAX_PENDING = 4


def validate_inventory(inventory):
    rows = inventory["files"]
    verify(inventory["schema"] in (LEGACY_SCHEMA, SCHEMA) and 0 < len(rows) <= MAX_FILES)
    verify(len(canonical(inventory)) <= MAX_DOC)
    checked(inventory["snapshot"])
    checked(inventory["native_manifest"])
    verify(type(inventory["native_revision"]) is int and inventory["native_revision"] > 0)
    verify(inventory["snapshot"] in inventory["snapshot_bindings"])
    for pin, inputs in inventory["snapshot_bindings"].items():
        checked(pin)
        checked(inputs)
    names = [row["path"] for row in rows]
    verify(names == sorted(set(names)) and "current" in names)
    total = 0
    for row in rows:
        checked(row["sha256"])
        verify(type(row["bytes"]) is int and 0 <= row["bytes"] <= MAX_BYTES)
        total += row["bytes"]
    verify(0 < total <= MAX_TOTAL)
    if inventory["schema"] == SCHEMA:
        chain = inventory.get("retention_chain")
        verify(isinstance(chain, list) and len(chain) <= len(rows))
        hashes = {row["path"]: row["sha256"] for row in rows}
        for token in chain:
            verify(hashes.get(f"retention/{checked(token)}") == token)
        verify(len(chain) == len(set(chain)))
        if chain or "retention-head" in hashes:
            tail = chain[-1] if chain else None
            verify(hashes.get("retention-head") == retention.head_digest(tail))
    return total


def check_lineage(prior, candidate):
    """A fresh counter does not prove the native workspace includes the committed tail."""
    if candidate["native_revision"] < prior["native_revision"] or (
        candidate["native_revision"] == prior["native_revision"]
        and candidate["native_manifest"] != prior["native_manifest"]
    ):
        raise conflict()
    if not prior["snapshot_bindings"].items() <= candidate["snapshot_bindings"].items():
        raise conflict()
    # Preserving the files alone permits an orphaned pin. The previous pointer
    # must be on the chain the trusted publisher actually replayed. Version 1
    # recorded the pointer file's digest but did not list its ancestors.
    chain = candidate["retention_chain"]
    if prior["schema"] == LEGACY_SCHEMA:
        previous = next((r for r in prior["files"] if r["path"] == "retention-head"), None)
        if previous and not any(
            retention.head_digest(token) == previous["sha256"] for token in [None, *chain]
        ):
            raise conflict()
    else:
        prefix = prior["retention_chain"]
        if chain[: len(prefix)] != prefix:
            raise conflict()
    # Retain previously committed native objects, including raw captures, chain
    # receipts and case pins. Derived views can be rebuilt. A workspace keeps only
    # its last two states, and each names every snapshot that is bound above.
    immutable = {
        "snapshots",
        "datasets",
        "work",
        "annotations",
        "maps",
        "cases",
        "retention",
    }
    rows = {row["path"]: row for row in candidate["files"]}
    for row in prior["files"]:
        path = row["path"]
        if path.partition("/")[0] in immutable and rows.get(path) != row:
            raise conflict()


def _unavailable():
    return Problem("projection_unavailable", "generation", "resume_build")


def _generation(schema, workspace, parent, source, identity, provider, retry_of):
    return digest([schema, workspace, parent, source, identity, provider, retry_of])


def _checkpoints(db, keys):
    rows = db.execute(
        "SELECT ordinal,locator FROM investigation.checkpoints "
        "WHERE workspace=%s AND generation=%s ORDER BY ordinal",
        keys,
    ).fetchall()
    verify([r[0] for r in rows] == list(range(len(rows))))
    return [decode_json(body.encode(), 8192) for _, body in rows]


@dataclass(frozen=True)
class Pin:
    revision: int
    generation: str
    inventory: dict
    objects: list
    seal: str

    def validate(self):
        validate_inventory(self.inventory)
        verify(
            len(self.objects) == len(self.inventory["files"])
            and self.seal == digest([self.generation, self.inventory, self.objects])
        )
        for row, ref in zip(self.inventory["files"], self.objects, strict=True):
            verify((row["bytes"], row["sha256"]) == (ref["bytes"], ref["sha256"]))


class Generations:
    def __init__(self, state: State, store: EvidenceStore):
        for method in ("create", "read", "ranges", "preflight"):
            if not callable(getattr(store, method, None)):
                raise Problem("provider_capability", method, "configure_binding")
        verify(store.workspace == state.workspace)
        self.state = state
        self.store = store
        self.ws = state.workspace

    def status(self):
        with self.state.transaction() as db:
            rev, src, identity, visible, prev = db.execute(
                "SELECT w.revision,w.source_revision,w.source_digest,coalesce(b.source_revision,0),"
                "p.previous FROM investigation.workspaces w LEFT JOIN investigation.publications p "
                "USING (workspace,revision) LEFT JOIN investigation.builds b "
                "USING (workspace,generation) WHERE w.workspace=%s",
                (self.ws,),
            ).fetchone()
            pending = self._pending(db)
            return dict(
                revision=rev,
                previous=prev,
                source_revision=src,
                source_digest=identity,
                visible_source=visible,
                lag=src - visible,
                pending=pending,
            )

    def _pending(self, db):
        count, size = db.execute(
            "SELECT count(*),coalesce(sum(planned_bytes),0) FROM investigation.builds b "
            "WHERE workspace=%s AND NOT abandoned AND NOT EXISTS "
            "(SELECT 1 FROM investigation.publications p "
            "WHERE p.workspace=b.workspace AND p.generation=b.generation)",
            (self.ws,),
        ).fetchone()
        return dict(builds=count, bytes=int(size))

    def register(self, inventory, expected, *, parent):
        """Commit a quiescent native inventory separately from any projection."""
        validate_inventory(inventory)
        verify(inventory["schema"] == SCHEMA)
        identity = digest(inventory)
        with self.state.transaction("editor") as db:
            cursor, old, current, raw = db.execute(
                "SELECT source_revision,source_digest,revision,source_inventory "
                "FROM investigation.workspaces "
                "WHERE workspace=%s",
                (self.ws,),
            ).fetchone()
            if current != parent:
                raise conflict()
            if identity == old:
                return cursor
            if cursor != expected:
                raise conflict()
            if cursor:
                prior = parse(raw.encode(), MAX_DOC)
                verify(digest(prior) == old)
                validate_inventory(prior)
                check_lineage(prior, inventory)
            db.execute(
                "UPDATE investigation.workspaces SET source_revision=source_revision+1,"
                "source_digest=%s,source_inventory=%s WHERE workspace=%s",
                (identity, canonical(inventory).decode(), self.ws),
            )
            return cursor + 1

    def begin(self, inventory, source_revision, parent, *, retry_of=None):
        size = validate_inventory(inventory)
        identity = digest(inventory)
        key = _generation(
            inventory["schema"],
            self.ws,
            parent,
            source_revision,
            identity,
            self.store.provider,
            retry_of,
        )
        with self.state.transaction("editor") as db:
            current = db.execute(
                "SELECT revision,source_revision,source_digest "
                "FROM investigation.workspaces WHERE workspace=%s",
                (self.ws,),
            ).fetchone()
            if current != (parent, source_revision, identity):
                raise conflict()
            if retry_of is not None:
                # A retry creates a fresh private generation. A stale notification
                # for the retired attempt cannot resume or publish the new copy.
                prior = db.execute(
                    "SELECT parent,source_revision,source_digest,provider,abandoned "
                    "FROM investigation.builds WHERE workspace=%s AND generation=%s",
                    (self.ws, checked(retry_of)),
                ).fetchone()
                if prior != (parent, source_revision, identity, self.store.provider, True):
                    raise conflict()
            existing = db.execute(
                "SELECT abandoned FROM investigation.builds WHERE workspace=%s AND generation=%s",
                (self.ws, key),
            ).fetchone()
            if existing:
                if existing[0]:
                    raise _unavailable()
                return key
            pending = self._pending(db)
            if pending["builds"] >= MAX_PENDING or pending["bytes"] + size > MAX_TOTAL:
                raise Problem("queue_budget", "generation", "resolve_pending")
            db.execute(
                "INSERT INTO investigation.builds "
                "(workspace,generation,parent,source_revision,source_digest,provider,"
                "planned_bytes,inventory,retry_of) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    self.ws,
                    key,
                    parent,
                    source_revision,
                    identity,
                    self.store.provider,
                    size,
                    canonical(inventory).decode(),
                    retry_of,
                ),
            )
            return key

    def _load(self, db, key):
        keys = (self.ws, checked(key))
        row = db.execute(
            "SELECT inventory,source_digest,provider,parent,source_revision,seal,retry_of "
            "FROM investigation.builds WHERE workspace=%s AND generation=%s AND NOT abandoned",
            keys,
        ).fetchone()
        if not row or row[2] != self.store.provider:
            raise _unavailable()
        raw, identity, provider, parent, source, seal, retry_of = row
        inventory = parse(raw.encode(), MAX_DOC)
        validate_inventory(inventory)
        expected = _generation(
            inventory["schema"], self.ws, parent, source, identity, provider, retry_of
        )
        verify(digest(inventory) == identity and key == expected)
        return inventory, _checkpoints(db, keys), parent, source, seal

    def copy(self, key, root, flag, *, batch=64):
        """A checkpoint is committed only after a verified version exists."""
        need(type(batch) is int and 1 <= batch <= MAX_FILES, "batch")
        with self.state.transaction("editor") as db:
            inventory, refs, _, _, seal = self._load(db, key)
        rows = inventory["files"]
        verify(len(refs) <= len(rows))
        if seal:
            Pin(0, key, inventory, refs, seal).validate()
            return True
        start = len(refs)
        pending = min(batch, len(rows) - start)
        # Worst case: conditional PUT, duplicate HEAD and version GET, then
        # one more GET for each file during the final independent seal audit.
        self.store.preflight(3 * pending + (len(rows) if start + batch >= len(rows) else 0))
        for position in range(start, min(start + batch, len(rows))):
            check_cancel(flag)
            item = rows[position]
            path = confined(root, item["path"])
            verify(path.is_file())
            with path.open("rb") as stream:
                raw = stream.read(item["bytes"] + 1)
            verify(len(raw) == item["bytes"] and sha(raw) == item["sha256"])
            ref = self.store.create(raw)
            verify((ref["bytes"], ref["sha256"]) == (item["bytes"], item["sha256"]))
            with self.state.transaction("editor") as db:
                db.execute(
                    "INSERT INTO investigation.checkpoints VALUES (%s,%s,%s,%s) "
                    "ON CONFLICT DO NOTHING",
                    (self.ws, key, position, canonical(ref).decode()),
                )
        if start + batch < len(rows):
            return False
        with self.state.transaction("editor") as db:
            inventory, refs, _, _, _ = self._load(db, key)
        pin = Pin(0, key, inventory, refs, digest([key, inventory, refs]))
        self.audit(pin, flag)
        with self.state.transaction("editor") as db:
            if not db.execute(
                "UPDATE investigation.builds SET seal=%s WHERE workspace=%s "
                "AND generation=%s AND NOT abandoned",
                (pin.seal, self.ws, key),
            ).rowcount:
                raise _unavailable()
        return True

    def audit(self, pin, flag):
        pin.validate()
        self.store.preflight(len(pin.objects))
        for ref in pin.objects:
            check_cancel(flag)
            self.store.read(ref)

    def pin(self, revision=None, *, stage=None):
        with self.state.transaction("editor" if stage else "reader") as db:
            if stage:
                key = checked(stage)
                revision = 0
            else:
                row = db.execute(
                    "SELECT p.revision,p.generation FROM investigation.publications p "
                    "JOIN investigation.workspaces w USING (workspace) "
                    "WHERE p.workspace=%s AND p.revision=coalesce(%s,w.revision)",
                    (self.ws, revision),
                ).fetchone()
                if not row:
                    raise _unavailable()
                revision, key = row
            inventory, refs, _, _, seal = self._load(db, key)
            if not seal:
                raise _unavailable()
            pin = Pin(revision, key, inventory, refs, seal)
            pin.validate()
            return pin

    def activate(self, key, expected, flag, *, rollback=False):
        """Reuse a previous generation only when it includes the entire committed tail."""
        pin = self.pin(stage=key)
        self.audit(pin, flag)
        with self.state.transaction("editor") as db:
            _, _, parent, source, seal = self._load(db, key)
            current, cursor, identity = db.execute(
                "SELECT revision,source_revision,source_digest FROM investigation.workspaces "
                "WHERE workspace=%s",
                (self.ws,),
            ).fetchone()
            previous = db.execute(
                "SELECT generation FROM investigation.publications "
                "WHERE workspace=%s AND revision=%s",
                (self.ws, current),
            ).fetchone()
            if current == expected + 1 and previous == (key,):
                return current
            if current != expected or source != cursor or identity != digest(pin.inventory):
                raise conflict()
            if rollback:
                target = db.execute(
                    "SELECT generation FROM investigation.publications "
                    "WHERE workspace=%s AND revision=%s",
                    (self.ws, current - 1),
                ).fetchone()
                if target != (key,):
                    raise conflict()
            elif parent != current:
                raise conflict()
            check_cancel(flag)
            verify(seal == pin.seal)
            db.execute(
                "INSERT INTO investigation.publications "
                "(workspace,revision,generation,previous) VALUES (%s,%s,%s,%s)",
                (self.ws, current + 1, key, current or None),
            )
            db.execute(
                "UPDATE investigation.workspaces SET revision=%s WHERE workspace=%s",
                (current + 1, self.ws),
            )
            return current + 1

    def retention(self):
        """Dry run only. All published revisions and pending copies remain protected."""
        with self.state.transaction("editor") as db:
            rows = db.execute(
                "SELECT generation,planned_bytes,abandoned,EXISTS "
                "(SELECT 1 FROM investigation.publications p WHERE p.workspace=b.workspace "
                "AND p.generation=b.generation) FROM investigation.builds b "
                "WHERE workspace=%s ORDER BY generation LIMIT 4097",
                (self.ws,),
            ).fetchall()
            need(len(rows) <= 4096, "generation_limit")
            return [
                dict(
                    generation=key,
                    bytes=size,
                    reason="published" if live else "abandoned" if unused else "pending",
                    reclaimable_metadata=unused and not live,
                )
                for key, size, unused, live in rows
            ]

    def abandon(self, key):
        with self.state.transaction("editor") as db:
            if not db.execute(
                "UPDATE investigation.builds b SET abandoned=true WHERE workspace=%s AND "
                "generation=%s AND NOT EXISTS (SELECT 1 FROM investigation.publications p "
                "WHERE p.workspace=b.workspace AND p.generation=b.generation)",
                (self.ws, checked(key)),
            ).rowcount:
                raise conflict()

    def restore(self, pin, destination, flag):
        """Restore into a fresh private directory. Never discover data by listing a prefix."""
        expected = self.pin(pin.revision) if pin.revision else self.pin(stage=pin.generation)
        verify(expected == pin)
        self.store.preflight(len(pin.objects))
        destination.mkdir(mode=0o700)
        for item, ref in zip(pin.inventory["files"], pin.objects, strict=True):
            check_cancel(flag)
            raw = self.store.read(ref)
            path = confined(destination, item["path"])
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            sync(path.parent)
