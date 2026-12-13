"""Workspace-scoped PostgreSQL application records. Identities come from a trusted host."""

from __future__ import annotations

import hashlib
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from tools.research.contract import decode_json

from ..investigation.common import Problem, canonical, checked, need

DDL = Path(__file__).with_name("001.sql")
REVISION = 1


@contextmanager
def database(dsn):
    try:
        import psycopg
    except ImportError as exc:
        raise Problem("provider_unavailable", "postgres", "install_driver") from exc
    try:
        with psycopg.connect(dsn, connect_timeout=5, autocommit=True) as db:
            db.execute("SET statement_timeout='15s'")
            db.execute("SET lock_timeout='3s'")
            db.execute("SET idle_in_transaction_session_timeout='20s'")
            db.execute("SET TIME ZONE 'UTC'")
            yield db
    except psycopg.Error as exc:
        raise Problem("provider_unavailable", "postgres", "inspect_database") from exc


def migrate(dsn):
    raw = DDL.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    with database(dsn) as db, db.transaction():
        version, encoding, collation, zone = db.execute(
            "SELECT version(),current_setting('server_encoding'),"
            "datcollate,current_setting('TimeZone') FROM pg_database "
            "WHERE datname=current_database()"
        ).fetchone()
        if db.info.server_version // 10000 != 16 or encoding != "UTF8":
            raise Problem("unsupported_version", "postgres", "check_profile")
        db.execute("SELECT pg_advisory_xact_lock(2560160001)")
        if db.execute("SELECT to_regnamespace('investigation')").fetchone() == (None,):
            db.execute(raw.decode("utf-8"))
            db.execute("INSERT INTO investigation.schema_revision VALUES (%s,%s)", (REVISION, sha))
        if db.execute("SELECT * FROM investigation.schema_revision").fetchall() != [
            (REVISION, sha)
        ]:
            raise Problem("incompatible_schema", "postgres", "check_migrations")
    return dict(
        version=version,
        encoding=encoding,
        collation=collation,
        timezone=zone,
        revision=REVISION,
        migration_sha256=sha,
    )


def conflict():
    return Problem("revision_conflict", "workspace", "reload_revision")


@dataclass(frozen=True)
class State:
    dsn: str = field(repr=False)
    workspace: str
    actor: str

    def __post_init__(self):
        checked(self.workspace)
        checked(self.actor)

    def bootstrap(self, name):
        """Administrative provisioning. Never exposed to a workspace request."""
        need(isinstance(name, str) and 1 <= len(name) <= 128, "name")
        with database(self.dsn) as db, db.transaction():
            db.execute(
                "INSERT INTO investigation.accounts VALUES (%s,%s) ON CONFLICT DO NOTHING",
                (self.actor, name),
            )
            db.execute(
                "INSERT INTO investigation.workspaces (workspace,owner_id) VALUES (%s,%s)",
                (self.workspace, self.actor),
            )

    @contextmanager
    def transaction(self, role="reader"):
        # Serialize edits including membership changes. No service I/O while holding this lock.
        with database(self.dsn) as db, db.transaction():
            lock = "" if role == "reader" else " FOR UPDATE"
            cursor = db.execute(
                "SELECT owner_id FROM investigation.workspaces WHERE workspace=%s" + lock,
                (self.workspace,),
            ).fetchone()
            if not cursor:
                raise Problem("access_denied", "workspace", "check_membership")
            (owner,) = cursor
            if owner != self.actor:
                permission = db.execute(
                    "SELECT permission FROM investigation.memberships "
                    "WHERE workspace=%s AND actor=%s",
                    (self.workspace, self.actor),
                ).fetchone()
                if not permission or role not in ("reader", permission[0]):
                    raise Problem("access_denied", "workspace", "check_membership")
            yield db

    def authorize(self, role="reader"):
        with self.transaction(role):
            pass

    def member(self, actor, role, name=None):
        checked(actor)
        need(actor != self.actor and role in ("reader", "editor", None), "member")
        with self.transaction("owner") as db:
            if role is None:
                db.execute(
                    "DELETE FROM investigation.memberships WHERE workspace=%s AND actor=%s",
                    (self.workspace, actor),
                )
                return
            need(isinstance(name, str) and 1 <= len(name) <= 128, "name")
            db.execute(
                "INSERT INTO investigation.accounts VALUES (%s,%s) ON CONFLICT DO NOTHING",
                (actor, name),
            )
            db.execute(
                "INSERT INTO investigation.memberships VALUES (%s,%s,%s) "
                "ON CONFLICT (workspace,actor) DO UPDATE SET permission=EXCLUDED.permission",
                (self.workspace, actor, role),
            )

    def record(self, kind, key, revision=None):
        need(kind in ("case", "annotation"), "kind")
        need(revision is None or type(revision) is int and 0 < revision < 2**63, "revision")
        with self.transaction() as db:
            row = db.execute(
                "SELECT revision,body FROM investigation.records "
                "WHERE workspace=%s AND kind=%s AND record_id=%s "
                "AND (%s::bigint IS NULL OR revision=%s) ORDER BY revision DESC LIMIT 1",
                (self.workspace, kind, checked(key), revision, revision),
            ).fetchone()
            return (
                None if not row else dict(revision=row[0], body=decode_json(row[1].encode(), 65536))
            )

    def revise(self, kind, key, expected, request_id, body):
        need(kind in ("case", "annotation") and isinstance(body, dict), "record")
        need(type(expected) is int and 0 <= expected < 2**63 - 1, "revision")
        raw = canonical(body)
        decode_json(raw, 65536)
        values = (kind, checked(key), expected + 1, self.actor, raw.decode())
        with self.transaction("editor") as db:
            prior = db.execute(
                "SELECT kind,record_id,revision,author,body FROM investigation.records "
                "WHERE workspace=%s AND request_id=%s",
                (self.workspace, checked(request_id)),
            ).fetchone()
            if prior:
                if prior != values:
                    raise conflict()
                return prior[2]
            (current,) = db.execute(
                "SELECT coalesce(max(revision),0) FROM investigation.records "
                "WHERE workspace=%s AND kind=%s AND record_id=%s",
                (self.workspace, kind, key),
            ).fetchone()
            if current != expected:
                raise conflict()
            db.execute(
                "INSERT INTO investigation.records "
                "(workspace, request_id, kind,record_id,revision,author,body) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s)",
                (self.workspace, request_id, *values),
            )
            return expected + 1
