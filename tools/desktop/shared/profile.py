"""Resolve only declared roles. Connection details and identities belong to the host."""

import tomllib
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path

from ..investigation.common import Problem, digest
from ..investigation.session_index import validate_provider
from .generations import Generations
from .objects import Files, VersionedS3
from .state import State

ROOT = Path(__file__).parent


@dataclass(frozen=True)
class Profile:
    evidence: str
    sessions: str
    identity: str

    @classmethod
    def load(cls, path):
        with Path(path).open("rb") as stream:
            doc = tomllib.load(stream)
        providers = doc.get("providers")
        if (
            not isinstance(providers, dict)
            or providers.get("evidence") not in ("filesystem", "s3")
            or providers.get("sessions") not in ("postgres", "duckdb")
            or providers
            != dict(
                state="postgres",
                generations="postgres",
                sessions=providers["sessions"],
                evidence=providers["evidence"],
                history="duckdb_parquet",
            )
            or doc
            != dict(
                schema=1,
                providers=providers,
                bindings=dict(object_store="evidence_service", relational="workspace_service"),
            )
            or type(doc["schema"]) is not int
        ):
            raise Problem("unsupported_provider", "shared", "check_profile")
        return cls(providers["evidence"], providers["sessions"], digest(doc))

    def resolve(self, workspace_service, evidence_service, workspace, actor):
        validate_provider(self.sessions)
        validate_provider("duckdb")
        state = State(workspace_service, workspace, actor)
        state.authorize()
        if self.evidence == "filesystem":
            store = Files(workspace, evidence_service)
        else:
            api, bucket = evidence_service
            store = VersionedS3(workspace, api, bucket)
        return Generations(state, store)


def check_bundle(*, installed=True):
    from ..investigation import session_postgres
    from ..investigation.repository import file_hash

    pins = tomllib.loads((ROOT / "bundle.toml").read_text())
    for name, version in pins["packages"].items() if installed else ():
        try:
            actual = metadata.version(name)
        except metadata.PackageNotFoundError as exc:
            raise Problem("provider_unavailable", name, "install_provider") from exc
        if actual != version:
            raise Problem("provider_version", name, "install_provider")
    if (
        file_hash(ROOT / "001.sql") != pins["migrations"]["state"]
        or digest(session_postgres.DDL) != pins["migrations"]["sessions"]
        or file_hash(ROOT.parent / "investigation/session_services.py")
        != pins["migrations"]["service_templates"]
        or file_hash(ROOT.parents[2] / "scripts/requirements-shared.txt")
        != pins["migrations"]["worker_requirements"]
    ):
        raise Problem("incompatible_schema", "shared", "check_migrations")
    return pins
