"""An answer is an opaque, non-authoritative note. Never follow its citations here."""

from pathlib import Path

from tools.schemas import Validator

from . import casefile
from .common import Problem, canonical, digest, read

_SCHEMA = Path(__file__).resolve().parents[3] / "docs/schemas/investigation-answer.v1.schema.json"


def _notes(snapshot, answer):
    if (
        Validator(read(_SCHEMA)).errors(answer)
        or answer["snapshot"] != snapshot
        or digest(answer["investigation"]) != snapshot
    ):
        raise Problem("invalid_answer", "answer.json", "check_request")
    return [
        dict(
            path="answer.json",
            kind="investigation_answer",
            sha256=digest(answer),
            authoritative=False,
        )
    ]


def verify(manifest, files):
    answer = casefile.document(files, "answer.json")
    casefile.require(files["answer.json"] == canonical(answer), "answer.json")
    notes = _notes(manifest["snapshot"], answer)
    casefile.require(canonical(manifest["notes"]) == canonical(notes), "answer.json")


def revise(raw, expected, answer):
    identity, manifest, files = casefile.unpack(raw, expected)
    manifest.update(previous=identity, notes=_notes(manifest["snapshot"], answer))
    files["answer.json"] = canonical(answer)
    return casefile.encode(manifest, files)
