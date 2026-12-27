"""A saved answer is a non-authoritative note. The host asks again before it saves one."""

from pathlib import Path

from tools.schemas import Validator

from . import casefile, earlier_answers, question, question_claims
from .common import Problem, canonical, digest, read

_SCHEMAS = Path(__file__).resolve().parents[3] / "docs/schemas"
_VERSIONS = (question.SCHEMA, earlier_answers.SCHEMA)


def _notes(answer):
    return [
        dict(
            path="answer.json",
            kind="investigation_answer",
            sha256=digest(answer),
            authoritative=False,
        )
    ]


def _consistent(snapshot, answer):
    """Check what the answer alone can show: its statements follow from its own evidence."""
    version = answer.get("schema") if isinstance(answer, dict) else None
    if version not in _VERSIONS:
        return False
    schema = _SCHEMAS / f"{version.removeprefix('pcap-evidence.')}.schema.json"
    if (
        Validator(read(schema)).errors(answer)
        or answer["snapshot"] != snapshot
        or digest(answer["investigation"]) != snapshot
    ):
        return False
    if answer["context_sha256"] is None:
        return not answer["claims"] and not answer["omitted"]
    if version == earlier_answers.SCHEMA:
        return canonical([earlier_answers.claims(answer), []]) == canonical(
            [answer["claims"], answer["omitted"]]
        )
    completion = casefile.parse(question.Builtin.complete(canonical(answer)))
    claims, omitted = question_claims.check(answer, completion)
    return canonical([claims, omitted]) == canonical([answer["claims"], answer["omitted"]])


def verify(manifest, files):
    answer = casefile.document(files, "answer.json")
    casefile.require(files["answer.json"] == canonical(answer), "answer.json")
    casefile.require(_consistent(manifest["snapshot"], answer), "answer.json")
    casefile.require(canonical(manifest["notes"]) == canonical(_notes(answer)), "answer.json")


def revise(workspace, raw, expected, answer):
    """Save only what this workspace answers now. A changed replay needs a fresh question."""
    identity, manifest, files = casefile.unpack(raw, expected)
    if not _consistent(manifest["snapshot"], answer):
        raise Problem("invalid_answer", "answer.json", "check_request")
    if canonical(question.rerun(workspace, answer)) != canonical(answer):
        raise Problem("answer_mismatch", "answer.json", "ask_again")
    manifest.update(previous=identity, notes=_notes(answer))
    files["answer.json"] = canonical(answer)
    return casefile.encode(manifest, files)
