#!/usr/bin/env python3
"""Validate every JSON output of the golden cases against its schema in docs/schemas/.

    python3 -m scripts.check_schemas     (from the repository root)

The cases run exactly as `scripts/golden.py` runs them (same binaries, inputs and
arguments), but every output is kept whole: the golden files store large outputs
only as digests. Each JSON document, NDJSON line and written file is searched for
objects that carry a `schema` id; an object whose id has a schema file is validated
against it, with `tools.schemas` (the standard-library validator for the keywords
the schemas use). A product framing object has no `schema` member and is found by
its `decoder_version`. An NDJSON line around an event is validated against its
schema's `$defs/line`.

Every schema file must validate at least one golden instance, except the files in
VECTOR_ONLY, which no golden case produces and which their tools/tests vectors cover.
Schema ids in the outputs without a schema file are listed, not failed.
"""

from __future__ import annotations

import collections
import json
import sys
from pathlib import Path

import scripts.golden as golden
from tools.schemas import Validator

ROOT = Path(__file__).resolve().parents[1]

SCHEMAS = ROOT / "docs" / "schemas"

# Schema id -> schema file. An object carrying the id validates against the file.
BY_ID = {
    "pcap-evidence.analysis.v2": "analysis.v2.schema.json",
    "pcap-evidence.inspect.v2": "inspect.v2.schema.json",
    "pcap-evidence.packet.v2": "packet.v2.schema.json",
    "pcap-evidence.index-verification.v2": "index-verification.v2.schema.json",
    "pcap-evidence.event.v2": "event.v2.schema.json",
    "pcap-evidence.semantic-subset.v2": "semantic-subset.v2.schema.json",
    "pcap-evidence.modbus-alternatives.v2": "modbus-alternatives.v2.schema.json",
    "pcap-evidence.depth.v2": "depth.v2.schema.json",
    "pcap-evidence.history-app.v2": "history-app.v2.schema.json",
    "pcap-evidence.depth-run.v1": "depth-run.v1.schema.json",
    "pcap-evidence.history-summary.v2": "history-summary.v2.schema.json",
    "pcap-evidence.history-generations.v2": "history-generations.v2.schema.json",
    "pcap-evidence.history-range.v2": "history-range.v2.schema.json",
    "pcap-evidence.bgp.association.v1": "bgp.association.schema.json",
    "pcap-evidence.bgp.association.v2": "bgp.association.schema.json",
    "pcap-evidence.bgp.association.v3": "bgp.association.v3.schema.json",
    "pcap-evidence.bgp.captured-source-event.v2": "bgp.captured-source-event.v2.schema.json",
    "pcap-evidence.interpretation.v1": "interpretation.v1.schema.json",
    "pcap-evidence.container-inspection.v1": "container-inspection.v1.schema.json",
}
# decoder_version -> schema file, for objects without a schema member.
BY_DECODER = {"product-framing/2": "product-framing.v2.schema.json"}
# Files no golden case produces; tools/tests validates them against vectors.
VECTOR_ONLY = {
    "bgp.association.v3.schema.json": "tools/tests/test_bgp_persisted_evidence_schema_vectors.py",
    "bgp.captured-source-event.v2.schema.json": "tools/tests/test_product_schemas.py",
    "bgp.route-occurrence-reference.schema.json": "tools/tests/test_product_schemas.py",
    "container-inspection.v1.schema.json": "tools/tests/test_product_schemas.py",
    "interpretation.v1.schema.json": "tools/tests/test_product_schemas.py",
}


def documents(text: str) -> tuple[list, int | None]:
    """The JSON values in one output (a document, NDJSON lines, or none for
    text that is not JSON), and the first line number that does not parse in an
    output whose other lines are NDJSON: such an output is malformed, never
    skipped."""
    try:
        return [json.loads(text)], None
    except ValueError:
        pass
    values = []
    broken = None
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            values.append(json.loads(line))
        except ValueError:
            broken = broken or number
    if broken is not None and not values:
        return [], None
    return values, broken


def outputs(case: dict):
    """(field, text) for every text output of a case, written files included."""
    for field, value in case.items():
        if isinstance(value, str):
            yield field, value
        elif field == "files" and isinstance(value, dict):
            for name, text in value.items():
                if isinstance(text, str):
                    yield f"files/{name}", text


def objects(value):
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from objects(item)
    elif isinstance(value, list):
        for item in value:
            yield from objects(item)


def main() -> int:
    files = sorted(path.name for path in SCHEMAS.glob("*.schema.json"))
    validators = {name: Validator(json.loads((SCHEMAS / name).read_text())) for name in files}
    for name in [*BY_ID.values(), *BY_DECODER.values(), *VECTOR_ONLY]:
        if name not in validators:
            print(f"schemas: missing file docs/schemas/{name}", file=sys.stderr)
            return 1
    unlisted = set(files) - set(BY_ID.values()) - set(BY_DECODER.values()) - set(VECTOR_ONLY)
    if unlisted:
        print(f"schemas: files with no id or reason: {sorted(unlisted)}", file=sys.stderr)
        return 1

    golden.INLINE_LIMIT = 1 << 62
    cases = golden.collect()
    counts: collections.Counter[str] = collections.Counter()
    without_file: collections.Counter[str] = collections.Counter()
    failures: list[str] = []

    def check(name: str, instance, schema, where: str) -> None:
        validator = validators[name]
        errors = (
            validator.errors(instance)
            if schema is None
            else list(validator.iter_errors(instance, schema, "$"))[: validator.max_errors]
        )
        counts[name] += 1
        if errors and len(failures) < 50:
            failures.append(f"{where}: {name}: " + "; ".join(errors[:3]))

    for case_name, case in cases.items():
        for field, text in outputs(case):
            values, broken = documents(text)
            if broken is not None:
                failures.append(
                    f"{case_name} {field}: line {broken} is not JSON in an NDJSON output"
                )
            for document in values:
                for value in objects(document):
                    where = f"{case_name} {field}"
                    sid = value.get("schema")
                    if isinstance(sid, str) and sid.startswith("pcap-evidence."):
                        if sid in BY_ID:
                            check(BY_ID[sid], value, None, where)
                        else:
                            without_file[sid] += 1
                    decoder = value.get("decoder_version")
                    if isinstance(decoder, str) and decoder in BY_DECODER:
                        check(BY_DECODER[decoder], value, None, where)
                    event = value.get("event")
                    if isinstance(event, dict) and event.get("schema") in BY_ID:
                        name = BY_ID[event["schema"]]
                        line = validators[name].root.get("$defs", {}).get("line")
                        if line is None:
                            failures.append(f"{where}: {name} has no $defs/line for its lines")
                        else:
                            check(name, value, line, f"{where} (line)")

    unused = [name for name in files if not counts[name] and name not in VECTOR_ONLY]
    for name in unused:
        failures.append(f"no golden output validates against {name}")
    for failure in failures:
        print(f"schemas: {failure}", file=sys.stderr)
    for name in files:
        note = f" (vectors: {VECTOR_ONLY[name]})" if name in VECTOR_ONLY else ""
        print(f"schemas: {name}: {counts[name]} instances{note}")
    if without_file:
        listed = ", ".join(f"{sid} ({n})" for sid, n in sorted(without_file.items()))
        print(f"schemas: ids without a schema file: {listed}")
    total = sum(counts.values())
    print(f"schemas: {total} instances, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
