#!/usr/bin/env python3
"""Validate every JSON output of the golden cases against its schema in docs/schemas/.

    python3 -m scripts.check_schemas     (from the repository root)

The cases run exactly as `scripts/golden.py` runs them (same binaries, inputs and
arguments), but every output is kept whole: the golden files store large outputs
only as digests. Each JSON document, NDJSON line and written file is searched for
objects that carry a `schema` id; an object whose id has a schema file is validated
against it, with `tools.schemas` (the standard-library validator for the keywords
the schemas use). A product framing object has no `schema` member and is found by
its `decoder_version`. An object around an event (an `event` member whose id has a
schema file) is validated against that schema's `$defs/line` where it has one;
without one, the object must carry an id of its own.

The samples Rust and Python tests pin under tests/fixtures/schema_samples are
checked the same way. Coverage is per id: every id a schema file holds must have
at least one golden instance. The ids of SAMPLE_ONLY files (including the live
receipt, preview and watch lines) need a pinned sample instead, and
the files in VECTOR_ONLY, which no Rust output produces, are covered by their
tools/tests vectors.
Schema ids in the outputs without a schema file are listed, not failed.

Nested ids: a schema file names, by `const` or `enum`, the ids of the objects
nested in its document. docs/schemas/nested-ids.json records those ids for every
document id, and an id must not change what it carries: when a nested id
changes, the enclosing id is bumped too. `--record-nested` adds new document ids
to that record and drops retired ones, but refuses to change a recorded entry.
"""

from __future__ import annotations

import collections
import json
import re
import sys
from pathlib import Path

import scripts.golden as golden
from tools.schemas import Validator

ROOT = Path(__file__).resolve().parents[1]

SCHEMAS = ROOT / "docs" / "schemas"
NESTED = SCHEMAS / "nested-ids.json"
SAMPLES = [
    *sorted(ROOT.glob("crates/*/tests/fixtures/schema_samples")),
    ROOT / "tools/tests/fixtures/schema_samples",
]

# Schema id -> schema file. An object carrying the id validates against the file.
BY_ID = {
    "pcap-evidence.live.v1": "live.v1.schema.json",
    "pcap-evidence.live-preview.v1": "live-preview.v1.schema.json",
    "pcap-evidence.live-watch.v1": "live-watch.v1.schema.json",
    "pcap-evidence.arkime-comparison.v1": "arkime-comparison.v1.schema.json",
    "pcap-evidence.evidence-export.v1": "evidence-export.v1.schema.json",
    "pcap-evidence.evidence-export.v2": "evidence-export.v2.schema.json",
    "pcap-evidence.evidence-link.v1": "evidence-link.v1.schema.json",
    "pcap-evidence.external-observation.v1": "external-observation.v1.schema.json",
    "pcap-evidence.zeek-comparison.v1": "zeek-comparison.v1.schema.json",
    "pcap-evidence.anomaly-run.v1": "anomaly-run.v1.schema.json",
    "pcap-evidence.anomaly-run.v2": "anomaly-run.v2.schema.json",
    "pcap-evidence.baseline-rules.v1": "baseline-rules.v1.schema.json",
    "pcap-evidence.correlation-profile.v1": "correlation-profile.v1.schema.json",
    "pcap-evidence.clock-model.v1": "clock-model.v1.schema.json",
    "pcap-evidence.sensor-correlation.v1": "sensor-correlation.v1.schema.json",
    "pcap-evidence.investigation-answer.v1": "investigation-answer.v1.schema.json",
    "pcap-evidence.investigation-answer.v2": "investigation-answer.v2.schema.json",
    "pcap-evidence.migration-manifest.v1": "migration-manifest.v1.schema.json",
    "pcap-evidence.process-timeline.v1": "process-timeline.v1.schema.json",
    "pcap-evidence.process-timeline.v2": "process-timeline.v2.schema.json",
    "pcap-evidence.topology-export.v1": "topology-export.v1.schema.json",
    "pcap-evidence.topology-export.v2": "topology-export.v2.schema.json",
    "pcap-evidence.annotation-excerpt.v1": "annotation-excerpt.v1.schema.json",
    "pcap-evidence.asset-annotations.v1": "asset-annotations.v1.schema.json",
    "pcap-evidence.history-opening.v1": "history-opening.v1.schema.json",
    "pcap-evidence.search-result.v4": "search-result.v4.schema.json",
    "pcap-evidence.quality-view.v1": "quality-view.v1.schema.json",
    "pcap-evidence.search-result.v3": "search-result.v3.schema.json",
    "pcap-evidence.transaction-row.v2": "transaction-row.v2.schema.json",
    "pcap-evidence.modbus-exchange.v2": "modbus-exchange.v2.schema.json",
    "pcap-evidence.point-row.v2": "point-row.v2.schema.json",
    "pcap-evidence.search-coverage.v1": "search-coverage.v1.schema.json",
    "pcap-evidence.transaction-projection-manifest.v1": (
        "transaction-projection-manifest.v1.schema.json"
    ),
    "pcap-evidence.analysis-manifest.v1": "analysis-manifest.v1.schema.json",
    "pcap-evidence.replay-job.v1": "replay-job.v1.schema.json",
    "pcap-evidence.analysis-diff.v1": "analysis-diff.v1.schema.json",
    "pcap-evidence.retention-release.v1": "retention-release.v1.schema.json",
    "pcap-evidence.retention-pin.v1": "retention-pin.v1.schema.json",
    "pcap-evidence.case-manifest.v1": "case-manifest.v1.schema.json",
    "pcap-evidence.workspace-manifest.v1": "workspace-manifest.v1.schema.json",
    "pcap-evidence.object-identities.v1": "object-identities.v1.schema.json",
    "pcap-evidence.investigation-snapshot.v1": "investigation-snapshot.v1.schema.json",
    "pcap-evidence.transaction-evidence.v2": "transaction-evidence.v2.schema.json",
    "pcap-evidence.register-model.v2": "register-model.v2.schema.json",
    "pcap-evidence.evidence-ref.v1": "evidence-ref.v1.schema.json",
    "pcap-evidence.transaction-evidence.v1": "transaction-evidence.v1.schema.json",
    "pcap-evidence.projection-manifest.v1": "projection-manifest.v1.schema.json",
    "pcap-evidence.committed-projection.v1": "committed-projection.v1.schema.json",
    "pcap-evidence.session-search.v1": "session-search.v1.schema.json",
    "pcap-evidence.locator-mapping.v1": "locator-mapping.v1.schema.json",
    "pcap-evidence.packet-retrieval-plan.v1": "packet-retrieval-plan.v1.schema.json",
    "pcap-evidence.session-export-manifest.v1": "session-export-manifest.v1.schema.json",
    "pcap-evidence.session-packets.v1": "session-packets.v1.schema.json",
    "pcap-evidence.session-parts.v1": "session-parts.v1.schema.json",
    "pcap-evidence.session-replay.v1": "session-replay.v1.schema.json",
    "pcap-evidence.capture-chain.v1": "capture-chain.v1.schema.json",
    "pcap-evidence.capture-chain.v2": "capture-chain.v2.schema.json",
    "pcap-evidence.capture-survey.v1": "capture-survey.v1.schema.json",
    "pcap-evidence.chain-cursor.v1": "chain-cursor.v1.schema.json",
    "pcap-evidence.chain-checkpoint.v1": "chain-checkpoint.v1.schema.json",
    "pcap-evidence.chain-receipt.v1": "chain-receipt.v1.schema.json",
    "pcap-evidence.member-index.v1": "member-index.v1.schema.json",
    "pcap-evidence.session-segment.v1": "session-segment.v1.schema.json",
    "pcap-evidence.session-closure.v1": "session-closure.v1.schema.json",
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
    "pcap-evidence.bgp.association.v5": "bgp.association.schema.json",
    "pcap-evidence.bgp.association.v6": "bgp.association.schema.json",
    "pcap-evidence.bgp.association.v7": "bgp.association.v7.schema.json",
    "pcap-evidence.bgp.captured-source-event.v6": "bgp.captured-source-event.v6.schema.json",
    "pcap-evidence.association-input.v4": "association-input.v4.schema.json",
    "pcap-evidence.association-input.v3": "association-input.v3.schema.json",
    "pcap-evidence.bgp.adj-rib-in-candidate.v1": "bgp.adj-rib-in-candidate.v1.schema.json",
    "pcap-evidence.bgp.bgp4mp-candidate.v2": "bgp.bgp4mp-candidate.v2.schema.json",
    "pcap-evidence.bgp.bmp-container.v2": "bgp.bmp-container.v2.schema.json",
    "pcap-evidence.bgp.bmp-event.v2": "bgp.bmp-event.v2.schema.json",
    "pcap-evidence.bgp.bmp-export.v2": "bgp.bmp-export.v2.schema.json",
    "pcap-evidence.bgp.bmp-import-receipt.v2": "bgp.bmp-import-receipt.v2.schema.json",
    "pcap-evidence.bgp.bmp-observation.v2": "bgp.bmp-observation.v2.schema.json",
    "pcap-evidence.bgp.bmp-replay.v2": "bgp.bmp-replay.v2.schema.json",
    "pcap-evidence.bgp.bmp-rib-export.v1": "bgp.bmp-rib-export.v1.schema.json",
    "pcap-evidence.bgp.bmp-source-store.v2": "bgp.bmp-source-store.v2.schema.json",
    "pcap-evidence.bgp.candidate-state.v2": "bgp.candidate-state.v2.schema.json",
    "pcap-evidence.bgp.captured-source-event.v5": "bgp.captured-source-event.v5.schema.json",
    "pcap-evidence.bgp.changes.v3": "bgp.changes.v3.schema.json",
    "pcap-evidence.bgp.evidence-manifest.v1": "bgp.evidence-manifest.v1.schema.json",
    "pcap-evidence.bgp.evidence-row.v3": "bgp.evidence-row.v3.schema.json",
    "pcap-evidence.bgp.export-header.v1": "bgp.export-header.v1.schema.json",
    "pcap-evidence.bgp.export-header.v4": "bgp.export-header.v4.schema.json",
    "pcap-evidence.bgp.import-context.v1": "bgp.import-context.v1.schema.json",
    "pcap-evidence.bgp.imported-attribute-occurrences.v2": (
        "bgp.imported-attribute-occurrences.v2.schema.json"
    ),
    "pcap-evidence.bgp.journal-replay.v2": "bgp.journal-replay.v2.schema.json",
    "pcap-evidence.bgp.mrt-import-receipt.v2": "bgp.mrt-import-receipt.v2.schema.json",
    "pcap-evidence.bgp.mrt-observation.v2": "bgp.mrt-observation.v2.schema.json",
    "pcap-evidence.bgp.mrt-record-summary.v1": "bgp.mrt-record-summary.v1.schema.json",
    "pcap-evidence.bgp.mrt-replay.v6": "bgp.mrt-replay.v6.schema.json",
    "pcap-evidence.bgp.mrt-session-event.v2": "bgp.mrt-session-event.v2.schema.json",
    "pcap-evidence.bgp.mrt-source-store.v1": "bgp.mrt-source-store.v1.schema.json",
    "pcap-evidence.bgp.mrt-stream-receipt.v3": "bgp.mrt-stream-receipt.v3.schema.json",
    "pcap-evidence.bgp.persisted-association.v3": "bgp.persisted-association.v3.schema.json",
    "pcap-evidence.bgp.persisted-policy-result.v5": "bgp.persisted-policy-result.v5.schema.json",
    "pcap-evidence.bgp.persisted-query.v3": "bgp.persisted-query.v3.schema.json",
    "pcap-evidence.bgp.pipeline-boundary.v2": "bgp.pipeline-boundary.v2.schema.json",
    "pcap-evidence.bgp.pipeline-receipt.v2": "bgp.pipeline-receipt.v2.schema.json",
    "pcap-evidence.bgp.policy-result.v2": "bgp.policy-result.v2.schema.json",
    "pcap-evidence.bgp.producer-context.v2": "bgp.producer-context.v2.schema.json",
    "pcap-evidence.bgp.route-evidence.v2": "bgp.route-evidence.v2.schema.json",
    "pcap-evidence.bgp.route-evidence.v3": "bgp.route-evidence.v3.schema.json",
    "pcap-evidence.bgp.semantic-route-identity.v2": "bgp.semantic-route-identity.v2.schema.json",
    "pcap-evidence.bgp.session-snapshot.v2": "bgp.session-snapshot.v2.schema.json",
    "pcap-evidence.bgp.session-summary.v2": "bgp.session-summary.v2.schema.json",
    "pcap-evidence.bgp.source-journal.v1": "bgp.source-journal.v1.schema.json",
    "pcap-evidence.bgp.source-sequence.v1": "bgp.source-sequence.v1.schema.json",
    "pcap-evidence.dnp3-file-reconciliation.v1": "dnp3-file-reconciliation.v1.schema.json",
    "pcap-evidence.interpretation.v1": "interpretation.v1.schema.json",
    "pcap-evidence.container-inspection.v1": "container-inspection.v1.schema.json",
    "pcap-evidence.bgp.bmp-candidate-query.v2": "bgp.bmp-candidate-query.v2.schema.json",
    "pcap-evidence.bgp.collector-candidate.v2": "bgp.collector-candidate.v2.schema.json",
    "pcap-evidence.bgp.evidence-manifest.v2": "bgp.evidence-manifest.v2.schema.json",
    "pcap-evidence.bgp.evidence-row.v4": "bgp.evidence-row.v4.schema.json",
    "pcap-evidence.bgp.evidence-row.v5": "bgp.evidence-row.v5.schema.json",
    "pcap-evidence.bgp.expectations.v3": "bgp.expectations.v3.schema.json",
    "pcap-evidence.bgp.imported-session-query.v5": "bgp.imported-session-query.v5.schema.json",
    "pcap-evidence.bgp.mrt-stream-event.v2": "bgp.mrt-stream-event.v2.schema.json",
    "pcap-evidence.bgp.persisted-association.v4": "bgp.persisted-association.v4.schema.json",
    "pcap-evidence.bgp.persisted-policy-result.v6": "bgp.persisted-policy-result.v6.schema.json",
    "pcap-evidence.bgp.persisted-query.v4": "bgp.persisted-query.v4.schema.json",
    "pcap-evidence.bgp.route-field-availability.v1": "bgp.route-field-availability.v1.schema.json",
    "pcap-evidence.bgp.session-query.v2": "bgp.session-query.v2.schema.json",
    "pcap-evidence.bgp.route-occurrence-reference.v3": "bgp.route-occurrence-reference.schema.json",
    "pcap-evidence.bgp.route-occurrence-reference.v4": "bgp.route-occurrence-reference.schema.json",
    "pcap-evidence.bgp.candidate-boundary.v1": "bgp.candidate-boundary.v1.schema.json",
    "pcap-evidence.bgp.replay-association.v2": "bgp.replay-association.v2.schema.json",
    "pcap-evidence.bgp.replay-feed.v2": "bgp.replay-feed.v2.schema.json",
    "pcap-evidence.bgp.replay-receipt.v2": "bgp.replay-receipt.v2.schema.json",
    "pcap-evidence.register-model.v1": "register-model.v1.schema.json",
    "pcap-evidence.ingest-receipt.v1": "ingest-receipt.v1.schema.json",
    "pcap-evidence.session-record.v1": "session-record.v1.schema.json",
    "pcap-evidence.unassigned-frame.v1": "unassigned-frame.v1.schema.json",
    "pcap-evidence.range-index.v1": "range-index.v1.schema.json",
}
# Outputs outside the golden cases -> the test that pins their samples.
SAMPLE_ONLY = {
    "live.v1.schema.json": "tools/tests/test_live.py",
    "live-preview.v1.schema.json": "tools/tests/test_live_preview_schema.py",
    "live-watch.v1.schema.json": "tools/tests/test_live_watch.py",
    "arkime-comparison.v1.schema.json": "tools/tests/test_compare_arkime.py",
    "evidence-export.v1.schema.json": "tools/tests/test_interop.py",
    "evidence-export.v2.schema.json": "tools/tests/test_interop.py",
    "evidence-link.v1.schema.json": "tools/tests/test_interop.py",
    "external-observation.v1.schema.json": "tools/tests/test_interop.py",
    "zeek-comparison.v1.schema.json": "tools/tests/test_zeek.py",
    "anomaly-run.v1.schema.json": "tools/tests/test_baseline.py",
    "anomaly-run.v2.schema.json": "tools/tests/test_baseline.py",
    "baseline-rules.v1.schema.json": "tools/tests/test_baseline.py",
    "correlation-profile.v1.schema.json": "tools/tests/test_sensors.py",
    "clock-model.v1.schema.json": "tools/tests/test_sensors.py",
    "sensor-correlation.v1.schema.json": "tools/tests/test_sensors.py",
    "investigation-answer.v1.schema.json": "tools/tests/test_question.py",
    "investigation-answer.v2.schema.json": "tools/tests/test_question.py",
    "migration-manifest.v1.schema.json": "tools/tests/test_portable_migration.py",
    "process-timeline.v1.schema.json": "tools/tests/test_timeline.py",
    "process-timeline.v2.schema.json": "tools/tests/test_damage_notes.py",
    "topology-export.v1.schema.json": "tools/tests/test_topology.py",
    "topology-export.v2.schema.json": "tools/tests/test_damage_notes.py",
    "annotation-excerpt.v1.schema.json": "tools/tests/test_topology.py",
    "asset-annotations.v1.schema.json": "tools/tests/test_topology.py",
    "history-opening.v1.schema.json": "tools/tests/test_topology_graph.py",
    "search-result.v4.schema.json": "tools/tests/test_quality.py",
    "quality-view.v1.schema.json": "tools/tests/test_quality.py",
    "search-result.v3.schema.json": "tools/tests/test_semantic_search.py",
    "transaction-row.v2.schema.json": "tools/tests/test_transaction_rows.py",
    "modbus-exchange.v2.schema.json": "tools/tests/test_transaction_rows.py",
    "point-row.v2.schema.json": "tools/tests/test_point_rows.py",
    "search-coverage.v1.schema.json": "tools/tests/test_transaction_predicate.py",
    "transaction-projection-manifest.v1.schema.json": "tools/tests/test_transaction_store.py",
    "analysis-manifest.v1.schema.json": "tools/tests/test_replay_jobs.py",
    "replay-job.v1.schema.json": "tools/tests/test_job_key.py",
    "analysis-diff.v1.schema.json": "tools/tests/test_replay_diff.py",
    "retention-release.v1.schema.json": "tools/tests/test_retention.py",
    "retention-pin.v1.schema.json": "tools/tests/test_retention.py",
    "case-manifest.v1.schema.json": "tools/tests/test_portable_cases.py",
    "workspace-manifest.v1.schema.json": "tools/tests/test_workspace.py",
    "object-identities.v1.schema.json": "tools/tests/test_object_identities.py",
    "investigation-snapshot.v1.schema.json": "tools/tests/test_investigation_snapshots.py",
    "capture-chain.v1.schema.json": "crates/index/src/chain/declaration/tests.rs",
    "capture-chain.v2.schema.json": "crates/index/src/chain/declaration/tests.rs",
    "bgp.candidate-boundary.v1.schema.json": "crates/product/tests/it/bgp_replay.rs",
    "bgp.replay-association.v2.schema.json": "crates/product/tests/it/bgp_replay.rs",
    "bgp.replay-feed.v2.schema.json": "crates/product/tests/it/bgp_replay.rs",
    "bgp.replay-receipt.v2.schema.json": "crates/product/tests/it/bgp_replay.rs",
    "register-model.v1.schema.json": "crates/protocols/tests/it/modbus_register_map.rs",
}
# decoder_version -> schema file, for objects without a schema member.
BY_DECODER = {
    "product-framing/2": "product-framing.v2.schema.json",
    "product-framing/3": "product-framing.v3.schema.json",
}
# Files no golden case produces; tools/tests validates them against vectors.
VECTOR_ONLY = {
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


ID = re.compile(r"pcap-evidence\.[a-z0-9.-]+\.v[0-9]+")


def named_ids(value):
    """Every string a schema pins with `const` or `enum`."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "const" and isinstance(item, str):
                yield item
            elif key == "enum" and isinstance(item, list):
                yield from (name for name in item if isinstance(name, str))
            else:
                yield from named_ids(item)
    elif isinstance(value, list):
        for item in value:
            yield from named_ids(item)


def own_ids(file: str, schema: dict) -> set[str]:
    """The ids a schema file is for: those BY_ID sends to it (a file may hold
    several, as alternatives); otherwise the id it declares."""
    own = {sid for sid, name in BY_ID.items() if name == file}
    if not own:
        own = set(named_ids(schema.get("properties", {}).get("schema", {})))
    if not own and ID.fullmatch(schema.get("$id", "").removeprefix("urn:")):
        own = {schema["$id"].removeprefix("urn:")}
    return own


def declares(node: object) -> set[str]:
    """The ids a (sub)schema's `schema` member names; none for a boolean or
    member-less schema."""
    properties = node.get("properties") if isinstance(node, dict) else None
    schema = properties.get("schema") if isinstance(properties, dict) else None
    return set(named_ids(schema)) if schema is not None else set()


def nested_ids(schemas: dict) -> dict[str, list[str]]:
    """Document id -> the ids its schema file names for nested objects. A file
    whose root alternatives each declare their own id is read per alternative,
    with the file's shared parts counted for every one."""
    carried: dict[str, list[str]] = {}
    for file, schema in schemas.items():
        own = own_ids(file, schema)
        branches = schema.get("oneOf") or schema.get("anyOf") or []
        declared = [declares(branch) & own for branch in branches]
        if branches and all(declared):
            shared = {key: value for key, value in schema.items() if key not in ("oneOf", "anyOf")}
            common = {name for name in named_ids(shared) if ID.fullmatch(name)}
            per_id: dict[str, set[str]] = {}
            for branch, ids in zip(branches, declared, strict=True):
                inside = {name for name in named_ids(branch) if ID.fullmatch(name)}
                for name in ids:
                    per_id.setdefault(name, set()).update((inside | common) - own)
            carried.update((name, sorted(nested)) for name, nested in per_id.items())
            continue
        # `allOf` conditionals on the document's own id: the `then` part
        # belongs to the ids the `if` names, the `else` part to the others.
        # Everything else in a conditional's `allOf` entry, `if` included,
        # is shared by every id.
        conditionals = [
            (item, own & declares(item["if"]))
            for item in schema.get("allOf", [])
            if isinstance(item, dict) and own & declares(item.get("if"))
        ]
        if conditionals:
            shared = dict(schema)
            shared["allOf"] = [
                {key: value for key, value in item.items() if key not in ("then", "else")}
                if any(item is conditional for conditional, _ in conditionals)
                else item
                for item in schema["allOf"]
            ]
            common = {name for name in named_ids(shared) if ID.fullmatch(name)}
            per_id = {name: set(common) for name in own}
            for item, named in conditionals:
                for part, ids in (("then", named), ("else", own - named)):
                    inside = {name for name in named_ids(item.get(part, {})) if ID.fullmatch(name)}
                    for name in ids:
                        per_id[name] |= inside
            carried.update((name, sorted(nested - own)) for name, nested in per_id.items())
            continue
        nested = sorted({name for name in named_ids(schema) if ID.fullmatch(name)} - own)
        for name in own:
            carried[name] = nested
    return dict(sorted(carried.items()))


def check_nested(schemas: dict, record: bool) -> list[str]:
    current = nested_ids(schemas)
    recorded = json.loads(NESTED.read_text()) if NESTED.exists() else {}
    changed = [
        f"{name} now carries {current[name]}, recorded {recorded[name]}: bump {name}"
        for name in current
        if name in recorded and current[name] != recorded[name]
    ]
    if record and not changed:
        NESTED.write_text(json.dumps(current, indent=2) + "\n")
        return []
    stale = sorted(set(current) ^ set(recorded))
    if stale:
        changed.append(f"nested-ids.json is out of date for {stale}; run --record-nested")
    return changed


def main() -> int:
    record = "--record-nested" in sys.argv[1:]
    files = sorted(path.name for path in SCHEMAS.glob("*.schema.json"))
    schemas = {name: json.loads((SCHEMAS / name).read_text()) for name in files}
    validators = {name: Validator(schema) for name, schema in schemas.items()}
    for name in [*BY_ID.values(), *BY_DECODER.values(), *VECTOR_ONLY, *SAMPLE_ONLY]:
        if name not in validators:
            print(f"schemas: missing file docs/schemas/{name}", file=sys.stderr)
            return 1
    unlisted = set(files) - set(BY_ID.values()) - set(BY_DECODER.values()) - set(VECTOR_ONLY)
    if unlisted:
        print(f"schemas: files with no id or reason: {sorted(unlisted)}", file=sys.stderr)
        return 1

    nested = check_nested(schemas, record)
    if nested:
        for failure in nested:
            print(f"schemas: {failure}", file=sys.stderr)
        return 1
    if record:
        print(f"schemas: recorded {NESTED.relative_to(ROOT)}")
        return 0

    golden.INLINE_LIMIT = 1 << 62
    cases = golden.collect()
    counts: collections.Counter[str] = collections.Counter()
    without_file: collections.Counter[str] = collections.Counter()
    failures: list[str] = []

    samples: collections.Counter[str] = collections.Counter()

    def check(name: str, instance, schema, where: str, tally=counts) -> None:
        validator = validators[name]
        errors = (
            validator.errors(instance)
            if schema is None
            else list(validator.iter_errors(instance, schema, "$"))[: validator.max_errors]
        )
        tally[name] += 1
        if errors and len(failures) < 50:
            failures.append(f"{where}: {name}: " + "; ".join(errors[:3]))

    # Instances per id, so a file holding several ids needs each of them.
    by_id: collections.Counter[str] = collections.Counter()
    by_id_samples: collections.Counter[str] = collections.Counter()

    def visit(document, where: str, tally=counts) -> None:
        for value in objects(document):
            sid = value.get("schema")
            if isinstance(sid, str) and sid.startswith("pcap-evidence."):
                if sid in BY_ID:
                    check(BY_ID[sid], value, None, where, tally)
                    (by_id_samples if tally is samples else by_id)[sid] += 1
                else:
                    without_file[sid] += 1
            decoder = value.get("decoder_version")
            if isinstance(decoder, str) and decoder in BY_DECODER:
                check(BY_DECODER[decoder], value, None, where, tally)
            event = value.get("event")
            # An object around an event is checked against the event schema's
            # `$defs/line` where it has one. Without one, the wrapper must carry
            # its own id (a BGP evidence row), which validated it above.
            event_sid = event.get("schema") if isinstance(event, dict) else None
            if isinstance(event_sid, str) and event_sid in BY_ID:
                name = BY_ID[event_sid]
                line = validators[name].root.get("$defs", {}).get("line")
                if line is not None:
                    check(name, value, line, f"{where} (line)", tally)
                elif sid is None:
                    failures.append(f"{where}: {name} has no $defs/line for its lines")

    for case_name, case in cases.items():
        for field, text in outputs(case):
            values, broken = documents(text)
            if broken is not None:
                failures.append(
                    f"{case_name} {field}: line {broken} is not JSON in an NDJSON output"
                )
            for document in values:
                visit(document, f"{case_name} {field}")
    # The samples that unit tests pin are checked too; they count only for SAMPLE_ONLY.
    pinned = (path for root in SAMPLES for path in sorted(root.rglob("*")))
    for path in (path for path in pinned if path.suffix in (".json", ".ndjson")):
        values, broken = documents(path.read_text())
        if broken is not None:
            failures.append(f"{path}: line {broken} is not JSON")
        for document in values:
            visit(document, str(path.relative_to(ROOT)), samples)

    for sid, name in BY_ID.items():
        if name in VECTOR_ONLY:
            continue
        if name in SAMPLE_ONLY:
            if not by_id_samples[sid]:
                failures.append(f"no pinned sample carries {sid} ({name})")
        elif not by_id[sid]:
            failures.append(f"no golden output carries {sid} ({name})")
    for name in BY_DECODER.values():
        if not counts[name]:
            failures.append(f"no golden output validates against {name}")
    for failure in failures:
        print(f"schemas: {failure}", file=sys.stderr)
    for name in files:
        if name in SAMPLE_ONLY:
            print(f"schemas: {name}: {samples[name]} pinned instances ({SAMPLE_ONLY[name]})")
            continue
        note = f" (vectors: {VECTOR_ONLY[name]})" if name in VECTOR_ONLY else ""
        print(f"schemas: {name}: {counts[name]} instances{note}")
    if without_file:
        listed = ", ".join(f"{sid} ({n})" for sid, n in sorted(without_file.items()))
        print(f"schemas: ids without a schema file: {listed}")
    total = sum(counts.values())
    print(
        f"schemas: {total} instances, {sum(samples.values())} in pinned samples, "
        f"{len(failures)} failures"
    )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
