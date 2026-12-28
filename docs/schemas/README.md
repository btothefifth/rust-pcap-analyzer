# Output schemas

One JSON Schema (draft 2020-12) file per kept output schema id. Each file
describes the object that carries the id in its `schema` member; for the
NDJSON outputs (`event.v2`, `history-app.v2`, `container-inspection.v1`), `$defs/line` describes the line
around the event (`event`, `previous_sha256`, `event_sha256`).

| File | Ids | Producer |
| --- | --- | --- |
| `analysis.v2.schema.json` | `pcap-evidence.analysis.v2` | `pcap-evidence analyze` |
| `inspect.v2.schema.json` | `pcap-evidence.inspect.v2` | `pcap-evidence inspect` |
| `packet.v2.schema.json` | `pcap-evidence.packet.v2` | `pcap-evidence packet` |
| `index-verification.v2.schema.json` | `pcap-evidence.index-verification.v2` | `pcap-evidence verify-index` |
| `event.v2.schema.json` | `pcap-evidence.event.v2` | `pcap-stream`, `pcap-product`, `pcap-depth` events |
| `semantic-subset.v2.schema.json` | `pcap-evidence.semantic-subset.v2` | protocol reports nested in the above |
| `modbus-alternatives.v2.schema.json` | `pcap-evidence.modbus-alternatives.v2` | Modbus role alternatives nested in the above |
| `depth.v2.schema.json` | `pcap-evidence.depth.v2` | depth reports in `depth_*` extensions and `history-app` events |
| `depth-run.v1.schema.json` | `pcap-evidence.depth-run.v1` | `pcap-depth analyze` workspace `receipt.json` |
| `history-app.v2.schema.json` | `pcap-evidence.history-app.v2` | `pcap-evidence-history-app` |
| `history-summary.v2.schema.json` | `pcap-evidence.history-summary.v2` | `pcap-history build`, `recover`, `verify` |
| `history-generations.v2.schema.json` | `pcap-evidence.history-generations.v2` | `pcap-history generations` |
| `history-range.v2.schema.json` | `pcap-evidence.history-range.v2` | `pcap-history range` |
| `ingest-receipt.v1.schema.json` | `pcap-evidence.ingest-receipt.v1` | `pcap-index build` receipt |
| `session-record.v1.schema.json` | `pcap-evidence.session-record.v1` | `pcap-index build` `sessions.ndjson` lines |
| `unassigned-frame.v1.schema.json` | `pcap-evidence.unassigned-frame.v1` | `pcap-index build` `unassigned-frames.ndjson` lines |
| `range-index.v1.schema.json` | `pcap-evidence.range-index.v1` | `pcap-index inspect` |
| `capture-survey.v1.schema.json` | `pcap-evidence.capture-survey.v1` | `pcap-index survey` |
| `capture-survey.v2.schema.json` | `pcap-evidence.capture-survey.v2` | `pcap-index survey` of a recorder that says when it ran |
| `live.v1.schema.json` | `pcap-evidence.live.v1` | `pcap-product live` capture and event receipt |
| `live-preview.v1.schema.json` | `pcap-evidence.live-preview.v1` | `pcap-product preview` provisional NDJSON lines |
| `live-watch.v1.schema.json` | `pcap-evidence.live-watch.v1` | `python3 -m tools.product.live watch` NDJSON summaries and verification marker |
| `product-framing.v3.schema.json` | `decoder_version` `product-framing/3` | [Structured protocol fields](../product/SERVICE_FIELDS.md) |
| `product-framing.v2.schema.json` | `decoder_version` `product-framing/2` (no `schema` member) | product framing in `network.observed` data |
| `bgp.association.schema.json` | `pcap-evidence.bgp.association.v5`, `.v6` | BGP association reports (v5: no route-evidence internal input; v6: route evidence on both sides) |
| `bgp.association.v7.schema.json` | `pcap-evidence.bgp.association.v7` | BGP association evidence reports |
| `bgp.captured-source-event.v6.schema.json` | `pcap-evidence.bgp.captured-source-event.v6` | captured BGP source events with decoded continuity |
| `bgp.route-occurrence-reference.schema.json` | `pcap-evidence.bgp.route-occurrence-reference.v3`, `.v4` | BGP route occurrence references |
| `association-input.v4.schema.json` | `pcap-evidence.association-input.v4` | Association input |
| `association-input.v3.schema.json` | `pcap-evidence.association-input.v3` | Association input |
| `bgp.adj-rib-in-candidate.v1.schema.json` | `pcap-evidence.bgp.adj-rib-in-candidate.v1` | BGP Adj-RIB-In candidate |
| `bgp.bgp4mp-candidate.v2.schema.json` | `pcap-evidence.bgp.bgp4mp-candidate.v2` | BGP BGP4MP candidate |
| `bgp.bmp-candidate-query.v2.schema.json` | `pcap-evidence.bgp.bmp-candidate-query.v2` | BGP BMP candidate query (`bgp query --session` on a BMP store) |
| `bgp.bmp-container.v2.schema.json` | `pcap-evidence.bgp.bmp-container.v2` | BGP BMP container |
| `bgp.bmp-event.v2.schema.json` | `pcap-evidence.bgp.bmp-event.v2` | BGP BMP event |
| `bgp.bmp-export.v2.schema.json` | `pcap-evidence.bgp.bmp-export.v2` | BGP BMP export |
| `bgp.bmp-import-receipt.v2.schema.json` | `pcap-evidence.bgp.bmp-import-receipt.v2` | BGP BMP import receipt |
| `bgp.bmp-observation.v2.schema.json` | `pcap-evidence.bgp.bmp-observation.v2` | BGP BMP observation |
| `bgp.bmp-replay.v2.schema.json` | `pcap-evidence.bgp.bmp-replay.v2` | BGP BMP replay |
| `bgp.bmp-rib-export.v1.schema.json` | `pcap-evidence.bgp.bmp-rib-export.v1` | BGP BMP RIB export |
| `bgp.bmp-source-store.v2.schema.json` | `pcap-evidence.bgp.bmp-source-store.v2` | BGP BMP source store |
| `bgp.candidate-state.v2.schema.json` | `pcap-evidence.bgp.candidate-state.v2` | BGP candidate state |
| `bgp.captured-source-event.v5.schema.json` | `pcap-evidence.bgp.captured-source-event.v5` | BGP captured source event |
| `bgp.changes.v3.schema.json` | `pcap-evidence.bgp.changes.v3` | BGP changes |
| `bgp.collector-candidate.v2.schema.json` | `pcap-evidence.bgp.collector-candidate.v2` | BGP collector candidate (MRT RIB entries) |
| `bgp.evidence-manifest.v1.schema.json` | `pcap-evidence.bgp.evidence-manifest.v1` | BGP evidence manifest |
| `bgp.evidence-manifest.v2.schema.json` | `pcap-evidence.bgp.evidence-manifest.v2` | BGP evidence manifest (`--comparison-fields per-field-v2`) |
| `bgp.evidence-row.v3.schema.json` | `pcap-evidence.bgp.evidence-row.v3` | BGP evidence row (`--evidence-format legacy-v2`, `--comparison-fields legacy-v1`) |
| `bgp.evidence-row.v4.schema.json` | `pcap-evidence.bgp.evidence-row.v4` | BGP evidence row (`--evidence-format legacy-v2`, `--comparison-fields per-field-v2`) |
| `bgp.evidence-row.v5.schema.json` | `pcap-evidence.bgp.evidence-row.v5` | BGP evidence row (`--evidence-format shared-v3`, the default) |
| `bgp.expectations.v3.schema.json` | `pcap-evidence.bgp.expectations.v3` | BGP expectations |
| `bgp.export-header.v1.schema.json` | `pcap-evidence.bgp.export-header.v1` | BGP export header |
| `bgp.export-header.v4.schema.json` | `pcap-evidence.bgp.export-header.v4` | BGP export header |
| `bgp.import-context.v1.schema.json` | `pcap-evidence.bgp.import-context.v1` | BGP import context |
| `bgp.imported-attribute-occurrences.v2.schema.json` | `pcap-evidence.bgp.imported-attribute-occurrences.v2` | BGP imported attribute occurrences |
| `bgp.imported-session-query.v5.schema.json` | `pcap-evidence.bgp.imported-session-query.v5` | BGP imported session query (`bgp query --session` on an MRT store) |
| `bgp.journal-replay.v2.schema.json` | `pcap-evidence.bgp.journal-replay.v2` | BGP journal replay |
| `bgp.mrt-import-receipt.v2.schema.json` | `pcap-evidence.bgp.mrt-import-receipt.v2` | BGP MRT import receipt |
| `bgp.mrt-observation.v2.schema.json` | `pcap-evidence.bgp.mrt-observation.v2` | BGP MRT observation |
| `bgp.mrt-record-summary.v1.schema.json` | `pcap-evidence.bgp.mrt-record-summary.v1` | BGP MRT record summary |
| `bgp.mrt-replay.v6.schema.json` | `pcap-evidence.bgp.mrt-replay.v6` | BGP MRT replay |
| `bgp.mrt-session-event.v2.schema.json` | `pcap-evidence.bgp.mrt-session-event.v2` | BGP MRT session event |
| `bgp.mrt-source-store.v1.schema.json` | `pcap-evidence.bgp.mrt-source-store.v1` | BGP MRT source store |
| `bgp.mrt-stream-event.v2.schema.json` | `pcap-evidence.bgp.mrt-stream-event.v2` | BGP MRT stream event |
| `bgp.mrt-stream-receipt.v3.schema.json` | `pcap-evidence.bgp.mrt-stream-receipt.v3` | BGP MRT stream receipt |
| `bgp.persisted-association.v3.schema.json` | `pcap-evidence.bgp.persisted-association.v3` | BGP persisted association |
| `bgp.persisted-association.v4.schema.json` | `pcap-evidence.bgp.persisted-association.v4` | BGP persisted association (`--evidence full`) |
| `bgp.persisted-policy-result.v5.schema.json` | `pcap-evidence.bgp.persisted-policy-result.v5` | BGP persisted policy result |
| `bgp.persisted-policy-result.v6.schema.json` | `pcap-evidence.bgp.persisted-policy-result.v6` | BGP persisted policy result (`--evidence full`) |
| `bgp.persisted-query.v3.schema.json` | `pcap-evidence.bgp.persisted-query.v3` | BGP persisted query |
| `bgp.persisted-query.v4.schema.json` | `pcap-evidence.bgp.persisted-query.v4` | BGP persisted query (`--evidence full`) |
| `bgp.pipeline-boundary.v2.schema.json` | `pcap-evidence.bgp.pipeline-boundary.v2` | BGP continuity boundary in `pcap-depth analyze` event data (`depth_bgp_boundary`); written from the writer and validated against a pinned sample |
| `bgp.pipeline-receipt.v2.schema.json` | `pcap-evidence.bgp.pipeline-receipt.v2` | BGP pipeline receipt |
| `bgp.policy-result.v2.schema.json` | `pcap-evidence.bgp.policy-result.v2` | BGP policy result |
| `bgp.producer-context.v2.schema.json` | `pcap-evidence.bgp.producer-context.v2` | BGP producer context |
| `bgp.route-evidence.v2.schema.json` | `pcap-evidence.bgp.route-evidence.v2` | BGP route evidence |
| `bgp.route-evidence.v3.schema.json` | `pcap-evidence.bgp.route-evidence.v3` | BGP route evidence with attributes shared across an UPDATE's routes |
| `bgp.route-field-availability.v1.schema.json` | `pcap-evidence.bgp.route-field-availability.v1` | BGP route field availability |
| `bgp.semantic-route-identity.v2.schema.json` | `pcap-evidence.bgp.semantic-route-identity.v2` | BGP semantic route identity |
| `bgp.session-query.v2.schema.json` | `pcap-evidence.bgp.session-query.v2` | BGP session query (`bgp query --session` on a capture store) |
| `bgp.session-snapshot.v2.schema.json` | `pcap-evidence.bgp.session-snapshot.v2` | BGP session snapshot |
| `bgp.session-summary.v2.schema.json` | `pcap-evidence.bgp.session-summary.v2` | BGP session summary |
| `bgp.source-journal.v1.schema.json` | `pcap-evidence.bgp.source-journal.v1` | BGP source journal |
| `bgp.source-sequence.v1.schema.json` | `pcap-evidence.bgp.source-sequence.v1` | BGP source sequence |
| `bgp.candidate-boundary.v1.schema.json` | `pcap-evidence.bgp.candidate-boundary.v1` | BGP caller-asserted boundary (`Observation::reset`); library only, pinned sample |
| `bgp.replay-association.v2.schema.json` | `pcap-evidence.bgp.replay-association.v2` | BGP replay association receipt (`analysis::replay`); library only, pinned sample |
| `bgp.replay-feed.v2.schema.json` | `pcap-evidence.bgp.replay-feed.v2` | BGP replay feed page (`analysis::replay`); library only, pinned sample |
| `bgp.replay-receipt.v2.schema.json` | `pcap-evidence.bgp.replay-receipt.v2` | BGP replay receipt (`analysis::replay`); library only, pinned sample |
| `register-model.v1.schema.json` | `pcap-evidence.register-model.v1` | Modbus register map supplied in code; library only, pinned sample |
| `dnp3-file-reconciliation.v1.schema.json` | `pcap-evidence.dnp3-file-reconciliation.v1` | DNP3 file reconciliation |
| `interpretation.v1.schema.json` | `pcap-evidence.interpretation.v1` | `tools.product.comparison` research documents |
| `container-inspection.v1.schema.json` | `pcap-evidence.container-inspection.v1` | `tools/desktop/worker.py` container-only mode (Python, not the Rust analyzer; hash domain `pcap-evidence/container-inspection/v1`) |

## Live preview

Each [preview](../product/LIVE_CAPTURE.md#inspect-a-quiet-session) line
requires `provisional: true`. For `preview.event`, the schema gate checks
`data` against the root of [event.v2](event.v2.schema.json). The preview
excludes `capture.complete` and `capture.aborted` and omits the hash chain.
`preview.end` gives the prefix length, SHA-256, packet count, number of
preceding events and interface statistics. It closes only that reading.
Discard the preview if the process fails or the end line is missing.

## Live watch

Each [watch](../product/LIVE_CAPTURE.md#watch-events-in-another-terminal)
line carries its own schema id. A `watch.event` summarizes one event by
sequence and event hash. It remains provisional even for `capture.complete`.
Unknown protocol names become null. Only `packet.observed` can supply a
timestamp. A `watch.verified` marker identifies the checked local source
and event log. Its `events_sha256` covers the original log bytes including
line endings. Require that marker and a successful exit before relying on
the local byte checks. The verified marker also carries the checked interface
statistics from the receipt, preserving nulls for absent counters. These checks establish neither producer authenticity
nor lossless capture.

To refresh the [sample](../../tools/tests/fixtures/schema_samples/live-watch.v1.ndjson)
from the synthetic test recording, run these commands from the repository
root. They use only Python and local files.

```sh
python3 -B - <<'PY'
from tools.tests.test_live_watch import LiveWatch, SAMPLE

case = LiveWatch()
try:
    case.setUp()
    case.commit()
    case.follow()
    SAMPLE.write_bytes(case.output.getvalue())
finally:
    case.doCleanups()
PY
python3 -B -m unittest tools.tests.test_live_watch.LiveWatch.test_watch_schema
```

## Encoding rules the v2 schemas enforce

- A value whose Rust type is 32 bits wide or narrower is a JSON number. The
  hand-written schemas check that type's range (`u8`, `u16`, `u32` defs); the
  files derived from outputs check most narrow values only against the `u32`
  range. A 64-bit or wider value (`u64`, `i64`,
  `usize`, `i128`) is a decimal string matching `^-?[0-9]+$` (`dec`).
- One packet reference `{frame, record_offset}`, one span
  `{frame, record_offset, packet_start, start, end}`, one evidence object and one
  timestamp `{unix_ns, raw: {ticks, resolution_code, offset_seconds}}`.
- Errors are `{code, field}`: `code` is from the core error-code table.
- Closed shapes have `additionalProperties: false`. Event data may also carry sink
  extensions named `depth_*` or `product_*`. Data that a decoder or plugin carries
  as given (protocol messages, network observations, protocol issues, depth field
  values) is open, but its integers must still fit 32 bits (`data` def).
- Claim keys are present and `false` (`const: false`).

## The BGP, association-input and DNP3 file reconciliation files

These 54 files were derived from output, not written member by member. The
inputs were every golden instance plus every document the CLI binaries wrote
under the workspace tests. The golden cases include the full evidence profile
(`--evidence full` on query, policy and associate), session queries,
expectations, per-field chronology rows and a TABLE_DUMP_V2 RIB source, so every
id a command-line tool writes is validated. Two small synthetic captures,
pinned to their builders in `pcap_depth_cli.rs`, reach the two ids no other
input produces: `bgp_header_gap.pcap` (a BGP continuity boundary,
`bgp.pipeline-boundary.v2`) and `bgp_continuity_gap.pcap` (a decoded continuity
gap, `bgp.captured-source-event.v6`). Library-test outputs were added only where their
writer confirmed the variant, such as a BMP Peer Down detail, a route without
`semantic_identity` from a non-captured source, or a member rendered through
`optional()`. Members no output showed were filled in from their writers
(`mp_reach` prefixes, path ids, capability layouts, the unsupported-RIB
evidence rows).

Each object is closed. A member is required when every observed instance
carries it, so the variants of one id share one object whose variant-only
members are usually optional. Three schemas distinguish alternatives.
`semantic-route-identity.v2` separates a route identity from an opaque MRT
entry. `bgp.pipeline-receipt.v2` checks the fields for each disposition.
`dnp3-file-reconciliation.v1` distinguishes diagnostics from transfers and
requires the evidence for coverage and conflicts. `decoded` values are open data (`data` def).

An object that carries its own `schema` id is checked here only by that id; the
gate validates it against its own file. The enclosing file names, by `const` or
`enum`, which nested ids it carries. A document id never changes what it
carries. When a nested id changes, every id that encloses it is bumped too, up
to the outermost document. [`nested-ids.json`](nested-ids.json) records the
nested ids of every document id. The gate fails when a schema file's nested ids
differ from that record. `python3 -m scripts.check_schemas --record-nested`
adds new ids and drops retired ones, but never changes a recorded entry. Open
data and the `depth_*`/`product_*` event extensions are outside this rule: the
enclosing schema does not define them, so an object there (such as the BGP
pipeline receipt in a `pcap-depth` event's `depth_bgp_pipeline`) is read only
by its own id.

## Validation

`python3 -m scripts.check_schemas` (the `schemas` gate of `scripts/check.py`,
quick and full tiers) runs every golden case as `scripts/golden.py` does, keeping
outputs whole, and validates every object whose id has a file here with
`tools/schemas.py`. This standard-library validator accepts only the keywords
these files use. It also validates the samples pinned under
`crates/*/tests/fixtures/schema_samples` and `tools/tests/fixtures/schema_samples`.
Each id needs at least one golden instance, with two exceptions.
Files in `SAMPLE_ONLY`, including the live receipt, preview and watch lines,
require pinned samples. The two Python-tool files (`VECTOR_ONLY`) are
validated by `tools/tests` against vectors. The gate lists ids without
a schema file and continues.

The `bgp/associate/mrt-no-routes` golden exercises the v5 flow report with a
second store containing session events but no route update.

The files describe what this tool writes. A route-evidence document a caller
hands the library is held to the same files by its reader:
`crates/bgp/src/rib/candidate_state/shape.rs` is the typed shape of
`bgp.route-evidence.v2` and of the documents it nests, a test holds it to these
files, and the reader refuses any member or value outside it and retains the
document rebuilt from the checked values. Where the crate has a closed
vocabulary for a member a file types only as a string, the reader also
requires one of its spellings.

Structural validation does not check source identity, hash chains, cross-field
ranges, raw packet bytes, ordered state transitions, provenance, semantic replay
or producer authenticity. The producers and verifiers enforce those.
