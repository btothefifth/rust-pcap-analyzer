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
| `history-summary.v2.schema.json` | `pcap-evidence.history-summary.v2` | `pcap-evidence-history build`, `recover`, `verify` |
| `history-generations.v2.schema.json` | `pcap-evidence.history-generations.v2` | `pcap-evidence-history generations` |
| `history-range.v2.schema.json` | `pcap-evidence.history-range.v2` | `pcap-evidence-history range` |
| `product-framing.v2.schema.json` | `decoder_version` `product-framing/2` (no `schema` member) | product framing in `network.observed` data |
| `bgp.association.schema.json` | `pcap-evidence.bgp.association.v1`, `.v2` | BGP association reports |
| `bgp.association.v3.schema.json` | `pcap-evidence.bgp.association.v3` | BGP association evidence reports |
| `bgp.captured-source-event.v4.schema.json` | `pcap-evidence.bgp.captured-source-event.v4` | captured BGP source events with decoded continuity |
| `bgp.route-occurrence-reference.schema.json` | `pcap-evidence.bgp.route-occurrence-reference.v3`, `.v4` | BGP route occurrence references |
| `interpretation.v1.schema.json` | `pcap-evidence.interpretation.v1` | `tools.product.comparison` research documents |
| `container-inspection.v1.schema.json` | `pcap-evidence.container-inspection.v1` | `tools/desktop/worker.py` container-only mode (Python, not the Rust analyzer; hash domain `pcap-evidence/container-inspection/v1`) |

## Encoding rules the v2 schemas enforce

- A value whose Rust type is 32 bits wide or narrower is a JSON number with that
  type's range (`u8`, `u16`, `u32` defs). A 64-bit or wider value (`u64`, `i64`,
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

## Validation

`python3 -m scripts.check_schemas` (the `schemas` gate of `scripts/check.py`,
quick and full tiers) runs every golden case as `scripts/golden.py` does, keeping
outputs whole, and validates every object whose id has a file here with
`tools/schemas.py`, a standard-library validator for exactly the keywords these
files use; any other keyword is refused. Every file must validate at least one
golden output, except those no golden case produces, which `tools/tests` validates
against pinned samples or vectors (listed in the gate as `VECTOR_ONLY`). Ids in
the outputs without a file here are listed by the gate, not failed: the BGP
replay, import and query outputs have no schema file yet.

Structural validation does not check source identity, hash chains, cross-field
ranges, raw packet bytes, ordered state transitions, provenance, semantic replay
or producer authenticity. The producers and verifiers enforce those.
