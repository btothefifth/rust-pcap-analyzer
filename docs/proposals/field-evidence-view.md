# Proposal: evidence-backed transaction view, from a decoded field to its bytes

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into [GUI](../product/GUI.md) and the semantics docs, and this file is deleted.

## What exists today

Much of the evidence is already produced; what is missing is selecting it per
field and stating per field what weakens it.

- **Field evidence.** Semantic-subset fields carry a typed value, a half-open
  input range, the exact contributing packet offsets and the SHA-256 of their
  source bytes ([semantics contract](../semantics/CONTRACT.md)). Depth reports
  carry message-relative field ranges over the exact `EvidenceBytes` the decoder
  used, plus status notes ([depth contract](../product/DEPTH_CONTRACT.md)).
- **Range to source.** `EvidenceBytes::slice(range)` returns the source spans
  (packet, packet offset, length) behind any byte range of a reassembled unit
  (`crates/core/src/provenance.rs`). A field that spans two TCP segments already
  maps to two spans.
- **Transport uncertainty is emitted, but not per field.** The stream emits
  `stream.gap` and conflict events, transaction candidates, and per-message
  statuses (`observed`, `candidate`, `ambiguous`, `incomplete`, `unsupported`,
  `rejected`). The history engine keeps conflicting byte alternatives without
  choosing one. Nothing joins these observations to the individual field whose
  bytes they touch.
- **The workbench inspector** opens an event and shows its contributing frames,
  selected spans, hashes and up to 256 bytes of one packet's hex, marking the
  selected bytes. Its reverse pivot finds events whose spans intersect. It works
  per event and one packet at a time ([GUI](../product/GUI.md)).

## Four layers, kept apart

A bundle separates what was seen from what was inferred from it:

| Layer | What it holds | Where uncertainty shows |
|---|---|---|
| 1. Observed bytes | each byte range of a direction's stream, with every packet that witnessed it | `observed` (one or more identical witnesses), `conflicting` (witnesses differ; every alternative listed), `missing` (a sequence gap), `truncated` (captured length below original) |
| 2. Decoded values | typed fields from a decoder that framed the unit, each referring to layer-1 ranges | a typed field exists only when every byte it covers is `observed`; otherwise the unit is an **undecoded region** with its reason and layer-1 references, and no typed fields |
| 3. Transaction pairing | request and response associations, with the correlation basis | `paired`, `unpaired` or `ambiguous`, with reasons; values that depend on the pairing (a read response's register addresses) inherit this status |
| 4. Interpretations | engineering values from a register map | map identity, version and selection reason; none when the map or the address is not established |

Two consequences matter:

- **An identical retransmission supports a field.** A second witness with the
  same bytes is listed as a duplicate. The field stays `observed`.
- **Missing or conflicting bytes can remove the field entirely.** The decoders
  do not decode a unit from partial or conflicting bytes
  ([ADR 0001](../adr/0001-evidence-policy.md) decision 6). The bundle then shows
  layer 1 with the gap or conflict and an undecoded region in layer 2. There is
  no "incomplete field" to point at.

No status is upgraded by a later layer, and there is no confidence number
(decision 8). Each weakened status keeps its own reason, from the observation
or pairing that produced it: `missing` names the sequence gap, `conflicting`
the witnesses that differ, `truncated` the record whose captured length is
below its original length, `unpaired` the side with no counterpart, and
`ambiguous` the candidates. A conflict or an ambiguous pairing can arise inside
one input with no coverage boundary in it. A status cites a #8 coverage
boundary (`reconstruction-limiting` or `pairing-limiting`) only when one
actually constrained the result: for example, a request left `unpaired`
because a `chain_gap` ended its pairing context. The conflict in
`dnp3_split_conflict.pcap` below cites none.

## Evidence references

One reusable reference type (`evidence-ref.v1`), in one of two forms:

- **span**: object identity with version (or a local source), source SHA-256,
  frame, record offset, record length, record hash (the SHA-256 of the whole
  record, container framing included, as #6's range index holds it), data
  offset, a byte range within the packet data, and the SHA-256 of those bytes;
- **derived**: the kind (field, undecoded region, pairing, interpretation) and
  **every input that can change its output**:
  - the producer: component name, version, and the digest of its profile (the
    configuration that affects output);
  - the digests of its input references, in a fixed order;
  - any external model it applied: the register map's identifier, version and
    SHA-256, and the scope and time rule that selected it;
  - any parameter of the derivation itself: the pairing's correlation key and
    basis, the selection time used;
  - the digest of its output value.

**Canonical form.** A reference's digest is SHA-256 over a domain-separated
binary encoding (`core::sealed` framing with the `core::codec` primitives): a
version byte, then each member in a fixed order, as `core::codec` writes it:
integers little-endian at their fixed width, and byte strings and UTF-8 text as
a `u32` length followed by the bytes. JSON is only a rendering and is
never hashed, so key order, number formatting and whitespace cannot change a
digest. Two producers that agree on the inputs and output produce the same
digest; any differing input changes it.

A bundle is a graph of references. A span resolves to its record's bytes and
checks them as the `source_records` basis below does. A derived reference
resolves to its inputs, and re-running the named producer at the named version
and profile over them reproduces its output digest. Notices, summaries and register interpretations all cite these
references. A bundle built in the investigator workspace names the
investigation snapshot it was read from (local workspace proposal), so the same
selection over changed inputs is visibly a different snapshot.

### What a check establishes

Every check names its basis and has one of three outcomes.

- **Basis.** The caller selects it in the request. A request may name several
  bases; each is checked and reported on its own, and none stands in for
  another. A request that names none is checked against `stored_bundle`, and
  the result says so.
  - `stored_bundle`: equality with the value stored in the bundle. `verified`
    here says nothing about the source.
  - `source_records`: #8's record verification of every record a span cites,
    through #6's `RangeIndex::verify_record`: the named object version, the
    record's range, the hash of the full record, and the hashes of the blocks
    that interpret it (a classic capture's file header; for PCAPNG, the Section
    Header Block of the record's section and its Interface Description Block).
    Then the span's byte range is checked against its own hash. Span bytes
    alone are not enough: a changed timestamp leaves the payload, and so the
    span's bytes, unchanged.
  - `reproduced_derivation`: the named producer re-run over its inputs,
    reproducing the output digest.
- **Outcomes.** `verified`, `contradicted` or `unavailable`.
  - `unavailable` means the selected check could not be made, and names the
    missing dependency of that check: for `source_records`, the object version,
    its range index, or a source read that failed; for
    `reproduced_derivation`, the producer version that cannot be run here, or
    the register map. `stored_bundle` needs nothing outside the bundle.
    `unavailable` is never reported as `contradicted` or `verified`.
  - #6's record outcomes map as follows, each naming the field #6 reports
    (`section_block_sha256`, `interpreting_block_sha256` or `record_sha256`):
    `io` is `unavailable`, naming the source read; `source_mismatch` is
    `contradicted`; `truncated` is `contradicted` with the reason
    `source_truncated`.

A test changes one record's timestamp and leaves its packet bytes alone: the
span's bytes still match their hash, and the `source_records` check is
`contradicted`, naming `record_sha256`.

### Resolution limits

Request-size limits on the server do not bound resolution: one small bundle can
name deep chains of derived references, many witnesses, or one input shared by
many references. Resolution therefore has its own limits. Each is charged
across the whole request, not per reference or per path, and each is reported
by name when reached:

| Limit | Default | What it counts |
|---|---|---|
| `reference_depth` | 32 | the longest dependency path below a requested reference |
| `references_per_request` | 4,096 | distinct references resolved |
| `input_references_per_request` | 16,384 | input references named by derived references, summed over all of them (the fan-out) |
| `witnesses_per_range` | 16 | witnesses of one byte range |
| `source_bytes_read` | 64 MiB | bytes read from sources, interpreting blocks included |
| `derivation_reruns` | 256 | producer re-runs |
| `producer_input_bytes` | 64 MiB | bytes fed to producers, summed over all re-runs |
| `rendered_output_bytes` | 16 MiB | the response |

A reference that appears more than once is resolved once, by digest, so a
shared input costs one re-run, not one per path to it. Caching saves work, not
depth: a reference's depth is computed from its inputs' depths, so a shared
reference that was already resolved still counts along the deepest path that
reaches it.

`malformed_reference` (a reference that does not decode, has an unknown
version, or has a digest that does not match its encoding, with the reason) and
`limit_exceeded` (naming the limit) are request failures, not check outcomes. A
failed request reports no `verified`, `contradicted` or `unavailable` for any
reference, and no partial result labelled as resolved. Tests run
`references_per_request` and `derivation_reruns` at the limit, which succeeds,
and one past it, which fails with `limit_exceeded` naming that limit. This is a
finite contract at one boundary, not a general graph framework.

## Citations and claims

- **Citation resolver.** A summarizer (an AI model or a person) receives the
  bundle and returns claims with cited references. The resolver checks that
  every citation resolves inside the bundle and that every claim cites
  something. Its result says `citations_resolved`, never "verified": a
  fabricated claim that cites a real field resolves perfectly well.
- **Claim verifier (narrow).** For claims that can be checked mechanically, a
  typed schema states the field reference, the asserted value and the asserted
  support status. The verifier compares them with the bundle and reports
  `verified`, `contradicted` or `unavailable` for each selected basis, as
  above. Free text is never verified.

## Fixtures that already exist

- `fixtures/semantics/modbus_fc23_split.pcap`: a function 23 request split so
  that its read start address (`0xab` | `0xcd`) straddles frames 4 and 5, and a
  response split so that its first register (`0x12` | `0x34`) straddles frames 6
  and 7. The stream golden pins the request's spans. The request also carries a
  write start address (7) and a written value (`0x9abc`) wholly in frame 5.
- `fixtures/semantics/dnp3_split_valid.pcap`, `dnp3_split_gap.pcap` and
  `dnp3_split_conflict.pcap`: a DNP3 response whose 10-byte link header arrives
  after the response's application data. Frame 5 holds the application data
  (including the decoded object values), frame 6 the link header.
  - In `valid`, frame 7 repeats the link header exactly: a duplicate witness.
  - In `gap`, the application data starts one byte late, leaving a one-byte gap.
  - In `conflict`, frame 7 repeats the link header with byte 8, the first CRC
    byte, changed.

  The stream goldens show what this means for layer 2. In `gap` and `conflict`
  the response is not decoded at all: the stream emits a gap
  (`missing_capture_bytes` or `conflicting_capture_bytes`) and, for `conflict`,
  a conflict event naming frames 6 and 7 with no byte extent. The request in
  frame 4 still decodes, and its transaction is `incomplete` with the reason
  `response_may_lie_in_transport_loss`. The bundle builder computes the
  conflict's byte extent itself, from the witnesses' bytes.

## Citation shapes in use

- Amazon Bedrock's retrieve-and-generate returns generated text with
  `citations`. Each has a `generatedResponsePart` (the cited text and its span in
  the output) and `retrievedReferences` (content, metadata and a location URI).
  Its guardrails apply to the input and the generated response, not to the
  retrieved references
  ([retrieve and generate](https://docs.aws.amazon.com/en_en/bedrock/latest/userguide/kb-test-retrieve-generate.html)).
  The citation resolver accepts this shape: each cited span is a claim, each
  reference location must be an evidence reference into the bundle, and
  uncited spans are reported. Resolving them says nothing about whether the
  generated text is true.
- Corelight's Ask Lux warns that answers "may contain errors or omissions" and
  asks users to verify against the raw evidence. Its natural-language query shows
  the generated query and lets the user edit it. The fetched pages say nothing
  about citations ([Ask Lux](https://investigator.corelight.com/docs/ask-lux.html),
  [NLQ](https://investigator.corelight.com/docs/nlq.html)). Mechanically checked
  citations to bytes is the gap this feature fills; showing which selection a
  summary was made from is worth copying.
- A hosted model sees whatever the bundle contains. Corelight's privacy datasheet
  lists raw packet capture data among the network data its AWS-hosted service
  processes.

## Payload omission is not privacy

A bundle mode can omit raw payload bytes, and that is all it claims. What
remains still describes the traffic: decoded values (register contents, names,
commands), addresses and ports, timing, sizes, and hashes. A SHA-256 of a short
byte range is not a secret, because a two-byte field has 65,536 possible values
and its hash can be inverted by trying them. The mode is therefore named
`payload_bytes_omitted`, and the docs state what it leaves in. Whether a bundle
may leave the analyst's machine is a deployment decision.

Summaries, by a model or a person, are optional consumers of the deterministic
evidence. They are never part of its trust root: nothing in the bundle, the
references or the resolver depends on them.
