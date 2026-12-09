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
(decision 8). In the coverage vocabulary of the session export proposal, the
layer-1 statuses `missing`, `conflicting` and `truncated` come from
reconstruction-limiting boundaries, and the layer-3 statuses `unpaired` and
`ambiguous` from pairing-limiting ones.

## Evidence references

One reusable reference type (`evidence-ref.v1`), in one of two forms:

- **span**: object identity with version (or a local source), source SHA-256,
  frame, record offset, record hash, data offset, a byte range within the
  packet data, and the SHA-256 of those bytes;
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
version byte, then each member in a fixed order, length-prefixed, with integers
in fixed-width big-endian and text in UTF-8. JSON is only a rendering and is
never hashed, so key order, number formatting and whitespace cannot change a
digest. Two producers that agree on the inputs and output produce the same
digest; any differing input changes it.

A bundle is a graph of references. A span resolves to bytes and checks its
hash. A derived reference resolves to its inputs, and re-running the named
producer at the named version and profile over them reproduces its output
digest. Notices, summaries and register interpretations all cite these
references. A bundle built in the investigator workspace names the
investigation snapshot it was read from (local workspace proposal), so the same
selection over changed inputs is visibly a different snapshot.

### What a check establishes

Every resolution or verification result has one of three outcomes, and names
its basis:

- `verified`, `contradicted`, or `unavailable`. **Unavailable** means the check
  could not be made: the source object is not reachable, the register map is
  missing, or the producer version named by a derived reference cannot be run
  here. It is never reported as `contradicted`, and never as `verified`, and it
  names which input was unavailable.
- The **basis** says what was compared: `stored_bundle` (equality with the
  value stored in the bundle), `source_records` (span bytes re-read from the
  current source and checked against their hashes), or `reproduced_derivation`
  (the named producer re-run over its inputs, reproducing the output digest).
  `verified` on the stored bundle alone says nothing about the source; a reader
  sees which check was made.

### Resolution limits

Request-size limits on the server do not bound resolution: one small bundle can
name deep chains of derived references, many witnesses, or one input shared by
many references. Resolution therefore has its own end-to-end limits, each with
a default and each reported by name when reached:

- reference depth;
- witnesses per byte range, and references per bundle;
- total source bytes read;
- derivation re-runs (a reference that appears more than once is resolved once,
  by digest, so a shared input costs one re-run, not one per path to it);
- rendered output bytes.

A reference that does not decode, has an unknown version, or has a digest that
does not match its encoding is `malformed_reference` with the reason. A limit
reached is `limit_exceeded` naming the limit. Neither returns a partial result
labelled as resolved. This is a finite contract at one boundary, not a general
graph framework.

## Citations and claims

- **Citation resolver.** A summarizer (an AI model or a person) receives the
  bundle and returns claims with cited references. The resolver checks that
  every citation resolves inside the bundle and that every claim cites
  something. Its result says `citations_resolved`, never "verified": a
  fabricated claim that cites a real field resolves perfectly well.
- **Claim verifier (narrow).** For claims that can be checked mechanically, a
  typed schema states the field reference, the asserted value and the asserted
  support status. The verifier compares them with the bundle and reports
  `verified`, `contradicted` or `unavailable`, with its basis, as above. Free
  text is never verified.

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
