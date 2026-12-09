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

## Field support

For each field, the bundle states a support status and its reasons, derived
only from observations that intersect or bound the field's source spans:

| Status | When |
|---|---|
| `observed` | Every byte is present once, with no conflicting alternative |
| `conflicting` | A retransmission or overlap carries different bytes for part of the field |
| `incomplete` | A gap falls inside the field, or the unit ended before it |
| `truncated` | A contributing record's captured length is below its original length inside the field |
| `pairing_ambiguous` | The value depends on a request/response pairing that is ambiguous or absent |

A status is never upgraded by a later step, and there is no confidence number
([ADR 0001](../adr/0001-evidence-policy.md) decisions 5, 6 and 8). Adjacent
fields outside a conflict keep their own status.

## Links and summaries

An evidence link names the source SHA-256, the object identity when the capture
came from an object store, the frame, the record offset and the byte range. It
resolves offline: read the record, check its hash, slice the bytes.

A summarizer (an AI model or a person) receives the same bundle. Its summary is
structured as claims, each citing links. The repository ships the validator,
not the summarizer. The validator rejects a claim with no link, a link that does
not resolve, or a link to a field outside the bundle.

## Fixtures that already exist

- `fixtures/semantics/modbus_fc23_split.pcap`: a function 23 request split so
  that its read start address (`0xab` | `0xcd`) straddles frames 4 and 5, and a
  response split so that its first register (`0x12` | `0x34`) straddles frames 6
  and 7. The stream golden pins the request's spans.
- `fixtures/semantics/dnp3_split_valid.pcap`, `dnp3_split_gap.pcap` and
  `dnp3_split_conflict.pcap`: a DNP3 response whose link frame arrives tail
  first, then head. In `valid` an identical head is retransmitted. In `gap` the
  tail starts one byte late. In `conflict` the retransmitted head differs in byte
  8, the first byte of the link-header CRC, while the address bytes before it
  agree.

## Citation shapes in use

- Amazon Bedrock's retrieve-and-generate returns generated text with
  `citations`. Each has a `generatedResponsePart` (the cited text and its span in
  the output) and `retrievedReferences` (content, metadata and a location URI).
  Its guardrails apply to the input and the generated response, not to the
  retrieved references
  ([retrieve and generate](https://docs.aws.amazon.com/en_en/bedrock/latest/userguide/kb-test-retrieve-generate.html)).
  The validator should accept this shape: each cited span is a claim, each
  reference location must be an evidence link into the bundle, and uncited spans
  are reported.
- Corelight's Ask Lux warns that answers "may contain errors or omissions" and
  asks users to verify against the raw evidence. Its natural-language query shows
  the generated query and lets the user edit it. The fetched pages say nothing
  about citations ([Ask Lux](https://investigator.corelight.com/docs/ask-lux.html),
  [NLQ](https://investigator.corelight.com/docs/nlq.html)). Mechanically checked
  citations to bytes is the gap this feature fills; showing which selection a
  summary was made from is worth copying.
- A hosted model sees whatever the bundle contains. Corelight's privacy datasheet
  lists raw packet capture data among the network data its AWS-hosted service
  processes. A bundle for an external model needs a redaction mode that keeps
  values, ranges and hashes and drops payload bytes.
