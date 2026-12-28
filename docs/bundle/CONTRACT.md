# Transaction evidence

Build the native engine with `cargo build -p pcap-evidence-bundle --locked --offline`.
The desktop looks for `pcap-bundle` beside the packet engine. Set
`--bundle-engine PATH` to select another trusted executable. Open **Transactions**
on a completed local job. Select a field to see its contributing packets,
including duplicates, and check the selection against the source or decoder.

## Reproduce a field

```sh
pcap-bundle build fixtures/semantics/modbus_fc23_split.pcap > result.json
python3 - <<'PY'
import json
b = json.load(open("result.json"))["bundles"][0]
f = next(row for row in b["fields"] if row["name"] == "read_start_zero_based")
with open("request.json", "w") as out:
    json.dump(dict(bundle_sha256=b["bundle_sha256"],
                   bases=["stored_bundle", "source_records", "reproduced_derivation"],
                   claims=[dict(reference=f["reference"], asserted_value=43981,
                                asserted_status="observed")]), out)
PY
pcap-bundle check fixtures/semantics/modbus_fc23_split.pcap --request request.json
```

Both commands accept `--source-sha256 HEX` for a pinned local source,
`--snapshot HEX` for the investigation selection and `--omit-payload`.
Use identical settings when checking. The CLI reconstructs the stored selection
from its immutable input. To compare a different copy of the source, supply
`--source 0 FILE` to check. A library caller can retain the immutable
`Bundle` returned by `capture` or `replay` and call `verify::check` even
after a source disappears.

For a [committed export](../export/CONTRACT.md), replace the input path with the
export directory, add `--export` and repeat `--index MEMBER RANGE_INDEX` for
each original member. Supply `--source MEMBER FILE` for each original file
to check. For more files than a command line can hold, write them into a JSON file of at
most 16 MiB and pass `--files LIST`. It may name 16,384 members, each once:

```json
{"files":[{"index":"/data/1/range-index.bin","member":1,"source":"/data/1.pcap"}]}
```

The original indexes provide record lengths and interpreting blocks.
The export manifest pins their identities. Replay uses logical interfaces,
cuts and pairing epochs before decoding. A snapshot-bound export requires the
same snapshot digest.

## Rows for a search

`pcap-bundle rows EXPORT --export --snapshot HEX --files LIST --base FILE` prints what the
[search](../search/TRANSACTIONS.md#rows-and-their-evidence) keeps of an export: its rows, what is lost or
unseen, and an outline. It makes the bundles in memory and does not print them. `files` gives the size and
the SHA-256 that `bundles.json` and `replay.json` of the same export would have, and
`manifest_sha256` names the export. `--base` is a JSON file with `capture_point`, `epoch`,
`revision`, `session` and, for a part of a long connection, `part`, which are copied into each row.

The output is for the workspace of the same version and can change with it. A row is no evidence:
nobody has compared it with the packets yet.

## Reading a bundle

The [transaction schema](../schemas/transaction-evidence.v1.schema.json) and
[reference schema](../schemas/evidence-ref.v1.schema.json) describe four layers.

1. Observations cover the stream ranges that hold the candidate's own
   messages, and any lost, conflicting or unframed range nearby that could
   hide part of the exchange. The builder compares bytes at every overlap
   and splits at changes of agreement, and where Modbus bytes that belong to
   no message start or end. Each alternative retains a packet reference. Gaps contain
   no invented bytes. Adjacent sequence observations support the gap's
   derivation. Modbus bytes that belong to no message are reported in
   bundles without a candidate, with the reason `no_framed_message`, also
   when their packet carries a message. A Modbus message whose content does not fit its function, and which
   others can lie in, is such a range too, with the reason `message_may_hold_others`. The bytes of no
   message in DNP3 and IEC 104 have the reason `no_framed_message` as well, in the bundles of the messages
   around them.
   A snapped record attributed to the generation can mark a
   truncated unit. Its reference locates the retained packet, and its
   declared extent describes possible loss.
2. Modbus, DNP3 and IEC 104 reports supply the field ranges. The builder projects
   those ranges through their packet spans, with exact subranges even for
   retransmissions. Undecoded ranges have a reason instead of a value. Where a decoder
   stops within a DNP3 or IEC 104 message, its rest is such a range, with what stopped it. A DNP3 message
   whose last parts are missing has `application_fragments_missing` at its last byte. A bundle holds
   4,096 references. A message with more values than that has the first ones, and its rest
   has the reason `evidence_references`.
3. Pairing is a candidate association. The correlator considers the whole
   connection, so the pairing derivation records how many ranges the flow
   has (`flow_ranges`) and a digest over all of them
   (`flow_ranges_sha256`), including those another bundle carries. Read addresses depend on both the
   paired request and the register ordinal. Write addresses depend on the
   request alone. An unverified boundary remains conditional. The presence
   of a write or an acknowledgment cannot establish a device effect.
4. Without a model, v1 bundles have an empty interpretations list. With
   [an operator register map](../product/MODBUS_TCP.md#operator-register-maps),
   v2 adds derived readings or an explicit reason they are unavailable.
   The original field references stay unchanged. Use the same map, capture
   point and payload options when reproducing a bundle.

Reference IDs hash the domain-separated binary format in
`crates/bundle/src/reference/codec.rs`. A span binds the original object or
local capture, record, frame, packet range and bytes. A derivation binds
the ordered inputs, parameters, producer, profile and output digest.
The selection digest also binds the snapshot and omission mode.

An export of one [part of a session](../export/CONTRACT.md#parts-of-a-long-session)
shows some packets of its neighbors. Its bundles have the member `reported`, which
lists the requests, responses and unclassified messages of the candidate that belong
to this part, as positions counted from 0. Counting only those over all parts gives
every message once.

## What each check establishes

The request can name `references` by digest, supply typed `claims`, or
omit both to select all references. Each result names one basis.

- `stored_bundle` (default) checks membership, reference integrity and
  equality of any asserted value and status.
- `source_records` verifies the entire original record, its interpreting
  blocks and the selected bytes. A different timestamp alone contradicts
  the record hash. An absent object or failed read is unavailable. An
  unexpectedly short source contradicts the recorded extent.
- `reproduced_derivation` runs a fresh snapshot and compares the named
  recipe's output. A standalone span has no derivation. A missing producer
  or model is unavailable.

Resolution is atomic on malformed references and limit errors. Each check
allows depth 32, 4,096 references, 16,384 input edges, 16 simultaneous
witnesses per range, 256 distinct derivations, 64 MiB of source reads and
64 MiB of producer input. Shared dependencies are checked once. The builder
accepts up to 65,536 packets in 64 MiB, the request up to 1 MiB and the
rendered CLI output up to 64 MiB. Output grows with the number of
transactions, at roughly 26 KB each for single-register reads and about
2.7 KB more for every further register. A direct desktop download of all
bundles has an 8 MiB ceiling.
The HTTP integration tests require Node and the debug native executable.

## Disclosure and citations

The omission setting removes packet hex. Decoded values, register addresses,
timing, lengths, packet coordinates and hashes remain. A short field can be
recovered by hashing every possible value. Decide locally whether an output
may leave the machine.

For optional summaries, `tools.evidence.citations.resolve(bundle, summary)`
checks references against a trusted bundle. Pass claims with `text` and
`references` or a Bedrock response with `evidence://` digest locations.
The result identifies the selected bundle, missing references and uncovered
text spans. Resolving citations says nothing about the truth of a summary.
