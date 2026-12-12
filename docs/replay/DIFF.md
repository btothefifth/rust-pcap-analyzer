# Reading a replay diff

A diff answers two questions. Which analysis inputs changed? Which measured
fields or interpretations changed? It compares two verified results without
opening a capture or running either producer again. It does not establish
which analysis is correct.

Each side names its snapshot, replay key and selected session. The
`changed_inputs` list names every changed top-level key input. For example, a
change to one executable hash appears as `executables`. Each row repeats that
list so a reviewer can read the row on its own. A snapshot can change because
an unrelated capture was added. In that case the result key can stay the same
and the input list stays empty.

## Outcomes

| Outcome | Meaning |
| --- | --- |
| `unchanged` | Both results report the same typed value. Their evidence references can differ. |
| `changed` | Both results report a field. Its type or value differs. |
| `added` or `removed` | Only one result reports the field. The other has no matching undecoded region. Its entry is null. |
| `newly_decoded` or `no_longer_decoded` | The other result has an undecoded region covering this unit. Its entry links to that evidence reference, and `reason` carries the original reason, such as `chain_gap`. |

The `old` and `new` entries link to references by SHA-256. A wire value keeps
its protocol field type, including the distinction between a Boolean and an
integer. An interpretation compares the status, reason, name, value, unit and
conversion at a register address. Map identity belongs to the key inputs.
For the split FC23 fixture, changing the multiplier from one to two at
`0xabcd` changes the counter from 305419896 to 610839792. All 19 wire fields
and the other mapped value stay unchanged.

## How fields line up

A transaction uses the first request record in capture order. A response
without a request uses its own first record and the side `response`. The
identity includes the session, object version when present, source digest,
record offset, offset within the packet and field path. The packet offset
distinguishes messages that share a record. A direct local capture has a null
object and keeps its source digest. Paths include protocol, role, field or
interpretation and the occurrence of that name within the transaction.
Neither run sequence numbers nor transaction array positions enter the identity.

The comparator first matches exact identities. A late member can change the
session ID and establish a request for a previously unpaired response. Across
session IDs, a second match requires a common declaration header, a change
in revision and committed gaps, and one unambiguous match on the logical
scope, original record, protocol unit offset and field path. The row uses the
old identity if present. An addition uses the new identity.

A missed prefix can leave only an undecoded suffix. The comparator checks
whether an original byte interval from that request overlaps the suffix.
This keeps the whole recovered request together, including fields from the
formerly missing member. An adjacent request or a response in another packet
does not inherit that reason. If a gap prevented the response address from
being established, the recovered interpretation must also share the
original register evidence before it can count as newly decoded.

## Scope and limits

The transaction comparison consumes verified evidence bundles and the export
manifest. The product profile adapter additionally accepts verified framing
events and their original records. It checks the record and reconstructed
message hashes and binds each field range to a span reference. An empty range
such as a count of zero options uses the enclosing message. The adapter
accepts only messages with one contributing span. The profile test compares
`it-light` and `it-full` on two synthetic datagrams. All seven NetFlow v9
fields agree and the three TFTP fields appear only in the full profile.

A comparison stops with `diff_limit` above 16,384 fields per input or output,
16 MiB of encoded identities per input, 16 MiB of canonical output, or
1,048,576 interval comparisons per side. Duplicate identities are rejected.
A failure returns no partial comparison.
