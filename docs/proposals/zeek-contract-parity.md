# Proposal: inventory the Zeek outputs in use and match that contract offline

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, the contract file
and its comparison move into the research tooling docs and this file is
deleted.

## What exists today

- `tools/evidence/differential.py` already runs `zeek -Cr <capture>
  LogAscii::use_json=T` and Suricata next to the analyzer. It marks their output
  "execution_only; manual semantic adjudication required; not packet
  equivalence". [RESEARCH](../product/RESEARCH.md) says the inherited
  Zeek/Suricata helpers "are not complete semantic adapters". Nothing compares a
  Zeek field with an analyzer field.
- The analyzer's own outputs that a Zeek contract would draw on: flow events,
  TCP gap and conflict events, protocol messages and transaction candidates for
  Modbus/TCP, DNP3 and IEC 104, and the IT decoders listed in
  [PROTOCOL_MATRIX](../PROTOCOL_MATRIX.md).

## What the Zeek documentation establishes

From the Zeek docs (`conn/main.zeek`, the logging framework, log files and
event pages; links in the pull request):

- **`conn.log` is one row per connection, written when Zeek removes the
  connection's state** (`connection_state_remove`, which Zeek generates once for
  every connection, UDP and ICMP flows included). None of the fetched pages describe
  periodic `conn.log` rows for long-lived connections.
- **`conn_state` and `history` summarize Zeek's own state machine.** `conn_state`
  has 13 values (`S0` to `OTH`). `history` uses letters per direction, upper case
  for the originator: `s h a d f r c g t w i q ^ x`. Some repeat only when the
  sequence number changes; `c g t w` count logarithmically (a second letter means
  at least 10, a third at least 100); `^` means Zeek flipped direction by
  heuristic; `x` means analysis was partial. Several letters can be derived from
  the analyzer's observations. `^` cannot: the analyzer does not guess roles.
- **`uid`** is "a unique identifier of the connection". Within one Zeek run it
  is the join key between logs: `conn.log` rows join to `modbus.log`,
  `dns.log`, notices and file records by `uid`. The pages do not say it is
  stable across runs, so it is never a key between tools. Malcolm joins Zeek
  and Arkime records by Community ID (`network.community_id`), and maps Zeek's
  `uid` to Arkime's `rootId` only within its own store. Zeek's `conn.log`
  carries `community_id` when that policy script is loaded.
- **`missed_bytes`** counts bytes missed in content gaps, "representative of
  packet loss". It is not the same quantity as the analyzer's gap events in
  general. For example, without `-C` Zeek discards a packet with a bad checksum
  and may count its bytes as missed, while the analyzer keeps the packet and
  sees no gap. Zeek's own reassembly rules decide the rest. The mapping is
  established only by a parity run under the deployed configuration.
- **Checksums.** Zeek discards packets with checksum errors unless run with
  `-C`; `differential.py` passes `-C`. The analyzer observes checksums without
  discarding. A parity run must state which mode Zeek used.
- **ICS logs.** Base Zeek lists `modbus.log`, `dnp3.log` and
  `modbus_register_change.log` (changes to holding registers). Deployments such
  as Malcolm add the ICSNPP analyzer packages (for example
  `cisagov/icsnpp-modbus`) and a Spicy IEC 104 analyzer, which change the
  available logs and fields. The inventory must record the packages and their
  versions.
- **Local scripts change the contract.** Logging filters can include or exclude
  fields and rename them (`field_name_map`), policy hooks can drop records,
  `redef record … += { … &log }` adds fields, and output can be TSV or JSON. The
  contract is therefore the deployment's actual output, not Zeek's defaults.

## Mapping categories

Each consumed field gets exactly one:

| Category | Meaning |
|---|---|
| exact | The analyzer already emits the same value |
| derivable | A documented projection of analyzer output gives the same value |
| missing | The analyzer does not observe it; implement or drop |
| different | Zeek's value encodes its own policy or heuristics; state the analyzer's alternative or drop |

A field is classified "exact" or "derivable" only with proof: a fixture with
the expected value, and a parity-run row where Zeek, under the deployed
configuration, produced that value for the same traffic. Until both exist the
field is "different" or "missing".

Without the deployment's inventory, nothing can be proven, and Zeek
equivalence stays unqualified. That does not block the native investigator
workspace or its local acceptance: this is separately qualified
interoperability work, and the workspace is useful without access to a Zeek
deployment.

Zeek is a comparison, not an oracle. Each disagreement in a parity run is
explained, and then fixed or recorded as a difference of definition.

## Joins to preserve

- **Inside one run.** The projection emits a `uid` per session, derived from the
  session identity, and uses the same value in every log it writes for that
  session. Every join the inventory finds a consumer using (for example
  `conn.log` to `modbus.log` by `uid`) has a test.
- **Between tools.** Community ID alone collides across sensors, VLANs and
  reused tuples. Correlation with Zeek, Arkime or Malcolm records uses Community
  ID plus the sensor (capture point), the scope and a time window, and reports
  every candidate when more than one matches. The scope is #8's packet scope,
  which includes VLANs and tunnel path; Community ID covers neither. A test
  takes two sessions with equal Community IDs at the same capture point and
  time, one pair differing only by VLAN and another only by tunnel path: each
  pair stays two distinct sessions and is never joined, and a record that
  matches both reports both as candidates.
