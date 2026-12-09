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
- **`uid`** is "a unique identifier of the connection". The pages do not say it
  is stable across runs, so the contract must not use it as a key between tools.
  Malcolm joins Zeek and Arkime records by Community ID
  (`network.community_id`), and maps Zeek's `uid` to Arkime's `rootId` only
  within its own store. Zeek's `conn.log` carries `community_id` when that policy
  script is loaded.
- **`missed_bytes`** counts bytes missed in content gaps, "representative of
  packet loss". The analyzer's gap events carry the same fact.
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

Zeek is a comparison, not an oracle. Each disagreement in a parity run is
explained, and then fixed or recorded as a difference of definition.
