# ADR 0001: Evidence policy

Status: accepted. These ten decisions bind every crate (AD-14 of the
architecture plan). A change that weakens one is a new ADR that supersedes this
one, never an edit in passing.

## Context

The tools interpret untrusted capture bytes across several stateful boundaries,
and their results may inform consequential decisions. Every reconstructed byte
must stay traceable to source packet bytes, and every uncertainty must stay
visible.

## Decisions

1. Raw capture bytes are immutable input. Derived outputs name their source SHA-256.
2. Time is `(ticks, resolution, signed seconds offset)`. Integer nanoseconds are an
   optional exact projection, never the canonical clock. No rounding or synchronization
   is performed implicitly. Unknown time is not zero or outside every time window.
3. Packet IDs are capture digest + 1-based packet ordinal + raw record offset.
   Section/interface/VLAN identity constrains flows; identical tuples on different
   observation interfaces do not silently merge.
4. Valid container structure and valid packet semantics are distinct. Strict mode
   rejects contradictory captured/original lengths. Evidence mode retains readable
   contradictions with warnings, but never permits an out-of-bounds read or repairs
   the bytes. Unknown link/protocol types remain packet observations.
5. TCP overlap defaults to rejecting conflicting regions as explicit gaps. First/last
   observed policies are explicit alternatives with retained conflict diagnostics.
   These policies do not assert what an unknown target OS actually accepted. A
   closed generation is never reused for later payload, SYN, RST or unrelated
   non-SYN traffic. The one exception is an exact final ACK for an observed
   two-sided FIN teardown; without that narrow match or a new SYN, a plausible
   late packet remains unassigned rather than being merged into an old connection.
6. Lost bytes are not synthesized. Separate contiguous chunks do not become one
   application message across a gap or invalid link frame. Incomplete assemblies
   remain visibly incomplete.
7. A TCP generation, protocol message, transaction candidate and attack label are
   different identities. Correlation is many-to-many evidence, not attribution.
8. No probabilistic confidence number is invented. Status and reason carry the actual
   observable uncertainty.
9. The filesystem output path is a separate authority boundary. Reads never create
   sidecars; output is explicit and never overwrites an existing destination.
10. Unsupported capabilities and exhausted budgets fail explicitly. No “best effort”
    mode may silently label missing work complete.

## Consequences

Outputs carry statuses and reasons instead of confidence numbers; gaps,
conflicts and budget exhaustion are explicit; no output path is overwritten.
Tests that pin these decisions are named for the behaviour they hold.
