# Architecture decision records

| ADR | Decision |
| --- | --- |
| [0001](0001-evidence-policy.md) | Evidence policy: the ten decisions every output honours |
| [0002](0002-compatibility-at-versioned-boundaries.md) | Compatibility lives at versioned boundaries |
| [0003](0003-budgets.md) | Budgets: one default each, none above 1 GiB, explicit failure |
| [0004](0004-local-projection.md) | Local projection and the service boundary |
| [0005](0005-query-storage.md) | Query semantics, storage choices and evidence retention |
| [0006](0006-rotation-store.md) | One growing store for each rotation |
| [0007](0007-long-recordings.md) | Proposed: decode a long recording once, and keep what was found small |
| [0008](0008-what-is-certain.md) | What a connection is, what a missing reply means, and what may be claimed |
| [0009](0009-one-line-two-ports.md) | One line on two ports is joined only by a declaration |

The crate layout and the rules that follow from these decisions are in
[ARCHITECTURE.md](../../ARCHITECTURE.md).
