# Proposal: evidence-backed natural-language investigation

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into [GUI](../product/GUI.md), its trust statement into
[SECURITY](../../SECURITY.md), and this file is deleted.

## What exists today

Nothing in the repository calls a model, and every component this feature calls
is still a proposal.

- **No outbound requests.** [SECURITY](../../SECURITY.md) states that no
  telemetry, remote execution or remote storage is implemented. A provider
  changes that, so the statement changes in the same commit.
- **Citation resolver and claim verifier: designed, not built.** #13 specifies
  `evidence-ref.v1`, a resolver whose best result is `citations_resolved`
  (never `verified`), and a verifier that reports `verified` or `contradicted`
  for typed `{reference, asserted_value, asserted_status}` claims about a field.
- **Query, replay jobs, cases, quality, timelines: designed, not built.** #21
  (`search-result.v1`), #20 (`replay-job.v1`), #19 (`case-manifest.v1`), #22
  (`quality-view.v1`) and #24 (`process-timeline.v1`). The query that exists is
  `store.query` in `tools/desktop/store.py`: one job's SQLite projection,
  filtered by kind, status, protocol and session.
- **The pairing vocabulary exists.** Verdicts render through one table,
  `pcap_evidence_protocols::transaction::Verdict`, as a status and reason (for
  example `incomplete` with `response_not_observed`), listed in the
  [streaming contract](../streaming/CONTRACT.md#transactions). Answers cite
  these values; they do not paraphrase them.
- **The loopback boundary exists.** `tools.desktop.server` binds 127.0.0.1,
  requires a bearer token and matching Host and Origin, bounds bodies at 8 MiB
  and concurrent requests at 12, and serves only the routes in `Handler.route`
  ([GUI](../product/GUI.md#local-security-boundary)).
- **Captured text reaches outputs.** The DNS and HTTP/1 decoders export names,
  methods and header values as strings (`crates/stream/src/protocols.rs`). Any
  of them can hold text written to look like an instruction.
- **Device names do not exist.** A register model is keyed by unit ID alone.
  Scoped maps are #14; operator aliases are #23.

## The engine answers; the model phrases

The strategy's hierarchy has five levels: original evidence, decoded facts,
relationships, interpretation, and AI explanation. The first four come from the
deterministic engine and form the trust root. The fifth is an optional consumer:

- the model proposes a structured query; the adapter validates it and runs it
  through the service call the CLI and workbench use (#18); the user sees the
  query as run and can edit and rerun it;
- the engine returns rows, coverage and evidence references; the model writes
  prose and claims over them;
- the adapter checks every claim and labels the answer. Certainty stated in the
  model's text never reaches a status field. With the model disabled, every
  other output is byte-identical.

## Tool surface

The model can call only these tools. Each reads committed artifacts under the
pinned scope and has its own budget.

| Tool | Backed by | Returns |
|---|---|---|
| `query_transactions` | #21 `search-result.v1` | `transaction-row.v1` rows (pairing status and reason, values, evidence digests) and coverage counts |
| `get_evidence` | #13 bundle | the four layers and their references |
| `quality_context` | #22 `quality-view.v1` | gaps and unknown intervals for a scope and time range |
| `resolve_device` | #23 `asset-annotations.v1`, #14 map scopes | scoped device candidates, or `device_name_unresolved` |
| `request_replay` | #20 `replay-job.v1` | a job ID; refused unless local policy enables it |

- **Arguments** are validated against the tool's schema by the validator the
  service already uses. Unknown fields are refused, not ignored.
- **Scope** is one investigation snapshot (#18), in a workspace or a case: its
  explicit input revision set and the analysis and projection identities it
  names (profile, map versions, #21 and #22 projections). It is fixed when the
  session starts. An argument naming anything else is refused with
  `argument_out_of_scope`.
- **Budgets:** calls per question, rows per call, context bytes, model output
  bytes, wall time and replay jobs (default 0), each with one default next to
  its struct ([ADR 0003](../adr/0003-budgets.md)). Reaching one stops the
  question with that budget's name and labels the answer partial.
- **Nothing else is reachable.** No tool runs a shell command or SQL, opens a
  path or URL, uploads or exports packets, writes to a control system or makes
  a network request. Refused calls are recorded with their reasons.
- **Read-only.** No tool changes evidence, a case, a map, a snapshot or a
  setting. `request_replay` is the one tool that causes work: off by default, it
  queues a #20 job over sessions already in the snapshot, and that job writes
  only new derived artifacts.

Permissions come from local policy at startup. Model output is parsed as data
against a schema. Captured strings reach the model only inside typed fields of
tool results, and the tool surface grants nothing a string can ask for: text
decoded from packets, maps or case notes cannot change a permission.

## The answer and its two checks

An answer is a versioned artifact (`investigation-answer.v1`, a working id): the
question, the investigation snapshot it ran against (#18), the query as run,
each tool result's digest, the counts copied from #21's result (`candidates`,
`evaluated`, `matched`, `pending`, `unavailable`, `time_unknown`, and whether
coverage is `complete`), and the claims. The view renders coverage from the
artifact, never from the prose. Each claim gets two independent statuses:

| Check | Applies to | Outcomes |
|---|---|---|
| Citation resolution (#13 resolver) | every prose span | `resolved`, `uncited`, `unresolvable`, `out_of_scope`, `revision_mismatch`, `profile_mismatch`, `source_unavailable` |
| Typed check (#13 verifier, extended) | typed claims only | `verified`, `contradicted`, `not_typed` |

- `revision_mismatch`: the reference belongs to a revision outside the
  snapshot's input revision set. It is not re-resolved against the current one.
- `profile_mismatch`: a derived reference's producer profile digest differs
  from the pinned profile.
- `source_unavailable`: a references-only case (#19) lacks the bytes. Bytes
  that fail their hash are a resolver failure instead.

A fabricated sentence citing a real field is `resolved` and `not_typed`, shown
as **citation-resolved only**. A typed claim with a wrong value is
`contradicted`. Free text is never `verified`.

The typed claims go past #13's first scope (its open decision 4): a pairing
status and reason, and a coverage count. When nothing matches, the answer says
so beside its coverage; "no writes found" with unevaluated candidates is shown
as partial, never as "none occurred".

## Release scope

The assistant is an extension. The first local release ships without it, and
none of that release's acceptance tests calls the adapter. The native tests
here run with no model (`fake` or none), so they never need weights, an API
key or a provider. Local-model evaluation (profile B) and hosted providers are
qualified separately and are not a prerequisite for the first release.

## Providers and the data boundary

| Provider | Where | Default |
|---|---|---|
| none | | yes: the workbench is complete without a model |
| `fake` | in-process, deterministic, scripted per question digest | tests |
| `local` | a model server on loopback named by the operator | off; explicit opt-in |
| hosted | a later adapter under policy, authentication and retention | not built |

- **No outbound request without opt-in.** `local` needs a setting naming a
  loopback endpoint; any other address is refused in profile A.
- **Inspect before sending.** Each request's context is built first, shown and
  recorded by digest. The default is `payload_bytes_omitted` (#13): decoded
  values, addresses, timing, sizes and invertible short-range hashes remain.
  It is not anonymization, and the view says so.
- **Logs** keep tool names, argument digests, result counts and statuses. They
  omit context, prompts, completions and payload unless a per-session debug
  setting is on.

## Risks

- A fluent, cited answer reads as trustworthy, so each sentence shows its label
  beside it. Model output varies; no gate depends on it, and evaluations that
  name the model and configuration are research evidence.

## Open decisions

1. **Where the adapter lives:** Python beside `tools.desktop.server`
   (recommended; the Rust crates stay network-free, as #9 recommends for object
   stores), or Rust.
2. **Local provider protocol:** one small JSON-over-loopback contract defined
   here, which operators adapt their runtime to (recommended), or one adapter
   per runtime.
3. **Typed claim scope:** field value and status, pairing status and reason,
   and coverage counts (recommended), or #13's field-only scope first.
4. **Replay requests:** off by default (recommended); when enabled, only for
   sessions already in scope and within the job budget.

## What the external sources say

The strategy cites Corelight's Smart PCAP page
([7](https://corelight.com/platform/smart-pcap)) for Agentic Triage, which
already uses packet links in AI-driven investigations. Packet links are not the
difference; granularity (a field to its bytes), reproducibility (a pinned
revision and profile) and mechanical checks of typed claims are.
