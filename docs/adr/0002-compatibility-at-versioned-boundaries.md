# ADR 0002: Compatibility lives at versioned boundaries

Status: accepted (AD-7 of the architecture plan).

## Context

Persisted bytes of leaf consumers (history journals, sealed stores) used to
dictate control flow in the core: error text was sealed into journals, and
branches existed only to keep old bytes identical.

## Decision

The compatibility surface is exactly: container formats by magic and version,
output schemas by `name.vN`, and the history engine identity. Golden files
(`scripts/golden.py`) pin each. Changing bytes means bumping the version or the
engine identity, stating the rule that changed them, and regenerating the
golden files in the same commit. Persisted records carry enum codes and
structured fields, never message text. Core code takes an explicit policy
parameter; it never infers a consumer's format.

One exception, until the first release: a schema may be widened in place, under
its number, if its new form accepts every document that the program wrote
before, and the program still reads them. What an absent member means stands in
its description, and `CHANGELOG.md` names each schema that was widened. Nobody
outside the project has such documents yet. After the first release any change
of a schema is a new version again.

## Consequences

Output changes are ordinary, reviewed commits with a stated rule instead of
byte-identity exercises; a consumer reads the version it was written for.
