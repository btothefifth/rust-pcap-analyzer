# What a case finding can reproduce

A finding can cite one register while depending on a whole session. For example,
an FC23 response carries a register value. To establish its read address, a
reviewer also needs the request's starting address, the correlator's verdict
and the response word's position. Verifying the response record alone leaves
that inference open.

## Reading a closure

| Finding closure | What a receiver can check |
| --- | --- |
| `reproducible_offline` | The package supplies every applicable data dependency. Reproduction still requires the exact executable versions identified by the snapshot. |
| `reproducible_with_sources` | At least one dependency is only referenced. Reproduction needs the named external artifacts as well as the registered executables. |
| `selected_records` | The reviewer can check the selected original records and inspect stored derivations. This explicit slice never establishes reproduction. |

The executable files stay outside the package. Their SHA-256 values travel with
the analysis identity. A receiver missing an executable can report
`reproduction_unavailable` for an offline case without changing its closure.
Closure describes what the package carries. The verification report separately
records what the receiver ran, which records matched and whether any whole
source was audited.

A closure is no statement about who made the case, or about how sure a pair of
request and reply is. The first is not in the package at all. The second is in
the `pairing` of the finding, with the status and the reason of its transaction.
[What a check shows](PACKAGES.md#what-a-check-shows) puts these side by side.

## How dependencies are checked

The writer and reader both start from the stored transaction bundle, the
session export manifest and the pinned investigation snapshot. The reader
supplies the record coordinates, index members and content digests it verified
in the archive. It recomputes each category, including its supporting details,
before comparing the finding's claims.

| Dependency | Evidence |
| --- | --- |
| `cited_records` | Follow selected reference inputs to their original member and frame. Check the object version, source digest, record offset and digest, and packet data offset against the export. Bind the records to the range indexes named by the receipts. |
| `session_records` | Check all original coordinates in the ordered export, including records outside the chosen fields. |
| `scope_map` | Bind each packet to the logical section, interface and observation scope used for reconstruction. |
| `pairing` | Keep the request and response fields, correlation key, verdict and reason. A read mapping needs the request address and the pairing reference. A directly observed unpaired write address needs no pairing. |
| `conflict` | Keep each overlapping range's outcome and all captured copies, including agreeing retransmissions. |
| `coverage` | Keep packet scopes, export selection, boundary reasons and kinds, and the receipts of committed gaps. |
| `map` | Keep the map file digest, selected model identity, scope and request and response timing used in selection. |
| `analysis` | Keep the profile digest and each executable role's digest from the investigation snapshot. |

Only findings using extensions list them. An `annotations` dependency identifies
the cited revision, or an excerpt of it that has its digest. An excerpt does not
show that its names are in the revision. A `correlation` dependency covers the cited group and its
page, the result, the clock models and the correlation profile. A `baseline` dependency covers the frozen run and its
rules. The producer supplies each dependency's complete list of content digests.
The verifier checks all listed artifacts against the verified inventory.
Disposable search and display projections do not supply evidence.

An `included` dependency has the necessary package data. A `referenced`
dependency identifies data to obtain elsewhere. Leaving out a range index
makes `cited_records` referenced even when the packet records themselves match.
The index binding is then `not_checkable_in_package`. In a slice the remaining
applicable categories are `absent`. Retaining the full manifest and a redacted
transaction bundle for inspection cannot establish them. References-only cases
and slices omit packet hex in those bundles. Values, timing, addresses and
digests can still reveal sensitive information.

## When verification refuses a finding

If a package loses its response records, the reader reports
`closure_claim_unsupported` for `session_records` and `pairing`, and for
`cited_records` if any selected reference depends on the response. Removing
a cited annotation revision breaks `annotations`. Recomputing an archive's
member list alone cannot restore those dependencies.

A replacement package whose author consistently rewrites every affected layer
can pass internal checks. Establish the expected manifest digest independently
to detect a substitution. Without that anchor, the checks establish internal
integrity only.
