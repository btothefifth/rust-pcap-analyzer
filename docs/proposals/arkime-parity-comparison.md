# Proposal: compare session search and export with Arkime on the same feed

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, the procedure moves
into the comparator's module docstring, the results go into
[STATUS](../STATUS.md#measured), and this file is deleted.

## Pattern to follow

`tools/compare_tshark.py` compares this tool's decodes of the caller's captures
with tshark's field export. It keeps no captures and reports the fields where
the two agree and the frames where they do not. `tools/evidence/differential.py`
states the stance: "Tool disagreement is a finding, not an oracle vote." Arkime
is a comparison here, not a reference implementation; each disagreement is
explained, and then either fixed here or recorded as a difference of
definition.

## What is compared

1. **Search results.** The dashboard's real queries (a time range plus tuple,
   protocol and scope filters) run against both systems. Results are matched by
   connection identity: scope, endpoints, transport and first packet time. They
   are not matched by document. Arkime can store one long connection as more
   than one session document, so a match may be one-to-many. Categories: matched,
   only in Arkime, only here, split, merged.
2. **Exported packets.** For a sample of sessions, both systems export PCAP. The
   comparator matches packets by captured bytes and capture time and reports the
   first diverging packet of each session. Time precision is normalized
   explicitly, and the normalization is reported, never hidden.
3. **Lag.** Time from a capture being sealed to its sessions being searchable,
   as p50, p95 and maximum over the run.
4. **Cost.** CPU seconds and peak memory per GiB of capture, search storage per
   GiB of capture, and object reads per export.

## Where the inputs come from

The comparator reads files: Arkime session exports and PCAP exports saved by
the operator, this project's session documents and exports, and a query list.
It does not call either system's API, so its tests run offline on synthetic
inputs. Collecting the inputs from a live feed is an operator procedure, written
down in the PR and the module docstring.

The run on a real feed produces scale evidence, recorded separately from local
checks as AGENTS.md requires. Real captures and exports stay outside this
repository.
