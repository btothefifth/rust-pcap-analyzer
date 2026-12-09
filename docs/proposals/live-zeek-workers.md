# Proposal: live analysis with flow-affine workers, state across rotation, notices and intel

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. This feature is **deferred** until offline
Zeek parity and the compact indexing figures justify a live replacement. When
it lands, its contract moves into the product docs and this file is deleted.

## How Zeek does it, per its documentation

- **Cluster roles.** Workers sniff traffic and analyze reassembled streams.
  Logs go to the manager, or to an optional logger. Proxies take offloaded state
  and work.
- **Flow affinity.** With AF_PACKET, workers join a fanout group
  (`AF_Packet::fanout_id`, default 23), and load balancing is "based on
  symmetric flow hashes". PF_RING clustering and hardware load balancers are the
  alternatives. The pages do not say how IP fragments or tunnels are hashed.
- **Mirrored traffic in the cloud.** A Zeek blog post on AWS Traffic Mirroring
  reads VXLAN over a UDP socket (`zeek -i udp::0.0.0.0:4789:vxlan`, also
  Geneve), unprivileged. `SO_REUSEPORT` lets the kernel spread packets across
  processes by a flow hash of the **outer** IP/UDP header. Logs go to Kafka, one
  topic per log stream. A crashed Zeek process is not restarted automatically.
- **Intel.** Indicators load from tab-separated files on the manager, which
  pushes them to the other nodes. Scripts report observations with
  `Intel::seen`. `Intel::match` is raised on the manager, so its handler cannot
  see worker-local state. By default only addresses from established TCP
  connections are checked, so UDP and one-sided traffic raise no hits.

## What the analyzer has

- Tunnel decoding for VXLAN, Geneve, GRE, MPLS and WLAN. A flow's scope
  includes the tunnel path with the outer endpoints (`core::tunnel`), so the same
  inner connection mirrored from two sources is two scopes, never silently
  merged ([ADR 0001](../adr/0001-evidence-policy.md) decision 3).
- Carried state across capture files, once the cross-capture sessions proposal
  lands. A live worker is the same problem without file boundaries.
- No notice or intel layer. Correlation is "many-to-many evidence, not
  attribution", and attack labels are a separate identity (decision 7).

## Points to settle before building

- **Affinity under an outer-header hash.** If the kernel hashes the outer
  header, inner-flow affinity holds only when the mirror source derives the
  outer UDP source port from the inner flow. The fetched AWS pages do not say
  that it does. Either measure it, or put a dispatcher in front that hashes the
  analyzer's own scope key.
- **Fragments.** A symmetric 5-tuple hash cannot place a non-first IP fragment,
  which has no ports. A dispatcher must hash fragments by addresses and IP ID, or
  reassemble first.
- **Mirror loss is outside the host.** AWS drops mirrored traffic first when the
  source exceeds its bandwidth or packet-rate limits ("gives production traffic
  priority"), and per-flow mirroring above 2.5 Gbps is dropped outside placement
  groups. The loss shows only in CloudWatch `NetworkSkipMirrorIn`/`Out` and
  `NetworkPacketsSkipMirrorIn`/`Out`. Worker coverage statements must include
  that source, or they understate loss.
- **Notices and intel cite evidence.** A notice or intel match is a policy
  output. It cites the field evidence links from the transaction-view proposal,
  carries the rule or indicator set version, and has no confidence number
  (decision 8).
