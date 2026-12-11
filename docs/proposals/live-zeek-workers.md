# Proposal: live analysis with flow-affine workers, state across rotation, notices and intel

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. This feature is **deferred** until offline
Zeek parity and the compact indexing figures justify a live replacement, and
until the live capture path is qualified (measured rates, drops and mirror loss
on a real feed). When it lands, its contract moves into the product docs and
this file is deleted.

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
- Session identity across capture files, once the cross-capture sessions
  proposal lands. That carries header state only; offline deep analysis
  replays a selected session. A live worker needs protocol state continuously,
  without file boundaries, so it runs the engines on the live stream with
  their window budgets and coverage boundaries stated.
- No notice or intel layer. Correlation is "many-to-many evidence, not
  attribution", and attack labels are a separate identity (decision 7).

## Points to settle before building

- **Affinity under an outer-header hash.** Affinity means that every packet of
  an inner flow maps to one worker. An outer-header hash keeps it whenever
  every packet of the inner flow carries the same outer tuple: when the mirror
  source derives the outer UDP source port from the inner flow, and equally
  when it holds the outer tuple constant. It breaks when one inner flow arrives
  under differing outer tuples (the outer UDP source port varies, while the VNI
  and outer addresses that make up its tunnel path do not). The fetched AWS
  pages do not say how the source port is chosen. Either measure it, or put a
  dispatcher in front that hashes the analyzer's own scope key. Two conditions
  are tested separately:
  - **Load distribution.** A constant outer tuple sends every inner flow to one
    worker. That keeps affinity and concentrates load; it does not split a
    flow.
  - **Flow affinity.** A fixture sends one inner flow under two outer tuples
    chosen to fall in known, distinct buckets of the outer hash. The test first
    shows that the outer hash alone puts that flow's packets on two workers,
    then that the dispatcher puts all of them on one.
- **Fragments need one decision per datagram.** A symmetric 5-tuple hash cannot
  place a non-first IP fragment, which has no ports. Hashing port-bearing
  packets by 5-tuple and later fragments by IP ID, independently, can send one
  datagram's fragments to different workers. The dispatcher therefore makes one
  routing decision per datagram, from the first fragment's flow key, and records
  it in a bounded table keyed by the scoped datagram identity. That identity is
  the core's own fragment key (`crates/core/src/fragment/set.rs`), which is
  family-specific: for IPv4, source and destination address, protocol and IP
  ID; for IPv6, source and destination address and the fragment header's
  identification, without the protocol. The dispatcher takes it under #8's
  packet scope (logical observation scope, VLANs and tunnel path), so the
  capture point is part of the key, or keeps one table per capture point.
  Without the scope, concurrent datagrams with the same ID from different
  capture points, VLANs or tunnels collide. Later fragments follow the table.
  An entry lives until its datagram's fragments are all seen (offsets covered
  and the last fragment present, tracked without payload) or the core's
  fragment lifetime expires. Three cases are distinct, and each is tested:
  - **Tail-only hold.** Non-first fragments that arrive before any first
    fragment are held, within a byte and time budget, under the same scoped
    identity, until the decision exists; they then follow it.
  - **Active route, identical repeat.** A first fragment that arrives while
    the route for its identity is open, with the same flow key (or too short to
    carry one), is another witness of the same datagram, as in the core (the
    duplicate-first-fragment test in `crates/core/src/layers.rs`). It follows
    the route, and the worker's reassembler compares its bytes, as it already
    does for any duplicate.
  - **Conflicting reuse.** A first fragment that arrives while the route is
    open, with a different flow key, is a collision: the dispatcher cannot tell
    which datagram later fragments belong to. The remaining fragments of both
    take the unresolved outcome below, and that outcome also reaches the worker
    that already received the first datagram's first fragment, so it records
    that datagram as incomplete rather than waiting for the rest.

  A reused identity starts a new entry only after the old one ends, as the
  core's reassembly does. On expiry, on a table-capacity miss, or after a
  dispatcher restart that lost the table, held and later fragments go to a
  deterministic fallback worker with an explicit coverage outcome
  (`fragment_route_unresolved`), and that worker records the datagram as
  incomplete. Reassembling in the dispatcher is the alternative, at the cost of
  payload state in the dispatcher.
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
