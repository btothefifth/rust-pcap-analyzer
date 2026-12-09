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

- **Affinity under an outer-header hash.** If the kernel hashes the outer
  header, inner-flow affinity holds only when the mirror source derives the
  outer UDP source port from the inner flow. The fetched AWS pages do not say
  that it does. Either measure it, or put a dispatcher in front that hashes the
  analyzer's own scope key. Two conditions are tested separately:
  - **Load distribution.** A constant outer tuple sends every inner flow to one
    worker. That concentrates load; it does not split a flow.
  - **Flow affinity.** One inner flow arriving under differing outer tuples
    (the outer UDP source port varies, while the VNI and outer addresses that
    make up its tunnel scope do not) may be spread across workers by an outer
    hash. That splits the flow, and the dispatcher must prevent it.
- **Fragments need one decision per datagram.** A symmetric 5-tuple hash cannot
  place a non-first IP fragment, which has no ports. Hashing port-bearing
  packets by 5-tuple and later fragments by IP ID, independently, can send one
  datagram's fragments to different workers. The dispatcher therefore makes one
  routing decision per datagram, from the first fragment's flow key, and records
  it in a bounded table keyed by the scoped datagram identity: the flow key's
  logical observation scope (interface, VLANs, tunnel path) plus addresses,
  protocol and IP ID (for IPv6, the fragment header's identification). Without
  the scope, concurrent datagrams with the same ID from different VLANs or
  tunnels collide. Later fragments follow the table. Fragments that arrive
  before the first are held, within a byte and time budget, under the same
  scoped identity, until the decision exists. An entry lives until its
  datagram's fragments are all seen (offsets covered and the last fragment
  present, tracked without payload) or the core's fragment lifetime expires. A reused
  identity starts a new entry only after the old one ends, as the core's
  reassembly does; a first fragment arriving while an entry for the same
  identity is still open is a collision, and the remaining fragments of both
  datagrams take the unresolved outcome below. On expiry, or after a
  dispatcher restart that lost the table, they go to a deterministic fallback
  worker with an explicit coverage outcome (`fragment_route_unresolved`), and
  that worker records the datagram as incomplete. Reassembling in the
  dispatcher is the alternative, at the cost of payload state in the dispatcher.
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
