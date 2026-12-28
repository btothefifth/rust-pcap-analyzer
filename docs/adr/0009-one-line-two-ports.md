# ADR 0009: One line that comes in on two ports

Status: accepted (2026-12-27). It builds part 7 of [ADR 0008](0008-what-is-certain.md).

## Context

A tap in a cable gives each direction of the line on a port of its own. A recorder then has two interfaces, or two
recordings, and each holds half of every connection. ADR 0001 keeps equal addresses on different interfaces apart, so
the halves stayed two connections, each with one side missing, and no request had its reply.

Equal addresses, ports, times or bytes on two interfaces do not prove one line. Two machines of the same make often
have the same addresses, and a copy of the same traffic has the same bytes.

## Decision

**Somebody says it.** The header of a capture chain can declare *lines*. A line has a number of its own and names two of
the declared interfaces as its two sides. Nothing else joins two interfaces, and an input without a line is read as before.

| Field | Meaning |
| --- | --- |
| `id` | The number under which the line appears in the scope of a connection, where an interface has its own number |
| `sides` | The two interfaces. Each carries one direction |
| `vlans` | Pairs of VLAN stacks, one for each side, that are the same network. Without a pair, only equal stacks belong together |
| `tolerance_ns` | How far apart the two halves of the same moment can be: the difference of the two clocks, and the length of a file if the files of two recordings come in turns. At most one hour |

**What it does.** A packet of a declared side gets the number of the line in the scope of its connection, and the VLAN
stack of the first side. All else goes the usual way: one ledger, one decoder, one correlator, one independent check.
Every packet keeps its interface, file, offset and time as they were recorded. Both sides go through the same
reconstruction, which orders each direction by its sequence numbers and a reply against its request by what the devices
acknowledged. The clocks of the two ports order nothing.

- A stack that a pair names for the other side only is not known here. Such a packet stays on its own interface.
- A connection on a line may be silent for the usual time and the tolerance before it ends.
- Whether a clock was set back is asked for each side.

**A wrong declaration gives nothing certain.** Each direction of a connection has to come in on one side, and the other
direction on the other side. If a replay shows it differently, or a reply came earlier than its request by more than the
tolerance, no pair of that connection is certain. The anomalies of the connection say why (`line_sides_disagree`,
`line_clocks_disagree`). Two unrelated lines and the same direction twice both look like that. The exported evidence names
the side of each packet, so whoever makes the evidence again from the packets asks the same question.

**Format.** A chain with lines has the schema `pcap-evidence.capture-chain.v2`, and its header digest has a domain of its
own. A chain without lines stays `v1`, byte for byte. So a declared line is another input, with other names for its
connections. Earlier snapshots, pins and cases keep the input that they name. A recorder says it with
`pcap-evidence.recorder.v2`, under a new name for the recording.

**Refused, with a reason:** a line with one interface twice, an interface in two lines, a number that an interface has,
two link types, a link type that has several devices in one interface, a VLAN stack twice for one side, a pair of equal
stacks, a tolerance of more than an hour.

**A hint is only a hint.** Without a declaration the program compares the connections of two interfaces of one input. If
those with one direction only fit together, it says how many, and shows the declaration that would join them. It applies
nothing.

**The same traffic twice.** A connection that is there with a VLAN mark and without one is named as a possible double
observation. Both stay, and neither counts as evidence for the other.

**A device is its address in its place.** The comparison with normal behavior, the device map and the gaps in both name a
device by the capture point, the interface or the line, the VLAN stack, the tunnel and the address. Packets that no
connection could take are placed in the same way, so a loss behind one port or tunnel is not a loss of the device with the
same address behind another.

## Alternatives

- **Map both interfaces to one logical interface.** The direction of a packet and the side it came in on would be
  lost, and with them the only way to notice a wrong declaration.
- **Join by address, Community ID, time or packet digest.** All of them can agree by chance or by copying.
- **Merge the two files before the import.** That needs trust in two clocks, and the bytes in the workspace would no
  longer be those of the recorder.

## Limits

- A long connection is divided by the order in which its packets were imported. If the files of two recordings come in
  turns and one file has more of its packets than a part can show, the halves of an exchange are in different parts, and
  it stays uncertain.
- A missing file of one side ends the connections of both.
- The time between a request and its reply comes from two clocks. It is as good as their difference.
