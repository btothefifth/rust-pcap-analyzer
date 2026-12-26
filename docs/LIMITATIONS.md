# Capability and evidence limits

This page is about the analyzer of single files, `pcap-evidence`, and the evidence that it
gives. The Investigator, which keeps many files, has [limits of its own](product/INVESTIGATOR.md#workspace-lifetime-and-limits),
and so has [following a recorder](product/RECORDER.md#limits).
[Is it ready for production?](product/READINESS.md) says what was tried.

## Verification status

The local gate (`python3 scripts/check.py full`) runs on Linux x86-64 only;
Windows and macOS are untested since the workspace change, and hosted CI is
quota-limited and not an acceptance signal. One fuzz campaign, bounded
comparisons with tshark and mrtparse on public captures and MRT files, and
single-machine throughput and memory figures are recorded in
[STATUS](STATUS.md#measured). No independent
operator acceptance, performance SLO or independent security audit is claimed.

## Scope is explicit, not Wireshark/Arkime equivalence

Container support includes raw preservation of known/unknown metadata, not exhaustive
semantic decoding of every option/extension. Legacy PCAP versions other than 2.4 and
PCAPNG versions other than 1.0 are rejected. Readable anomalies in Evidence mode do
not make malformed structure acceptable. Salvage is an explicit bounded section-
search helper, not automatic repair, arbitrary packet resynchronization, or proof of
the skipped region. Compressed captures are not transparently decompressed.

Packet support is Ethernet with up to eight VLAN tags, SLL/SLL2, raw IP and
loopback, and unencrypted 802.11 data frames with or without radiotap, carrying
IPv4/IPv6 with TCP/UDP. ARP headers are read. MPLS, GRE, VXLAN and Geneve tunnels
are decoded up to four levels by default (`--tunnel-depth`). Encrypted, fragmented
or aggregated 802.11 frames, non-data frames and TLS decryption are not supported. This
analyzer makes no sessions of SCTP and ICMP (`pcap-index` does), and reads no HTTP and DNS
([`pcap-stream`](streaming/CONTRACT.md) does). The protocol catalog is not complete. Unsupported packets remain observations with a reason;
this does not decode them.

DNP3 support is passive framing/reconstruction: link CRCs, transport and application
fragments, headers, unsolicited handling and transaction candidates. A bounded subset
of standard object bodies is decoded by the root semantic parser and reused by the
workflow projection; see [DNP3 workflow coverage](DNP3_WORKFLOWS.md) for the explicit
layouts and regression boundary. This is not exhaustive object, qualifier, selector,
or device-semantic coverage. Configured-port UDP analysis is datagram-local; it does
not reorder, retransmit, or join separate UDP datagrams. Full IEEE 1815 semantics,
secure authentication and all vendor variations are not implemented. This is not an
interoperable DNP3 endpoint. Modbus common PDU shape and response consistency checks
do not establish every function/register/device semantic; unsupported function
semantics are explicitly marked.

## Offline inference is not endpoint truth

TCP generation assignment, idle boundaries and connection closure are conservative
inferences. Sequence windows do not prove a complete TCP state machine. No target OS
is guessed; first/last overlap policies are not advertised as Linux/Windows emulation.
Capturing midstream, missing SYN/FIN, simultaneous opens, NAT, reused tuples, clock
discontinuities and ambiguous delayed packets can prevent unique assignment. A
plausible generation is not proof of the endpoint's actual history. Once a
generation is closed, later payload, SYN, RST or unrelated non-SYN packets on the
same tuple are left unassigned until a new SYN provides an explicit generation
boundary. The only post-close exception is an exact final ACK for an observed
two-sided FIN teardown. This preserves ambiguity between a delayed packet and
tuple reuse.

IP fragment ID collisions and expiry are handled within bounded scope, not magically
resolved. IPv4/IPv6 overlap policies intentionally differ. The engine uses the
completing fragment's timestamp for reassembled transport processing, while each
original packet keeps its own raw timestamp for evidence matching.

Source packet identity is a content identifier, not a cryptographic attestation of
who captured the traffic. File offsets and digests alone do not establish chain of
custody. Test receipts do not confer attack attribution.

## Resource and storage envelope

The analyzer operates on an in-memory immutable snapshot. Default input is
256 MiB. Raising that limit does not raise every flow/segment/application
budget or turn the engine into streaming out-of-core analysis. The synchronous
container reader is separately streaming, but still bounded by configured input and
record limits. It has no database, no automatic spool and no parallel flow executor.
[`pcap-index`](index/CONTRACT.md) and [`pcap-stream`](streaming/CONTRACT.md) read a file in one pass
with bounded memory instead, and the Investigator uses them.

Limits bound logical work and selected payload sizes; object overhead, clones,
interval/provenance metadata, report trees and process runtime add memory/CPU. Final
JSON encoding is bounded, but its typed report tree already exists before encoding.
Allocation failure and pathological resource pressure are not eliminated by safe
Rust. Use OS-level memory/time limits for untrusted inputs until measured qualification.
No throughput/latency or zero-copy end-to-end claim is made.

Index build/load scans the source and canonical metadata. Only subsequent packet
lookup benefits from a verified in-memory index; timestamp searches currently scan
entries. The sidecar is a correctness-first source-bound projection, not a proven
large-scale performance improvement.

Generic `Write` output can be partial on I/O failure and must be discarded. Filesystem
publication requires a trusted stable destination parent and hard-link support.
It does not defend against an adversary concurrently replacing the parent namespace.
On non-Unix, directory-sync durability is not asserted. After a post-commit failure,
an output may already exist: inspect rather than silently overwrite/retry.

## Evidence and labeling

Test fixtures are synthetic; real captures and MRT files were used only for the
comparisons in STATUS and are not in the repository. The test inventory is not
proof of complete coverage, and a fuzz campaign without crashes says nothing about
defects its targets do not reach.

External labels correlate observed tuples/time spans. They do not prove attacks,
intent, attribution, success or a one-to-one attack/session relationship. Missing
exact timestamps are unresolved, not no-match. No numerical confidence estimate is
emitted because no calibration study exists.

## Release work still needed

Complete multi-platform checks next. Compare against independent tools on a
broader real corpus, adjudicating each divergence against the bytes and pinning it
as a synthetic test without weakening existing valid-neighbor tests. Conduct
measured workload and security qualification before exposing this parser as an
upload-facing service. New protocols and out-of-core processing require their own
criteria, implementations and proofs.
