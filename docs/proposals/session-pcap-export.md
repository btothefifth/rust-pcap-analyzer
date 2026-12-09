# Proposal: export exactly a session's packets from their original objects

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into the product docs and this file is deleted.

## What exists today

- **Writers.** `core::writer` has a classic `PcapWriter` (one link type,
  microsecond or nanosecond magic) and a `PcapNgWriter` whose interfaces declare
  their own timestamp resolution and offset; a packet whose clock does not match
  its interface is refused. Classic writing rejects sub-microsecond loss in the
  microsecond format ([FORMAT](../FORMAT.md)). `copy_exact` copies a whole
  validated capture; nothing exports a chosen set of packets.
- **One packet at a time.** `pcap-evidence packet --index … --frame N` returns
  one packet through a verified `PCIDX001` sidecar.
- **Index verification reads the whole source.** `VerifiedIndex::load` rebuilds
  the index from the source and compares encodings. That is the right check for
  a local file. For an object read over a network, paying a full read for each
  export defeats the point of an index.
- **An independent reader exists.** `tools/evidence/containers.py` parses PCAP
  and PCAPNG without the Rust code, and `tools/evidence/differential.py` already
  uses it as the exact-packet comparison.

## Trust basis for a range read

An index run reads the whole object once, binds it to its source SHA-256 and the
object version, and records each packet's SHA-256 in a sealed per-capture
artifact named by the ingestion receipt. An export then:

1. resolves the session through that artifact, not through search documents,
   which are a mutable projection;
2. reads only the listed records by byte range from the named object version;
3. re-parses each record header and checks the packet bytes against the
   recorded hash before writing anything.

So a changed object, a wrong version or a corrupted range fails the export. What
this does not cover: an adversary who can rewrite both the sealed artifact and
the receipt. The receipt's own storage is the trust anchor, and the product docs
must say so.

## Output rules

- PCAPNG is the default. Each source interface (per member, with its link type,
  snap length, resolution and offset) becomes one output interface, so clocks
  are written exactly as captured.
- Classic PCAP is written only when it loses nothing: one link type and
  timestamps representable in the chosen magic. Otherwise the export is refused,
  not converted.
- Packets are written in chain-member order, then record order. A manifest
  (sidecar JSON, versioned) lists each output packet's origin: object identity,
  source SHA-256, frame and record offset.
- IP fragments and tunnel outer packets are written as captured. Packets whose
  session assignment is ambiguous are listed in the manifest and left out unless
  an explicit flag includes them.
- Output goes through the no-overwrite publisher; a failed export publishes
  nothing.
