# Compare a saved Arkime query with native evidence

Run `python3 -m tools.compare_arkime spec.json > comparison.json` from
the repository root. Supply saved files. This command has no Arkime client.
The comparison profile pins API version 7. It expects the field names below,
so record the exact Arkime build alongside your measurements.

## Prepare one query

Save the response to `/api/sessions` as a JSON array or a JSON object with
a `data` array. The CSV alternative uses `/api/sessions/csv` with the same
field names in the header. Request the fields in the example. Use `rootId`
to associate documents when the capture process split a connection.
Optional `network.community_id`, `vlan` and an operator-supplied `scope`
object narrow the match. Represent a VLAN stack as an ordered JSON array.
Use dotted names and the same JSON types for protocol fields on both sides.

For the same capture point and time window collect the native session
records from [committed runs](../index/CONTRACT.md). For a rotation,
concatenate the selected segments from all relevant members of the committed
chain. Keep one row per identity and member. Supply the matched query
population, including any sessions you want to check at the window edges.
Use a directory containing only copies of the files you intend to compare.
Paths resolve inside the directory containing the specification.

```json
{
  "api_version": "7",
  "settings": {
    "tcpTimeout": 480, "udpTimeout": 60, "tcpSaveTimeout": 480,
    "maxPackets": 10000, "freeSpaceG": "5%", "s3ExpireDays": null,
    "metadataOnly": false, "rules": []
  },
  "queries": [{
    "capture_point": "local",
    "arkime": "saved.json",
    "segments": "segments.ndjson",
    "parameters": {
      "expression": "", "length": 100, "bounding": "last", "strictly": false,
      "startTime": 1700000000, "stopTime": 1700000100,
      "fields": ["id", "rootId", "source.ip", "source.port", "destination.ip",
                 "destination.port", "ipProtocol", "firstPacket", "lastPacket"]
    }
  }]
}
```

Replace the settings and query with the values actually used. Native overlap
uses an inclusive start and exclusive stop in epoch seconds. The comparator
records possible range differences for first, last and strictly bounded
queries. Relative `date` queries need a saved absolute window to resolve
edges. Supply separate queries per capture point and verify that the saved
results include all pages.

The session match uses both endpoints, protocol, the first timestamp floored
to milliseconds and all supplied scope components. The report keeps every
candidate when time precision or missing scope prevents a unique match.
Two independent roots competing for the same native identity stay unresolved.
A linked root with several documents and one native identity is a split.
A merged root requires one unique native start for each distinct document
start, identical scope and nonoverlapping native intervals. A single long
record spanning distinct sessions still needs manual review. To compare decoded fields,
include `native_fields` keyed by native identity with the corresponding flat
`modbus.*` or `dnp3.*` fields. Missing fields and unequal values are separate
outcomes. CSV fields outside the normalized tuple and time columns are text.

## Sample packet content

An optional `samples` object on each query maps a native session identity to
an object like this one.

```json
{
  "manifest": "export/manifest.json", "export": "export/session.pcapng",
  "sources": {"1": "1.pcap", "2": "2.pcap"},
  "pcap": "arkime.pcapng", "positions": null
}
```

Use a [single-session export](../export/CONTRACT.md) and the original
capture members. The comparator checks the manifest digest of the export,
session membership, source hashes, object versions, record hashes and offsets,
and the packet bytes, original lengths and clocks. Archive the trusted
manifest independently. Files provided together cannot authenticate each
other. On the Arkime side save the entire connection with segments included
and record file positions where available. For missing packets supply
`{"unavailable":"expired"}` or the applicable retention reason.

The packet comparison counts copies of each content digest, original length
and timestamp. It reports the first occurrence of each unequal count.
Clock normalization floors both sides to the coarsest tick in the sample
after applying interface offsets. Matches that depend on rounding report
both raw clocks. Equal packet sets say nothing about order or decoding.

The input allowance is 128 MiB including repeated reads, with 100 queries,
10,000 rows per side per query, 100,000 candidate comparisons per query,
65,536 packets per export and a 16 MiB encoded report. Use smaller selections
if necessary.

## Deployment decision

Keep the decision open until the operator explains every query difference,
verifies or explains every sampled packet difference and supplies a cost
ceiling. Record seal-to-search p50, p95 and maximum, CPU seconds, peak RSS
and storage per GiB, plus requests and bytes per export for both systems.
The optional `measurements` object carries these operator figures unchanged.
Require p95 no slower than Arkime and costs within the agreed bound.
