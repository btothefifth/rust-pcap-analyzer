# Find a decoded value and its bytes

In a Rust analysis, open **Overview** and select a protocol in **Protocol
statistics**. The workbench opens **Packets & events** with that protocol
selected. Pick a message and expand **Decoded fields** in its inspector.

- **Filter** searches the run for the exact value and, where available, the
  same protocol tag. This starts a fresh search. Selecting another run clears
  the event filters, including values taken from the previous capture.
- **Bytes** opens the first page containing the field. When a field crosses
  packets, choose a contributing frame to see its part of the value.
  **Show entire event** restores the original highlights.
- A displayed scalar can lack a byte range. A candidate can be incomplete or
  ambiguous. Follow its evidence state and source spans before relying on it.

For a reproducible example, use the split MQTT fixture created by
[`scripts/test_browser.py`](../../scripts/test_browser.py). Under **mqtt**,
open the CONNECT message and find `fields.keep_alive_seconds`. The value
`60` spans frames 4 and 5. The two frame selections highlight `00` and `3c`
respectively. Filter by that value and change **Equals** to **Integer >**.
The same message should disappear.

## Build a display filter

Expand **Decoded field, endpoint & time** in the event table. The basic and
expanded controls must all match. The packet inspector has its own shorter
packet filter. Applying a display filter leaves the capture unchanged.

| Field path under the event's `data` | Comparison | Value |
| --- | --- | --- |
| `fields.keep_alive_seconds` | Integer ≥ | `60` |
| `questions.0.name` | Contains text | `example.test` |
| `metadata.neighbor_discovery.router_lifetime_seconds` | Is present | leave blank |
| `transport` | Equals | `udp` |

Use the exact names the decoder reports. A path has up to eight dot-separated
components, with ASCII letters, digits, underscores and hyphens. Index arrays
from zero. Paths and comparison values are each limited to 128 characters.
Presence includes a key with a null value. Equality, inequality and substring
tests use case-sensitive text for strings, integers and booleans. Missing
values, nulls and containers fail those comparisons. Ordered comparisons
use canonical signed decimal integers in the 128-bit range. This keeps clock
values exact even above the browser's safe integer range.

The IP and port must belong to the same endpoint in the event's session.
Time bounds use inclusive Unix nanoseconds. One contributing packet must
satisfy both bounds. Paging keeps the applied controls. A field page examines
up to 1,000 candidates within an 8 MiB allowance including room for response
metadata and returns up to 200 matches. **Next** can appear on a page
with zero matches. Continue until it is disabled. A single event too large
to inspect within the allowance produces an error.

## What the numbers count

The table counts a linked frame and its full captured length once for each
protocol, even when several messages point to the same frame. Rows can share
frames. Adding the rows overstates the size of the capture. Selections include
ambiguous results and port hints. A selection alone cannot open a tagged
message. The TCP and UDP rows also count transport observations that carry
the name in `data.transport`.

The scan stops before splitting an event at 20,000 events, 20,000
protocol-to-frame references, 100 protocol names or the SQLite work limit.
A notice identifies partial statistics. The older event totals have a
separate work budget. Both reads share one committed database snapshot.
The field preview visits up to 512 entries at eight levels and displays up to
128 rows. Byte links require a supported reported range and use the original
packet offsets. The inspector limits mapping to 32 frames and 4,096 spans.

## Comparison with other tools

| Workflow | Available here | Remaining differences |
| --- | --- | --- |
| [Wireshark display filters](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html) and [protocol hierarchy](https://www.wireshark.org/docs/wsug_html_chunked/ChStatHierarchy.html) | Packet inspection, protocol totals, one decoded-field condition, source-byte highlighting, session and time selection | The table is flat. It lacks the full expression language, recursive dissector tree and breadth of protocol plugins. |
| [Arkime session search](https://arkime.com/) | Local indexed sessions, endpoint and time predicates, event filtering, selected packet retrieval and [saved observations](INTEROP.md) | Arbitrary field conditions scan bounded pages locally. Distributed field indexes, cluster retention and multi-user Viewer operation are outside this path. |
| [Zeek logs](https://docs.zeek.org/en/current/reference/logs/index.html) | [Live events](LIVE_CAPTURE.md), capture replay, selected protocol and transaction fields, saved connection observations | The local recorder has finite runs. Zeek scripting, distributed workers, file analysis and the full families of service logs remain separate capabilities. |

The [protocol matrix](../PROTOCOL_MATRIX.md) distinguishes capture readers
from standalone analysis. [Field comparisons](SERVICE_FIELDS.md#compare-decoded-fields)
and the [observer study](OBSERVERS.md) measure different things. Matching
a selected field does not establish session equivalence across tools.
