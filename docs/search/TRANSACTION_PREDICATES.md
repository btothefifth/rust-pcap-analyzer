# Modbus transaction predicates

A structured filter tests **one row** at a time. By default a row is one
register or coil item. With `"relation": "exchanges"` it is one request and
its response. The rows of [DNP3 and IEC 104](POINTS.md#conditions) have fields of their own. Conditions in one object must all hold for that row. This filter matches writes above
2500 at address 100 for unit 1 on a particular server and VLAN.

```json
{
  "operation": "write",
  "address": 100,
  "value_gt": 2500,
  "server": "192.0.2.2",
  "server_port": 502,
  "unit_id": 1,
  "vlan": 10
}
```

The fixture has three hits. They are an FC6 request, the second word of an
FC16 request, and the write half of an FC23 request. The FC23 read half
has its own address and operation. A write is an observed request. It
does not establish whether the device applied the change.

## Fields and literals

Use a bare name or `_eq` for equality and `_ne` for inequality. Numeric
fields also accept `_lt`, `_le`, `_gt` and `_ge`.

| Fields | Literal |
| --- | --- |
| `operation` | `read` or `write`. Exchanges also have `read_write` (FC23) and `other`. |
| `space` | `holding_register`, `input_register` or `coil`. Exchanges also have `discrete_input`. |
| `outcome` | `answered`, `exception`, `candidate`, `open`, `unanswered`, `answered_later`, `no_response_expected`, `no_request`, `asked_earlier`, `ambiguous` or `unresolved`. [What they mean](TRANSACTIONS.md#what-became-of-a-request). A request without a reply is `open` or `unanswered`. |
| `reply` | `accepted` or `exception`. What the reply says, also if it is not certain which request it answers. |
| `role` | `request` or `response`. Exchanges only. A response has a row of its own if its request was not captured or is [far before it](TRANSACTIONS.md#long-connections). |
| `value`, `address`, `starting_address`, `transaction_id`, `server_port` | JSON integer from 0 through 65535. Addresses are zero-based. |
| `unit_id`, `source_function`, `exception_code` | JSON integer from 0 through 255 |
| `client`, `client_port` | IP address, and a JSON integer from 0 through 65535. Exchanges only. |
| `covers` | JSON integer from 0 through 65535. Matches a request whose read or write range includes this address. Equality only. Exchanges only. |
| `member`, `ordinal`, `flow`, `transaction`, `section`, `interface`, `link_interface` | Unsigned 32-bit JSON integer |
| `revision`, `frame`, `first_frame` | Positive decimal string. The first frame is in export order. |
| `time_ns`, `request_time_ns`, `response_time_ns` | Signed decimal string in Unix nanoseconds. `time_ns` is that of the message itself: for a value the request that wrote it or the reply that read it, and for an exchange the message that `role` names. |
| `epoch`, `session`, `analysis_key`, `map_sha256` | Lowercase SHA-256 hex |
| `pairing_status`, `pairing_reason`, `address_basis` | Exact value from the wire row. `address_basis: earlier_request` finds the values of [late replies](TRANSACTIONS.md#long-connections) whose request is in another part. |
| `association` | `verified`, `candidate`, `ambiguous` or `none`. [How sure it is](TRANSACTIONS.md#how-sure-a-reply-is) that the reply belongs to the request. |
| `framing` | `verified` or `candidate`. How sure it is where the message begins. |
| `map_id`, `map_version`, `map_name`, `map_unit`, `map_status`, `map_reason`, `map_conversion` | Exact text in the attached interpretation |
| `map_value` | A number or decimal or rational string, such as `"1/3"` |

The fields `value`, `address`, `address_basis`, `starting_address`,
`ordinal`, `member`, `frame` and every `map_` field describe one item.
A search over exchanges refuses them.

A coil item comes from a write (FC5 or FC15) and has the value 0 or 1.
Reads of coils and discrete inputs, FC22 masks and all other functions
appear as exchanges only.

A write row repeats the request. Its `outcome` says whether the device
answered, rejected it with `exception_code`, or was never seen to respond.
If a reply fits but may belong to another request, `outcome` is `candidate`, and `reply` and
`exception_code` say what is in it.
`answered_later` means that the reply came so long after the request that it has a row
of its own. `unresolved` means that nobody can say: there is a gap or a conflict, or
several requests with the same number waited for such a late reply.

`server` is a literal IP address. `vlan` matches a single VLAN tag exactly.
Use `vlans` for the full ordered tag stack and `tunnel_path` for the ordered
list of tunnel labels. `scope` matches the complete packet scope object,
including its section, logical interface, link interface, VLANs and tunnel
path. `capture_point` is the declared name or the lone source's object
identity. For an exact device match, pass `device` with `capture_point`,
`scope`, `server` (an object with `address` and `port`) and `unit_id`.

A mapped interpretation joins at its starting register. Integer conversions
compare exact fractions. Use a string for a decimal that must retain every
digit. A JSON float has already rounded during parsing. Float conversions
compare binary64 values and carry `binary_float_with_rounding`. Map predicates
leave the wire value untouched.

## Unknown values and coverage

Combine filters using `and` or `or` with a nonempty array, or `not` with a
single filter object. An empty object matches every item. A missing value,
such as an unpaired read address or a NaN's absent scaled value, yields
unknown even under negation. A false conjunct or a true disjunct decides the
result despite another unknown term. Only true items are returned.

The filter is limited to 16 KiB of compact JSON, 64 terms including boolean
operators, and eight levels of nesting. All literals are validated before
execution. An out-of-range wire integer gives `query_literal_out_of_range`.

[Coverage](../schemas/search-coverage.v1.schema.json) names the session,
epoch, revision, analysis key and input receipts. `matched` and
`unknown_predicate` count items. `verified_pairs`, `candidate_pairs` and `ambiguous_pairs` say
how many of the matched ones have a reply of each kind (`association`). The other counts refer to
sessions.
A projected session can have no rows and still have undecoded regions.
One is `protocol_ambiguous`: the content looks like Modbus on a port that is
not set for it, and the other port is set for DNP3 or IEC 104. Another one is
`ambiguous_excluded`: a client used its port again, and by their numbers some packets
could belong to the old connection or to the new one. They are decoded in neither.
Repeated reasons count separately for distinct regions. The summary lists
each reason once. Pending, unavailable or stale candidates, undecoded
regions and exhausted budgets make coverage incomplete. Unknown times and
unknown item predicates have their own counts even when every candidate
was evaluated.

A search can do all of its work and still leave doubts, so `completeness` answers five questions
apart. Each is `complete` or `incomplete`:

| Field | It is `complete` if |
| --- | --- |
| `execution` | every selected session was searched and no limit stopped the search |
| `decoding` | each of them could be decoded in full, and no declared capture file is absent |
| `predicate` | each item could be compared with the whole filter |
| `association` | no matched row has a reply that is a `candidate` or `ambiguous` |
| `capture` | nothing was [left out](TRANSACTIONS.md#what-is-in-no-session) that is in no TCP session, and the chosen time was recorded |

`coverage` is `complete` if `execution`, `decoding` and `capture` are. A search that asks only for `verified` replies has
a complete `association`, because what it leaves out does not match.
