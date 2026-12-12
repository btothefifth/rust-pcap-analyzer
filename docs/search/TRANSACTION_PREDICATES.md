# Modbus transaction predicates

A structured filter tests **one register item** at a time. Conditions in
one object must all hold for that item. This filter matches writes above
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
| `operation`, `space` | `read` or `write`, and `holding_register` or `input_register` |
| `value`, `address`, `starting_address`, `transaction_id`, `server_port` | JSON integer from 0 through 65535. Addresses are zero-based. |
| `unit_id`, `source_function` | JSON integer from 0 through 255 |
| `member`, `ordinal`, `flow`, `transaction`, `section`, `interface`, `link_interface` | Unsigned 32-bit JSON integer |
| `revision`, `frame`, `first_frame` | Positive decimal string. The first frame is in export order. |
| `request_time_ns`, `response_time_ns` | Signed decimal string in Unix nanoseconds |
| `epoch`, `session`, `analysis_key`, `map_sha256` | Lowercase SHA-256 hex |
| `pairing_status`, `pairing_reason`, `address_basis` | Exact value from the wire row |
| `map_id`, `map_version`, `map_name`, `map_unit`, `map_status`, `map_reason`, `map_conversion` | Exact text in the attached interpretation |
| `map_value` | A number or decimal or rational string, such as `"1/3"` |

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
`unknown_predicate` count items. The other counts refer to sessions.
A projected session can have no rows and still have undecoded regions.
Repeated reasons count separately for distinct regions. The summary lists
each reason once. Pending, unavailable or stale candidates, undecoded
regions and exhausted budgets make coverage incomplete. Unknown times and
unknown item predicates have their own counts even when every candidate
was evaluated.
