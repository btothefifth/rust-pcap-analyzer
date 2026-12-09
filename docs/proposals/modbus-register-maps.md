# Proposal: versioned, operator-supplied Modbus register maps

Design note for the draft pull request of the same name, which holds the
objectives and acceptance criteria. When the feature lands, its contract moves
into [MODBUS_TCP](../product/MODBUS_TCP.md) and this file is deleted.

## What exists today

The engineering-value half of this feature exists as library code, in
`crates/protocols/src/modbus/registers.rs`, tested by
`crates/protocols/tests/it/modbus_register_map.rs`:

- `DeviceMap` (`pcap-evidence.register-model.v1`): an identifier, one unit ID and
  register fields. Each field has a name, a zero-based protocol address, a scalar
  type (u16, i16, u32, i32, u64, i64, f32, f64), a word-order permutation, a
  byte swap within words, an exact rational scale and offset, and a unit.
- `apply_register_map` reports each field's raw wire bytes, its ordered bits and
  its interpretation: an exact rational for integers, and for floats a
  computation labelled as rounded. The report names the model's SHA-256 and the
  address basis, and states the physical-effect claims as false. A field only
  partly inside the observed registers, on either side, is noted incomplete
  (`model_field_not_fully_observed`) over the octets that were observed, and
  gets no value; the fields wholly inside are interpreted.
- The start address must come from a matched request or a separately attributed
  operator assertion, never from a read response alone. The wire decoder
  likewise never invents addresses for a read response
  ([semantics contract](../semantics/CONTRACT.md)).
- The transaction correlator accepts a register read (functions 3, 4 and 23)
  as compatible only when the response's byte count is twice the requested
  quantity (`crates/protocols/src/modbus/transaction.rs`). A unique request and
  response that disagree are still kept as one transaction, with status
  `rejected` and reason `inconsistent_response`
  (`crates/protocols/src/transaction.rs`), and the report lists
  `request_quantity` and `response_byte_count` as its disagreeing fields. It
  has no `read_mapping`, so it establishes no addresses.

The schema README describes it as "supplied in code; library only, pinned
sample". What is missing for an operator:

1. **No way in.** No file format reader, CLI flag or workbench setting reaches
   `Context::register_map`.
2. **Not applied automatically.** Nothing applies the model to paired
   transactions during a `pcap-product` or `pcap-depth` run.
3. **Device identity is the unit ID alone.** The same unit ID behind two server
   endpoints, behind a gateway on two interfaces, or behind one endpoint
   address on two VLANs or tunnel paths at the same interface, is two devices.
4. **One register space.** Holding registers (functions 3, 6, 16, 23) and input
   registers (function 4) are different address spaces, as are coils and
   discrete inputs. The model does not say which space a field belongs to.
5. **Overlaps are not checked.** Only duplicate names are refused; two fields
   claiming the same register are accepted.
6. **No labels or strings.** No enumeration labels, bit fields or packed ASCII
   strings.
7. **No versions over time.** No rule for which map version applies to a
   capture, so a map update silently changes old interpretations.

## First slice

The first slice makes the existing scalar model usable for real devices and
adds nothing the model does not already compute:

- **Scope.** A map applies to (server endpoint, unit ID) within a packet scope
  (#8): the logical observation scope (capture point, logical interface) plus
  VLANs and tunnel path, which reconstruction keys the session by. Two devices
  with the same endpoint, unit ID and time on different VLANs or tunnel paths
  stay separately interpretable. A map meant to span scopes says so
  explicitly: it declares which scope components it leaves open (for example
  every interface, VLAN and tunnel path at one capture point, or every scope).
  A map with neither a full scope nor that declaration is refused at load with
  `map_scope_undeclared`. The declaration is part of the matched scope that
  every interpretation records.
- **Scope precedence.** A map naming the full scope is the most specific.
  Among maps that leave components open, one whose fixed components include
  all of another's is more specific. For a transaction, the most specific
  matching scope wins. Two matching scopes of equal specificity, or two that
  each fix a component the other leaves open (capture point on one, interface
  on the other), are ambiguous: the values stay uninterpreted with
  `map_scope_ambiguous`. Loading refuses two maps with identical scopes and
  overlapping intervals.
- **Versions.** Each map version has an identifier, a SHA-256 and a validity
  interval in capture time, or is declared valid for all time. Intervals are
  half-open, `[start, end)` in exact `unix_ns`: a request at exactly `end`
  belongs to the next version.
- **Two register spaces.** Holding registers (functions 3, 6, 16 and 23) and
  input registers (function 4), because confusing them gives wrong values, not
  missing ones.
- **Validation.** Overlapping fields within one space, unknown types, a
  multi-word type without a word order, a zero denominator and an interval that
  ends before it starts are refused at load.
- **Fields.** The existing `Scalar` types, word order, byte swap, rational scale
  and offset, and unit. Nothing new.

## Numeric conversion

These are the existing model's semantics (`crates/protocols/src/modbus/registers.rs`),
stated so the interpretations can be checked:

- **Assembly.** Output word i comes from input word `word_order[i]`; within each
  word the bytes are swapped when `swap_bytes_in_word` is set. The result is
  read big-endian.
- **Integers** (u16, i16, u32, i32, u64, i64): the raw value is exact. The
  interpretation is the exact rational raw × scale + offset, reduced to lowest
  terms. Overflow of the 128-bit intermediate fails with a named limit error;
  nothing is rounded.
- **Floats** (IEEE 754 binary32 or binary64): the raw bits are authoritative.
  binary32 is widened exactly to binary64. The scaled value is computed in
  binary64 as raw × (scale numerator ÷ scale denominator) + (offset numerator ÷
  offset denominator), each operation rounded to nearest, and labelled
  `binary_float_with_rounding`. Decimal renderings are the shortest strings that
  round-trip. A non-finite raw value (NaN or infinity) has no scaled value.

Coils, discrete inputs, strings, bit fields and enumeration labels are a
follow-up, unless the pilot's devices need one of them.

## Which time selects the map

- **The request's time.** A transaction's map version is selected by the exact
  `unix_ns` of the first packet that contributes to the request. A write is
  interpreted at the moment it was sent, and a read's addresses come from the
  same request.
- **Unknown time.** When that packet has no timestamp, or its timestamp has no
  exact `unix_ns`, only a version declared valid for all time applies.
  Otherwise the values stay uninterpreted with the reason `map_time_unknown`.
- **A version change inside a transaction.** When the response's first packet
  falls in a different version's interval from the request's, the values stay
  uninterpreted with the reason `map_version_changed_within_transaction`, and
  both versions are named. Choosing either would guess which configuration the
  device used.
- **An untimed response.** A read response's values take the request's
  version only when the response's first packet has an exact `unix_ns` inside
  that version's interval. Without one, nothing shows that the response came
  under the request's version, so its values stay uninterpreted with
  `map_time_unknown`, unless the selected version is valid for all time. A
  request's written values depend only on the request's time.
- **Untimed packets never reach these rules over TCP today.** A TCP packet
  without an exact `unix_ns` raises the flow anomaly `packet_time_unavailable`
  (`core::tcp`), and both engines then treat the whole flow's context as
  ambiguous: its messages correlate as `ambiguous_stream_context`, a read is
  never paired, and its values get `address_not_established` before any map
  is selected. The two rules above are therefore tested at the map-selection
  step, given a paired transaction, and end to end only for that outcome.
  They take effect over TCP if the correlator later pairs across an untimed
  packet.
- **A timed response outside every version.** When the response's first
  packet has an exact `unix_ns` outside the request's version's interval and
  inside no other version's interval of the same scope, the values stay
  uninterpreted with `map_time_mismatch`, naming the request's version and the
  response's time. The response is not interpreted under the request's
  version, and the request's written values are unaffected. A test places a
  request in version 1's interval `[t0, t1)` with no version after it, and its
  response at `t1`: the read values get `map_time_mismatch`; with the response
  one nanosecond before `t1`, they are interpreted under version 1.
- **Scope first, then time; no fallback.** The most specific matching scope is
  chosen first, and only its versions are searched by time. When none of them
  is valid at the selection time, the result is `no_map_version`, naming that
  scope. Selection does not fall back to a less specific map that is valid
  then: an expired device map does not show that a general map describes the
  device. An operator who wants the general map to cover the gap gives the
  specific scope a version for that interval.
- **No match or two matches** leave values uninterpreted with a reason. There is
  no implicit "latest".

## Function 23 has two address paths

Function 23 (read/write multiple registers) reads from one start address and
writes to another. Today the transaction correlator records only the read half
(`Pdu::ReadWrite` becomes a read of `start` and `count` in
`crates/protocols/src/modbus/transaction.rs`). The response's values take their
addresses from the request's read start. The request's written values take
theirs from its write start, and need no response. The seed fixture shows both:
read start `0xabcd` (two registers, answered with `0x1234` and `0x5678`) and
write start 7 (one register, `0x9abc`).

## Overlay

Annotation is an overlay. Wire fields are byte-identical with and without a
map. Each interpretation is a derived evidence reference (field evidence
proposal) whose inputs are the decoded field, the pairing for read addresses,
the map's identifier, version and SHA-256, the scope that matched, the
selection time, and the conversion rule above.

## How others handle register meaning

- Zeek's log list includes `modbus_register_change.log`, which records changes
  to holding register values over time
  ([Zeek log files](https://docs.zeek.org/en/current/reference/zeekscript/log-files.html)).
  That is a value-history feature, not a map, and a natural consumer of this
  one once interpretations exist.
- Arkime's `modbus` parser exposes five fields
  ([Arkime protocols](https://arkime.com/protocols)); it does not interpret
  registers.
