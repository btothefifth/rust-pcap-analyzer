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
  partly inside the observed registers is noted incomplete.
- The start address must come from a matched request or a separately attributed
  operator assertion, never from a read response alone. The wire decoder
  likewise never invents addresses for a read response
  ([semantics contract](../semantics/CONTRACT.md)).

The schema README describes it as "supplied in code; library only, pinned
sample". What is missing for an operator:

1. **No way in.** No file format reader, CLI flag or workbench setting reaches
   `Context::register_map`.
2. **Not applied automatically.** Nothing applies the model to paired
   transactions during a `pcap-product` or `pcap-depth` run.
3. **Device identity is the unit ID alone.** The same unit ID behind two server
   endpoints, or behind a gateway on two interfaces, is two devices.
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

- **Scope.** A map applies to (server endpoint, unit ID), optionally narrowed by
  capture point and interface.
- **Scope precedence.** A scope that names capture point and interface is more
  specific than one naming only one of them, which is more specific than one
  naming neither. For a transaction, the most specific matching scope wins.
  Two matching scopes of equal specificity, or two that each name a qualifier
  the other lacks (capture point on one, interface on the other), are
  ambiguous: the values stay uninterpreted with `map_scope_ambiguous`. Loading
  refuses two maps with identical scopes and overlapping intervals.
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
