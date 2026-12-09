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

## Design sketch

`register-model.v2` keeps every v1 field and adds:

- an address space per field;
- a device scope: server endpoint, unit ID and, optionally, capture point and
  interface;
- enumeration labels and bit fields;
- strings with stated byte order;
- a map version with a validity interval in capture time.

Validation refuses overlapping fields within one space. The file is read at one
boundary module into typed values (ARCHITECTURE "typed in, JSON out").

Selection is explicit. An operator either names a map version, or a capture's
times fall inside exactly one version's validity interval. Two matches, or none,
leave the values unannotated with a reason. There is no implicit "latest".

Annotation is an overlay. Wire fields are byte-identical with and without a
map, and each annotation names the map identifier, version and SHA-256.
