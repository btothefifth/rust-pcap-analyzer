# IEC 61850 GOOSE and sampled values

The industrial link readers use EtherTypes `0x88b8` and `0x88ba`, including
the Ethernet path's supported VLAN tags. They consume the declared APDU,
including its eight-byte header. Ethernet padding stays outside the
observation. The high bit of the first reserved word is reported separately
as `header_simulation`. Other nonzero reserved bits leave the extension
unsupported. Standalone depth stops at the header in that case.

## Reading the fields

Both readers use `product-framing/3`. The ordered `iec61850_fields` array
preserves each BER field's name, class, tag, construction bit and value.
`start..end` covers the encoded element. `value_start..value_end` covers
only its contents. Both half-open ranges use the first APPID octet as
offset zero. Nested entries use the same coordinates. Follow the event's
evidence spans to locate those bytes in a capture.

- **GOOSE** exposes time allowed to live in milliseconds, state and
  sequence numbers, configuration revision, explicitly encoded simulation
  and commissioning flags, and event time. The dataset count compares
  direct children of `all_data` with the declared number of entries. Arrays
  and structures retain their nesting. The product report gives leaf
  types, lengths and SHA-256 digests. A missing defaulted Boolean has no
  wire observation.
- **Sampled values** compares `asdu_count` with the observed number of
  application service data units (ASDUs). Each ASDU keeps its own
  sample counter, configuration revision, synchronization code, optional
  reference time, sample rate and mode where present. Counter and rate
  fields are two octets, the revision four, synchronization and mode one
  each. Both projections flag an absent synchronization field
  as incomplete. The sequence data has a byte length and SHA-256 digest.
  A dataset model is needed to interpret channels, engineering units
  or measurement quality.
- **UTC fields** preserve integral seconds, the exact 24-bit binary
  fraction and the quality octet. The quality bits report leap-second
  knowledge, clock failure, clock not synchronized and the five-bit
  accuracy code. The legacy `clock_synchronized` field is the inverse
  of the unsynchronized bit. These indications cannot establish clock
  accuracy or synchronization between senders.

Product identifiers and unknown fields carry lengths and SHA-256 digests.
The capture still contains the original bytes. Opt-in depth retains its
existing hex identifiers, known MMS Data values and SV sample octets.
Both views mark unsupported MMS Data leaves as `unknown_data` and report
`goose_data_choice_or_shape` while retaining their siblings. This includes
nine-octet unsigned values without a leading zero and bit strings with
invalid unused-bit counts or nonzero padding. Depth also exposes exact spans for
the seconds, fraction and quality components of each timestamp.

The product BER reader admits one definite-length application element,
up to 1,024 elements including the root and at most 17 levels. Standalone
depth uses the [depth budgets](DEPTH_CONTRACT.md) and also accepts
constructed indefinite encodings. Both readers check the same primitive
and constructed forms, counter bounds and field widths. Missing fields,
duplicates, unexpected order, unsupported forms and count disagreements
remain explicit. A duplicate scalar or sequence that would produce two
values for a single product field fails framing. Depth retains duplicate
observations and withholds a count comparison when either side is
ambiguous.

## Evidence and limits

The public IEC catalogue identifies the applicable mappings in
[IEC 61850-8-1, edition 2.1](https://webstore.iec.ch/en/publication/66585)
and [IEC 61850-9-2, edition 2.1](https://webstore.iec.ch/en/publication/66549).
The generic encoding reference is
[ITU-T X.690](https://www.itu.int/rec/T-REC-X.690-202102-I/en).
The IEC [fixed-length encoding discussion](https://iec61850.tissue-db.com/tissues/1573)
explains why the GOOSE integer reader permits leading zero padding within
its width bounds.

Public implementation references for field layout include Wireshark's
[GOOSE](https://raw.githubusercontent.com/wireshark/wireshark/master/epan/dissectors/asn1/goose/goose.asn)
and [SV](https://raw.githubusercontent.com/wireshark/wireshark/master/epan/dissectors/asn1/sv/sv.asn)
ASN.1 descriptions and libIEC61850's
[SV field widths](https://raw.githubusercontent.com/mz-automation/libiec61850/master/src/sampled_values/sv_subscriber.c)
and [timestamp flags](https://raw.githubusercontent.com/mz-automation/libiec61850/master/src/iec61850/common/iec61850_common.c).
Full edition and conformance review remain open. The reports describe
individual frames. They establish no publisher identity, cryptographic
verification, counter continuity, subscriber state or physical effect.
