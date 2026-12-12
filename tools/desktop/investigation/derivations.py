"""Recompute transaction identities from their typed outputs and ordered inputs.

The v1 evidence-reference encoding is independent of the JSON representation.
This checks consistency, including span bytes where available. It does not run
the producer, infer missing observations, or establish the truth of a result.
"""

import hashlib
import math
import struct
from fractions import Fraction
from ipaddress import ip_address

from tools.research.contract import decode_json

from .common import MAX_DOC, Problem

_MALFORMED = (
    KeyError,
    AttributeError,
    ValueError,
    IndexError,
    TypeError,
    ArithmeticError,
    struct.error,
)
_REF = "pcap-evidence.evidence-ref.v1"
_PLAIN = "pcap-evidence.transaction-evidence.v1"
_MAPPED = "pcap-evidence.transaction-evidence.v2"
_KINDS = {"field": 1, "undecoded": 2, "pairing": 3, "interpretation": 4, "address": 5}


def _check(ok, field):
    if not ok:
        raise Problem(
            "derived_mismatch", "bundle.json", "check_package", layer="derived", field=field
        )


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _domain(name):
    return name.encode() + b"\x00"


def _hex(value, size=32):
    raw = bytes.fromhex(value)
    _check(len(raw) == size and raw.hex() == value, "hex")
    return raw


def _number(value, size=4):
    _check(type(value) is int, "integer")
    return value.to_bytes(size, "little")


def _decimal(value, signed=False):
    number = int(value)
    _check(str(number) == value, "decimal")
    return number.to_bytes(8, "little", signed=signed)


def _text(value):
    data = value.encode()
    return _number(len(data)) + data


def _span(ref, records):
    obj = ref["object"]
    wire = bytearray([1, 0, obj is not None])
    if obj is not None:
        for tag in ("store", "key", "version"):
            _check(1 <= len(obj[tag].encode()) <= 4096, "object")
            wire += _text(obj[tag])
    wire += _hex(ref["source_sha256"]) + _number(ref["member"])
    wire += _decimal(ref["frame"]) + _decimal(ref["record_offset"])
    wire += _number(ref["record_length"]) + _hex(ref["record_sha256"])
    wire += _number(ref["data_offset"]) + _number(ref["packet_offset"]) + _number(ref["length"])
    wire += _hex(ref["bytes_sha256"])
    start = ref["data_offset"] + ref["packet_offset"]
    stop = start + ref["length"]
    _check(ref["frame"] != "0" and start < stop <= ref["record_length"], "span")
    _check(int(ref["record_offset"]) + ref["record_length"] < 1 << 64, "record_offset")
    original = records.get((ref["member"], ref["frame"]))
    if original is not None:
        _check(len(original) == ref["record_length"], "record_length")
        _check(_sha(memoryview(original)[start:stop]) == ref["bytes_sha256"], "bytes_sha256")
    return wire


def span_digest(ref):
    """Compute the v1 span ID from its coordinates and hashes, ignoring any stored ID."""
    try:
        _check(ref.get("schema", _REF) == _REF and ref.get("type", "span") == "span", "span")
        return _sha(_domain(_REF) + _span(ref, {}))
    except Problem:
        raise
    except _MALFORMED as exc:
        raise Problem(
            "derived_mismatch", "bundle.json", "check_package", layer="derived", field="span"
        ) from exc


def _derived(ref):
    wire = bytearray([1, 1, _KINDS[ref["kind"]]])
    wire += _text(ref["component"]) + _text(ref["version"]) + _hex(ref["profile_sha256"])
    wire += _number(len(ref["inputs"]))
    for key in ref["inputs"]:
        wire += _hex(key)
    model = ref["model"]
    wire.append(model is not None)
    if model is not None:
        _check(ref["kind"] == "interpretation", "model")
        wire += _text(model["id"]) + _text(model["version"]) + _hex(model["sha256"])
        wire += _text(model["scope"]) + _text(model["time_rule"])
    wire += _number(len(ref["parameters"]))
    previous = ""
    for parameter in ref["parameters"]:
        name = parameter["name"]
        _check(previous < name, "parameter_order")
        wire += _text(name) + _text(parameter["value"])
        previous = name
    wire += _hex(ref["output_sha256"])
    return wire


def _field_value(kind, value):
    if kind == "unsigned":
        if type(value) is int:
            _check(value <= 0xFFFFFFFF, "unsigned")
            return _number(value, 8)
        _check(int(value) > 0xFFFFFFFF, "unsigned")
        return _decimal(value)
    if kind == "signed":
        return _decimal(value, signed=True)
    if kind == "boolean":
        _check(type(value) is bool, "boolean")
        return bytes([value])
    if kind == "wire_milliseconds_48":
        return _decimal(value)
    if kind == "relative_milliseconds_16_unresolved":
        return _number(value, 2)
    if kind == "octets_sha256":
        return _decimal(value["length"]) + _hex(value["sha256"])
    size = {"ieee754_binary32_bits": 4, "ieee754_binary64_bits": 8}[kind]
    return _hex(value, size)[::-1]


class _References:
    def __init__(self, rows, records):
        _check(isinstance(rows, list) and 1 <= len(rows) <= 4096, "references")
        self.refs = {}
        self.used = set()
        self.params = {}
        # An untrusted list can repeat near-identical windows over one large record.
        remaining = 4 * MAX_DOC
        for row in rows:
            key = row["sha256"]
            _check(row["schema"] == _REF and key not in self.refs, "reference")
            if row["type"] == "span":
                remaining -= row["length"]
                _check(remaining >= 0, "span_bytes")
                wire = _span(row, records)
            else:
                _check(row["type"] == "derived", "type")
                wire = _derived(row)
                self.params[key] = {p["name"]: p["value"] for p in row["parameters"]}
            _check(_sha(_domain(_REF) + wire) == key, "reference_sha256")
            self.refs[key] = row

    def witnesses(self, keys):
        for key in keys:
            _check(self.refs[key]["type"] == "span", "witness")
            self.used.add(key)

    def result(self, row, kind, inputs, output):
        key = row["reference"]
        ref = self.refs[key]
        _check(ref["kind"] == kind and ref["inputs"] == inputs, kind + "_inputs")
        _check(ref["output_sha256"] == _sha(output), kind + "_output")
        self.used.add(key)
        return self.params[key]


def _packets(bundle, refs, records):
    packets = {(p["member"], p["frame"]): p for p in bundle["packets"]}
    _check(len(packets) == len(bundle["packets"]), "duplicate_packet")
    offsets = {}
    for ref in refs.refs.values():
        if ref["type"] == "span":
            key = ref["member"], ref["frame"]
            _check(offsets.setdefault(key, ref["data_offset"]) == ref["data_offset"], "data_offset")
            _check(
                ref["packet_offset"] + ref["length"] <= int(packets[key]["captured_length"]),
                "packet_offset",
            )
    for key, packet in packets.items():
        raw = packet["hex"]
        _check((raw is None) == bundle["payload_bytes_omitted"], "payload_bytes_omitted")
        if raw is not None:
            data = _hex(raw, int(packet["captured_length"]))
            if key in records and key in offsets:
                start = offsets[key]
                _check(records[key][start : start + len(data)] == data, "packet_hex")


def _pairing(bundle, refs):
    observations = bundle["observations"]
    by_range = {}
    for row in bundle["undecoded"]:
        (index,) = row["ranges"]
        _check(type(index) is int and 0 <= index < len(observations), "ranges")
        _check(index not in by_range, "duplicate_range")
        by_range[index] = row
    inputs = []
    causes = {
        "missing": "missing_capture_bytes",
        "conflicting": "conflicting_capture_bytes",
        "truncated": "truncated_capture_record",
    }
    for i, obs in enumerate(observations):
        witnesses = obs["witnesses"]
        refs.witnesses(witnesses)
        inputs.extend(witnesses)
        status = obs["status"]
        if status in causes:
            _check(by_range[i]["reason"] == causes[status], "reason")
        if status == "missing":
            _check(not witnesses, "gap")
            witnesses = [
                key
                for j in (i - 1, i + 1)
                if 0 <= j < len(observations) and observations[j]["direction"] == obs["direction"]
                for key in observations[j]["witnesses"]
            ]
        else:
            _check(witnesses and status in ("observed", "conflicting", "truncated"), "witnesses")
        if i in by_range:
            row = by_range[i]
            params = refs.result(row, "undecoded", witnesses, row["reason"].encode())
            _check(row["direction"] == obs["direction"], "direction")
            _check(params["reason"] == row["reason"], "reason")
            for name in ("direction", "offset", "length"):
                _check(params[name] == str(obs[name]), name)
            inputs.append(row["reference"])
    pair = bundle["pairing"]
    output = _domain("pcap-evidence.pair.v1") + pair["status"].encode() + pair["reason"].encode()
    params = refs.result(pair, "pairing", inputs, output)
    _check(
        params["flow"] == bundle["flow"] and params["candidate"] == bundle["transaction"], "flow"
    )
    _check(params["protocol"] == bundle["protocol"] and params["basis"] == pair["reason"], "basis")
    boundaries = {f"boundary_{i}": reason for i, reason in enumerate(pair["boundaries"])}
    _check({k: v for k, v in params.items() if k.startswith("boundary_")} == boundaries, "boundary")
    return pair["reference"] if pair["status"] == "paired" else None


def _fields(bundle, refs, pair):
    bases = {}
    words = {}
    for row in bundle["fields"]:
        key, name, role = row["reference"], row["name"], row["role"]
        refs.witnesses(row["witnesses"])
        params = refs.params[key]
        _check(row["status"] == "observed" and row["witnesses"], "field")
        _check(params["name"] == name and params["role"] == role, "field_name")
        kind = params["value_type"]
        value = _field_value(kind, row["value"])
        refs.result(
            row,
            "field",
            row["witnesses"],
            _domain("pcap-evidence.field.v1") + kind.encode() + value,
        )
        if bundle["protocol"] == "modbus" and role == "request":
            if name in ("read_start_zero_based", "starting_address_zero_based"):
                bases["response"] = row["value"], key, 0
            if name in ("write_start_zero_based", "starting_address_zero_based"):
                bases["request"] = row["value"], key, 0
            if name == "address_zero_based":
                bases["direct"] = row["value"], key, 0

        address = row["address"]
        basis = row["address_reference"]
        if name == "register_u16" and role in bases and (role == "request" or pair is not None):
            base, start, ordinal = bases[role]
            _check(address == base + ordinal and address <= 65535, "address")
            inputs = [start, pair] if role == "response" else [start]
            params = refs.result(
                {"reference": basis},
                "address",
                inputs,
                _domain("pcap-evidence.address.v1") + _number(address),
            )
            _check(params == {"role": role, "ordinal": str(ordinal)}, "ordinal")
            bases[role] = base, start, ordinal + 1
        else:
            _check(address is None and basis is None, "unexpected_address")
        if name == "wire_value" and role == "request" and "direct" in bases:
            address, basis, _ = bases["direct"]
        if name in ("wire_value", "register_u16"):
            words[key] = role, address, basis, row["value"]
    return words


def _optional(value):
    return b"\x00" if value is None else b"\x01" + _number(value)


def _ip(address):
    ip = ip_address(address)
    return bytes([ip.version]) + ip.packed


def _hop(hop):
    kind = hop["kind"]
    tag = {"wlan": 1, "mpls": 2, "gre": 3, "vxlan": 4, "geneve": 5}[kind]
    wire = bytes([tag])
    if tag == 1:
        return wire + _hex(hop["bssid"].lower(), 6)
    if tag == 2:
        return wire + bytes([len(hop["labels"])]) + b"".join(_number(int(n)) for n in hop["labels"])
    if tag == 3:
        wire += _optional(None if hop["key"] is None else int(hop["key"]))
    else:
        wire += _number(hop["vni"])
    return wire + b"".join(sorted(_ip(a) for a in hop["outer"]))


def _scope(scope):
    # Some scope components are decimal strings in the rendered match.
    point, interface, vlans, tunnel = (
        scope[k] for k in ("capture_point", "interface", "vlans", "tunnel_path")
    )
    mask = sum(1 << i for i, arg in enumerate((point, interface, vlans, tunnel)) if arg != "*")
    wire = bytearray([mask])
    if point != "*":
        wire += _text(point)
    if interface != "*":
        link = interface["link_interface"]
        wire += _number(interface["section"]) + _number(interface["interface"])
        wire += _optional(None if link is None else int(link))
    if vlans != "*":
        wire.append(len(vlans))
        for vlan in vlans:
            wire += _number(int(vlan), 2)
    if tunnel != "*":
        wire.append(len(tunnel))
        for hop in tunnel:
            wire += _hop(hop)
    return wire


def _map_digest(model):
    """The model reference pins a typed version within the supplied file."""
    wire = bytearray([2])
    wire += _text(model["identifier"]) + _text(model["version"])
    wire += _ip(model["server"]["address"]) + _number(model["server"]["port"], 2)
    wire += _number(model["unit_id"], 1) + _scope(model["scope"])
    validity = model["validity"]
    wire.append(validity != "all_time")
    if validity != "all_time":
        for key in ("start_unix_ns", "end_unix_ns"):
            wire += int(validity[key]).to_bytes(16, "little", signed=True)
    for space in ("holding", "input"):
        wire += _number(len(model[space]))
        for field in model[space]:
            wire += _text(field["name"]) + _number(field["address"], 2) + _text(field["type"])
            wire += bytes(int(i) for i in field.get("word_order", ["0"]))
            wire.append(field["swap_bytes_in_word"])
            for prefix in ("scale", "offset"):
                wire += _decimal(field[prefix + "_numerator"], signed=True)
                wire += _decimal(field[prefix + "_denominator"])
            wire += _text(field["unit"])
    return _sha(_domain("pcap-evidence.register-model.v2") + wire)


def _reading(row, field, values):
    order = [int(i) for i in field.get("word_order", ["0"])]
    _check(
        sorted(order) == list(range(len(values))) and row["address"] == field["address"],
        "word_order",
    )
    endian = "little" if field["swap_bytes_in_word"] else "big"
    data = b"".join(values[i].to_bytes(2, endian) for i in order)
    _check(data.hex() == row["raw_bits"], "raw_bits")
    scale, denominator = int(field["scale_numerator"]), int(field["scale_denominator"])
    offset, divisor = int(field["offset_numerator"]), int(field["offset_denominator"])
    if field["type"].startswith("ieee754"):
        (raw,) = struct.unpack(">f" if len(data) == 4 else ">d", data)
        scaled = raw * (float(scale) / float(denominator)) + float(offset) / float(divisor)
        for key, expected in (("raw_decimal", raw), ("value", scaled)):
            _check(
                float(row[key]) == expected if math.isfinite(expected) else row[key] is None, key
            )
        _check(row["conversion"] == "binary_float_with_rounding", "conversion")
    else:
        raw = int.from_bytes(data, "big", signed=field["type"].startswith("i"))
        scaled = raw * Fraction(scale, denominator) + Fraction(offset, divisor)
        _check(row["conversion"] == "exact_rational", "conversion")
        _check(str(raw) == row["raw_decimal"] and str(scaled) == row["value"], "scaled_value")


def _interpretations(bundle, refs, words, map_sha256, register_map):
    versions = {}
    if register_map is not None:
        _check(register_map["schema"] == "pcap-evidence.register-model.v2", "register_map")
        for model in register_map["maps"]:
            versions[_map_digest(model)] = model
    for row in bundle["interpretations"]:
        available = row["status"] == "interpreted"
        _check((row["reason"] is None) == available, "reason")
        _check((row["conversion"] is not None) == available, "conversion")
        if not available:
            _check(all(row[k] is None for k in ("raw_bits", "raw_decimal", "value")), "unavailable")
        keys = row["field_references"]
        address = row["address"]
        _check(address == words[keys[0]][1], "interpretation_address")
        inputs = []
        values = []
        for index, key in enumerate(keys):
            role, current, basis, value = words[key]
            _check(
                role == row["role"] and current == (None if address is None else address + index),
                "register",
            )
            inputs.append(key)
            if basis is not None:
                inputs.append(basis)
            values.append(value)
        output = (
            _domain("pcap-evidence.interpretation.v2")
            + _text(row["status"])
            + _text(row["reason"] or "")
        )
        output += _optional(address)
        output += b"".join(_text(row[k] or "") for k in ("raw_bits", "raw_decimal", "value"))
        params = refs.result(row, "interpretation", inputs, output)
        if map_sha256 is None:
            map_sha256 = params["map_file"]
        _check(params["map_file"] == map_sha256, "map_file")
        _check(params["role"] == row["role"] and params["space"] == row["space"], "role")
        _check(
            params["conversion"] == (row["conversion"] or "")
            and params.get("field") == row["name"],
            "field",
        )
        request = row["request_unix_ns"] or "unknown"
        _check(params["request_unix_ns"] == request, "request_time")
        if row["role"] == "response":
            _check(
                params["response_unix_ns"] == (row["response_unix_ns"] or "unknown"),
                "response_time",
            )
        else:
            _check(row["response_unix_ns"] is None, "response_time")
        _check(
            (row["response_version"] is not None) == ("response_map_sha256" in params),
            "response_version",
        )
        model = refs.refs[row["reference"]]["model"]
        if model is None:
            _check(
                all(row[k] is None for k in ("map_id", "version", "map_sha256", "name", "unit")),
                "model",
            )
            _check(row["status"] == "unavailable", "status")
            continue
        _check(
            model
            == dict(
                id=row["map_id"],
                version=row["version"],
                sha256=row["map_sha256"],
                scope=params["observation"],
                time_rule="first_request_packet:" + request,
            ),
            "model",
        )
        if register_map is None:
            continue
        declaration = versions[model["sha256"]]
        _check(
            declaration["identifier"] == model["id"] and declaration["version"] == model["version"],
            "map_id",
        )
        _check(str(declaration["unit_id"]) == params["unit"], "unit_id")
        scope = decode_json(row["matched_scope"].encode())
        _check(_scope(scope) == _scope(declaration["scope"]), "matched_scope")
        if row["response_version"] is not None:
            response = versions[params["response_map_sha256"]]
            _check(response["version"] == row["response_version"], "response_version")
        _check((row["name"] is None) == (row["unit"] is None), "unit")
        if row["name"] is not None:
            (field,) = (f for f in declaration[row["space"]] if f["name"] == row["name"])
            _check(field["unit"] == row["unit"], "unit")
            if row["status"] == "interpreted":
                _reading(row, field, values)
    return map_sha256


def verify(bundle, records, *, capture_point="local", map_sha256=None, register_map=None):
    """Recompute v1/v2 results without a producer. Records include original headers.

    For mapped bundles, supply the capture point and SHA-256 of the raw map file.
    Including the parsed map also checks the selected versions and conversions.
    """
    try:
        refs = _References(bundle["references"], records)
        _packets(bundle, refs, records)
        pair = _pairing(bundle, refs)
        words = _fields(bundle, refs, pair)
        schema = bundle["schema"]
        if schema == _MAPPED:
            pin = _interpretations(bundle, refs, words, map_sha256, register_map)
            identity = bytearray([2]) + _hex(pin) + _text(capture_point)
        else:
            _check(schema == _PLAIN and not bundle["interpretations"], "schema")
            identity = bytearray([1])
        _check(refs.used == refs.refs.keys(), "unused_reference")
        _check(type(bundle["payload_bytes_omitted"]) is bool, "payload_bytes_omitted")
        identity.append(bundle["payload_bytes_omitted"])
        identity.append(bundle["snapshot_sha256"] is not None)
        if bundle["snapshot_sha256"] is not None:
            identity += _hex(bundle["snapshot_sha256"])
        identity += _hex(bundle["pairing"]["reference"])
        for key in sorted(refs.refs):
            identity += _hex(key)
        _check(_sha(_domain(schema) + identity) == bundle["bundle_sha256"], "bundle_sha256")
    except Problem:
        raise
    except _MALFORMED as exc:
        raise Problem(
            "derived_mismatch", "bundle.json", "check_package", layer="derived", field="encoding"
        ) from exc
