"""Bounded, attributed BGP interpretation comparison for offline research.

Imported command arrays are inert provenance. Agreement neither establishes
correctness nor admits a route into canonical state. The normalization config
hash identifies common semantic options, not the adapter executable.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import io
import ipaddress
import json
import re
from pathlib import Path

from .contract import (
    MAX_DOCUMENT,
    MAX_ROWS,
    InvalidResearch,
    canonical,
    decode_json,
    digest,
    read_json,
)

SCHEMA = "pcap-evidence.bgp.interpretation.v1"
SCHEMA_V2 = "pcap-evidence.bgp.interpretation.v2"
NORMALIZATION_V2 = "bgp-source-fields-v2"
DIFFERENTIAL_SCHEMA_V2 = "pcap-evidence.bgp.differential.v2"
NATIVE_ROW_V2 = "pcap-evidence.bgp.evidence-row.v4"
NATIVE_ROW_V5 = "pcap-evidence.bgp.evidence-row.v5"
NATIVE_ROW_LEGACY = "pcap-evidence.bgp.evidence-row.v3"
NATIVE_MANIFEST_V2 = "pcap-evidence.bgp.evidence-manifest.v2"
AVAILABILITY_SCHEMA = "pcap-evidence.bgp.route-field-availability.v1"
COMPARISON_FIELDS = {"legacy-v1", "per-field-v2"}
PER_FIELD_NAMES = ("route_actions", "route_prefixes")
DIFFERENTIAL_SCHEMA = "pcap-evidence.bgp.differential.v1"
NORMALIZATION = "bgp-source-fields-v1"
GROUPS = ("disposition", "framing", "message", "attributes", "nlri", "raw_evidence", "validation")
COVERAGE = {"complete", "partial", "unsupported", "not_collected"}
DISPOSITIONS = {"accepted", "rejected", "incomplete", "unknown", "unsupported"}
FIELD_STATES = {"observed", "unknown", "incomplete", "unsupported"}
NATIVE_PROFILE = "pcap-evidence.bgp.semantic-route-identity.v2"
MAX_NATIVE_DOCUMENT = 256 * 1024 * 1024
MAX_NATIVE_ROWS = 1_000_000
ENTRY_KEYS = (
    "ordinal",
    "source_id",
    "checkpoint_id",
    "source_sha256",
    "source_bytes",
    "record_count",
    "final_chain",
    "store_seal",
    "predecessor_digest",
)
COVERAGE_KEYS = (
    "records",
    "rows",
    "observations",
    "route_free",
    "opaque",
    "rejected",
    "unsupported",
    "unknown_time",
    "unknown_mrt_record_time",
    "unknown_asn",
    "selected",
    "timestamp_regressions",
    "witnesses",
    "witnesses_truncated",
    "count_unit",
)
MANIFEST_KEYS = (
    "schema",
    "complete",
    "rows",
    "rows_bytes",
    "rows_sha256",
    "rows_digest_scope",
    "sequence",
    "semantic_profile",
    "replay_relationship",
    "window",
    "coverage",
    "source_authenticated",
    "endpoint_state_claimed",
    "resume_cursor_supported",
)


def _coverage_keys(coverage):
    # The additive field participates in new v1 payloads only. Reconstruct
    # legacy commitments verbatim; absence never establishes zero quarantine.
    if type(coverage) is dict and "quarantined" in coverage:
        index = COVERAGE_KEYS.index("rejected") + 1
        return COVERAGE_KEYS[:index] + ("quarantined",) + COVERAGE_KEYS[index:]
    return COVERAGE_KEYS


def _native_status(event):
    """Mirror the exporter's text-valued parse_status -> status -> kind owner."""
    if type(event) is dict:
        for key in ("parse_status", "status", "kind"):
            if type(event.get(key)) is str:
                return event[key]
    return "unknown"


def _status_counts(status):
    # These overlapping diagnostic classes do not establish reducer admission.
    return {
        "opaque": "opaque" in status,
        "rejected": "reject" in status,
        "quarantined": "quarantin" in status,
        "unsupported": "unsupported" in status,
    }


def _compact(value):
    """Rust Json wire identity uses prescribed insertion order, never sorted keys."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode(
        "utf-8"
    )


def _domain_hash(domain, raw):
    return digest(domain.encode("ascii") + b"\x00" + raw)


def _ordered(value, keys, label):
    _keys(value, keys, label=label)
    return {key: value[key] for key in keys}


def _native_manifest_payload(manifest):
    """Reconstruct every ordered native DTO, including canonical sidecars."""
    keys = MANIFEST_KEYS + (
        ("comparison_fields", "field_availability_schema")
        if manifest.get("schema") == NATIVE_MANIFEST_V2
        else ()
    )
    payload = {key: manifest[key] for key in keys}
    sequence = manifest["sequence"]
    payload["sequence"] = {
        key: sequence[key]
        for key in ("schema", "ordering", "independent_checkpoints", "entries", "sequence_digest")
    }
    payload["sequence"]["entries"] = [
        {**{key: entry[key] for key in ENTRY_KEYS}, "entry_digest": entry["entry_digest"]}
        for entry in sequence["entries"]
    ]
    coverage = _ordered(
        manifest["coverage"], _coverage_keys(manifest["coverage"]), "native coverage"
    )
    if type(coverage["witnesses"]) is not list or len(coverage["witnesses"]) > 4096:
        raise InvalidResearch("native coverage witness budget")
    witness_keys = (
        "sequence_ordinal",
        "source_sha256",
        "record_ordinal",
        "record_offset",
        "record_sha256",
        "entry_index",
        "reason",
    )
    coverage["witnesses"] = [
        _ordered(witness, witness_keys, "coverage witness") for witness in coverage["witnesses"]
    ]
    payload["coverage"] = coverage
    window = manifest["window"]
    if window is not None:
        window_keys = (
            ("time_basis", "clock_scope")
            + (("clock_scope_kind",) if "clock_scope_kind" in window else ())
            + (
                "clock_scope_semantics",
                "start_ns",
                "end_ns",
                "interval",
                "certain_occurrence_time_claimed",
                "asn",
            )
        )
        window = _ordered(window, window_keys, "native window")
        if "clock_scope_kind" in window:
            kind = window["clock_scope_kind"]
            if type(kind) is not str or kind not in {"source", "all_source_clocks"}:
                raise InvalidResearch("native window clock scope kind")
            if window["clock_scope_semantics"] != "independent_source_checkpoint_labels":
                raise InvalidResearch("native window clock scope semantics mismatch")
            if kind == "all_source_clocks" and window["clock_scope"] != "all-source-clocks":
                raise InvalidResearch("native window all-source clock scope label mismatch")
        if window["asn"] is not None:
            window["asn"] = _ordered(window["asn"], ("number", "role"), "window ASN")
        payload["window"] = window
    return payload


def _keys(value, required, optional=(), label="object"):
    if (
        type(value) is not dict
        or not set(required) <= value.keys()
        or value.keys() - set(required) - set(optional)
    ):
        raise InvalidResearch("invalid " + label + " keys")


def _uint(value, label="anchor"):
    if type(value) is int:
        number = value
    elif type(value) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}", value):
        number = int(value)
    else:
        raise InvalidResearch(label + " must be an exact unsigned integer")
    if not 0 <= number < 1 << 64:
        raise InvalidResearch(label + " outside u64")
    return number


def _hash(value, label):
    if type(value) is not str or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise InvalidResearch(label + " must be lowercase sha256")
    return value


def _signed(value, label):
    if type(value) is int:
        number = value
    elif type(value) is str and re.fullmatch(r"0|-?[1-9][0-9]{0,38}", value):
        number = int(value)
    else:
        raise InvalidResearch(label + " must be an exact signed integer")
    if not -(1 << 127) <= number < 1 << 127:
        raise InvalidResearch(label + " outside i128")
    return number


def _text(value, label, maximum=128):
    if type(value) is not str or not 1 <= len(value) <= maximum:
        raise InvalidResearch("explicit " + label + " required")
    return value


def fields_at(row, name):
    return row["fields"].get("nlri", {}).get(name)


def _native_sequence(sequence):
    """One exact schema/order/hash owner for native sequence compatibility."""
    _keys(
        sequence,
        ("schema", "entries", "sequence_digest", "ordering", "independent_checkpoints"),
        label="native sequence",
    )
    if (
        sequence["ordering"] != "caller_file_order"
        or sequence["independent_checkpoints"] is not True
    ):
        raise InvalidResearch("native sequence ordering contract")
    if sequence["schema"] != "pcap-evidence.bgp.source-sequence.v1":
        raise InvalidResearch("unsupported native sequence schema")
    _hash(sequence["sequence_digest"], "native sequence digest")
    entries = sequence["entries"]
    if type(entries) is not list or not 1 <= len(entries) <= 256:
        raise InvalidResearch("native source count budget")
    by_ordinal = {}
    predecessor = _domain_hash("pcap-evidence/bgp-source-sequence/v1", b"genesis")
    for entry in entries:
        _keys(entry, ENTRY_KEYS + ("entry_digest",), label="native sequence entry")
        ordinal = _uint(entry["ordinal"], "source ordinal")
        if ordinal != len(by_ordinal):
            raise InvalidResearch("native source ordinals must be contiguous")
        for key in (
            "source_sha256",
            "final_chain",
            "store_seal",
            "predecessor_digest",
            "entry_digest",
        ):
            _hash(entry[key], key)
        for key in ("source_id", "checkpoint_id"):
            _text(entry[key], key, 1024)
        source_bytes = _uint(entry["source_bytes"], "native source length")
        record_count = _uint(entry["record_count"], "native source record count")
        if not 0 < record_count <= source_bytes // 12:
            raise InvalidResearch("native record count/source size contract")
        if entry["predecessor_digest"] != predecessor:
            raise InvalidResearch("native sequence predecessor mismatch")
        expected = _domain_hash(
            "pcap-evidence/bgp-source-sequence/v1",
            _compact({key: entry[key] for key in ENTRY_KEYS}),
        )
        if entry["entry_digest"] != expected:
            raise InvalidResearch("native sequence entry digest mismatch")
        predecessor = expected
        by_ordinal[ordinal] = entry
    if sequence["sequence_digest"] != predecessor:
        raise InvalidResearch("native sequence terminal digest mismatch")
    return entries, by_ordinal


def _availability_manifest(manifest):
    _keys(
        manifest,
        MANIFEST_KEYS + ("semantic_identity", "comparison_fields", "field_availability_schema"),
        label="per-field native manifest",
    )
    if (
        manifest["schema"] != NATIVE_MANIFEST_V2
        or manifest["complete"] is not True
        or manifest["comparison_fields"] != "per-field-v2"
        or manifest["field_availability_schema"] != AVAILABILITY_SCHEMA
    ):
        raise InvalidResearch("unsupported native field availability manifest")
    if (
        manifest["semantic_profile"] != NATIVE_PROFILE
        or manifest["rows_digest_scope"]
        != "exact_ndjson_rows_including_newlines_excluding_manifest"
        or any(
            manifest[key] is not False
            for key in ("source_authenticated", "endpoint_state_claimed", "resume_cursor_supported")
        )
    ):
        raise InvalidResearch("native availability manifest authority/profile mismatch")
    entries, by_ordinal = _native_sequence(manifest["sequence"])
    expected = _domain_hash(
        "pcap-evidence/bgp-evidence-manifest/v2", _compact(_native_manifest_payload(manifest))
    )
    if _hash(manifest["semantic_identity"], "native semantic identity") != expected:
        raise InvalidResearch("native manifest semantic identity mismatch")
    return entries, by_ordinal


def _availability_prefix(value):
    _keys(value, ("afi", "safi", "length", "address"), label="available prefix")
    for name, cap in (("afi", 65536), ("safi", 256), ("length", 256)):
        if type(value[name]) is not int or not 0 <= value[name] < cap:
            raise InvalidResearch("invalid available prefix integer")
    if type(value["address"]) is not str or len(value["address"]) > 128 or "%" in value["address"]:
        raise InvalidResearch("invalid available prefix address")
    if value["afi"] not in (1, 2):
        return dict(value), False
    try:
        address = ipaddress.ip_address(value["address"])
        if address.version != (4 if value["afi"] == 1 else 6):
            raise ValueError("family mismatch")
        network = ipaddress.ip_network((address, value["length"]), strict=True)
    except ValueError as error:
        raise InvalidResearch("noncanonical available prefix") from error
    return {**value, "address": str(network.network_address)}, value["safi"] in (1, 2)


def _availability(declaration, expected_ref, observation):
    """Validate producer declaration closure; raw nested routes only corroborate it.

    Exact export commitments are checked by from_native before this projection.
    A self-consistent export does not authenticate its producer or source.
    """
    _keys(
        declaration,
        ("schema", "source_reference", "route_projection_complete", "status", "routes"),
        label="field availability",
    )
    if declaration["schema"] != AVAILABILITY_SCHEMA:
        raise InvalidResearch("unsupported native field availability schema")
    reference = declaration["source_reference"]
    _keys(
        reference,
        (
            "sequence_ordinal",
            "source_sha256",
            "store_seal",
            "record_ordinal",
            "record_offset",
            "record_sha256",
            "entry_index",
        ),
        label="availability source reference",
    )
    for key in ("sequence_ordinal", "record_ordinal", "record_offset"):
        if type(reference[key]) is not str or reference[key] != str(_uint(reference[key], key)):
            raise InvalidResearch("noncanonical availability reference")
    for key in ("source_sha256", "store_seal", "record_sha256"):
        _hash(reference[key], key)
    if reference["entry_index"] is not None:
        if type(reference["entry_index"]) is not str or reference["entry_index"] != str(
            _uint(reference["entry_index"], "entry index")
        ):
            raise InvalidResearch("noncanonical availability entry index")
    if reference != expected_ref:
        raise InvalidResearch("availability source reference mismatch")
    status = declaration["status"]
    if type(status) is not str or status not in ("complete", "incomplete", "unavailable"):
        raise InvalidResearch("invalid field availability status")
    projection = declaration["route_projection_complete"]
    routes = declaration["routes"]
    if type(projection) is not bool or type(routes) is not list or len(routes) > MAX_ROWS:
        raise InvalidResearch("field availability route budget/type")
    if status == "unavailable":
        if projection or routes:
            raise InvalidResearch("unavailable field declaration contains routes")
        if type(observation) is dict and observation.get("routes"):
            raise InvalidResearch("unavailable declaration drops route evidence")
        return [], [], "not_collected"
    if type(observation) is not dict or type(observation.get("routes")) is not list:
        raise InvalidResearch("available declaration requires observation routes")
    raw_routes = observation["routes"]
    if len(routes) != len(raw_routes):
        raise InvalidResearch("availability route cardinality mismatch")
    detail = observation.get("message_detail")
    if projection:
        certain_projection = (
            type(detail) is dict
            and detail.get("route_projection_incomplete") is False
            or detail is None
            and reference["entry_index"] is not None
            and observation.get("message_type") == 0
        )
        if not certain_projection:
            raise InvalidResearch("availability contradicts opaque route projection")
    if status == "complete" and not projection:
        raise InvalidResearch("complete fields require complete route projection")
    actions, prefixes = [], []
    for index, (route, raw_route) in enumerate(zip(routes, raw_routes, strict=True)):
        _keys(route, ("route_index", "action", "prefix", "path_id"), label="available route")
        if (
            route["route_index"] != str(index)
            or type(route["action"]) is not str
            or route["action"] not in ("announce", "withdraw")
        ):
            raise InvalidResearch("available route index/action mismatch")
        if type(raw_route) is not dict or raw_route.get("action") != route["action"]:
            raise InvalidResearch("availability action contradicts observation")
        prefix, supported = _availability_prefix(route["prefix"])
        raw_prefix, _ = _availability_prefix(raw_route.get("prefix"))
        if prefix != raw_prefix or status == "complete" and not supported:
            raise InvalidResearch("availability prefix contradicts observation/profile")
        path_id = route["path_id"]
        if path_id is not None and (type(path_id) is not int or not 0 <= path_id < 1 << 32):
            raise InvalidResearch("invalid available path id")
        raw_path_id = raw_route.get("path_id")
        if raw_path_id is not None and (
            type(raw_path_id) is not int or not 0 <= raw_path_id < 1 << 32
        ):
            raise InvalidResearch("invalid raw observation path id")
        if raw_path_id != path_id:
            raise InvalidResearch("availability path id contradicts observation")
        actions.append({"route_index": str(index), "action": route["action"]})
        prefixes.append({"route_index": str(index), "prefix": prefix, "path_id": path_id})
    return actions, prefixes, "complete" if status == "complete" else "partial"


def validate(value):
    """Return a detached normalized document; integer anchors become decimals.

    Unknown group names are preserved as research data, never compared. Each
    field has its own uncertainty tag, independent of the group's coverage.
    Semantic field values are exact JSON: numeric strings are not coerced.
    """
    if len(canonical(value)) > MAX_DOCUMENT:
        raise InvalidResearch("BGP interpretation byte budget")
    _keys(
        value,
        ("schema", "source", "normalization", "producer", "observations"),
        ("native_evidence", "native_partition", "native_coverage_verification"),
        "interpretation",
    )
    if value["schema"] not in (SCHEMA, SCHEMA_V2):
        raise InvalidResearch("unsupported BGP interpretation schema")
    out = copy.deepcopy(value)
    if "native_evidence" in out:
        native_manifest = out["native_evidence"]
        expected_manifest_schema = (
            NATIVE_MANIFEST_V2
            if out["schema"] == SCHEMA_V2
            else "pcap-evidence.bgp.evidence-manifest.v1"
        )
        if (
            type(native_manifest) is not dict
            or native_manifest.get("schema") != expected_manifest_schema
        ):
            raise InvalidResearch("interpretation/native manifest schema mismatch")
        if out["schema"] == SCHEMA_V2:
            _availability_manifest(native_manifest)
        else:
            _keys(
                native_manifest,
                MANIFEST_KEYS + ("semantic_identity",),
                label="retained legacy native manifest",
            )
    if "native_coverage_verification" in out:
        verification = out["native_coverage_verification"]
        manifest = out.get("native_evidence")
        if (
            verification not in ("complete", "legacy_quarantine_unavailable")
            or type(manifest) is not dict
            or type(manifest.get("coverage")) is not dict
            or (verification == "complete") != ("quarantined" in manifest["coverage"])
        ):
            raise InvalidResearch("native coverage verification availability mismatch")
    source = out["source"]
    _keys(source, ("sha256", "bytes"), label="source")
    _hash(source["sha256"], "source digest")
    length = _uint(source["bytes"], "source length")
    source["bytes"] = str(length)
    normalization = out["normalization"]
    _keys(normalization, ("profile", "config_sha256"), label="normalization")
    v2 = out["schema"] == SCHEMA_V2
    if normalization["profile"] != (NORMALIZATION_V2 if v2 else NORMALIZATION):
        raise InvalidResearch("unsupported BGP normalization profile")
    _hash(normalization["config_sha256"], "normalization config")
    producer = out["producer"]
    _keys(producer, ("id", "version", "adapter_version", "origin", "command"), label="producer")
    for key in ("id", "version", "adapter_version"):
        _text(producer[key], "producer " + key)
    if type(producer["origin"]) is not str or producer["origin"] not in {
        "native_evidence",
        "external_tool",
        "independent_fixture",
        "manual_research",
    }:
        raise InvalidResearch("unsupported producer origin")
    command = producer["command"]
    if (
        type(command) is not list
        or len(command) > 128
        or any(type(x) is not str or len(x) > 4096 for x in command)
    ):
        raise InvalidResearch("inert command metadata budget")
    rows = out["observations"]
    if type(rows) is not list or len(rows) > MAX_ROWS:
        raise InvalidResearch("BGP observation budget")
    if "native_partition" in out:
        partition = out["native_partition"]
        _keys(
            partition,
            (
                "schema",
                "source_ordinal",
                "row_start",
                "row_end",
                "source_rows",
                "whole_export_verified",
            ),
            label="native partition",
        )
        if (
            partition["schema"] != "pcap-evidence.bgp.interpretation-partition.v1"
            or partition["whole_export_verified"] is not True
        ):
            raise InvalidResearch("invalid native partition verification")
        for key in ("source_ordinal", "row_start", "row_end", "source_rows"):
            partition[key] = str(_uint(partition[key], "native partition " + key))
        start, end, total = (int(partition[key]) for key in ("row_start", "row_end", "source_rows"))
        if not 0 <= start <= end <= total or end - start != len(rows):
            raise InvalidResearch("native partition row bounds/count mismatch")
        manifest = out.get("native_evidence")
        if type(manifest) is not dict:
            raise InvalidResearch("native partition requires its export manifest")
        sequence = manifest.get("sequence")
        if type(sequence) is not dict or type(sequence.get("entries")) is not list:
            raise InvalidResearch("native partition manifest sequence required")
        entries = sequence["entries"]
        ordinal = int(partition["source_ordinal"])
        if ordinal >= len(entries) or type(entries[ordinal]) is not dict:
            raise InvalidResearch("native partition source ordinal absent")
        entry = entries[ordinal]
        if (
            entry.get("source_sha256") != source["sha256"]
            or _uint(entry.get("source_bytes"), "partition source bytes") != length
            or total > _uint(manifest.get("rows"), "partition export rows")
        ):
            raise InvalidResearch("native partition source/manifest mismatch")
    seen = set()
    for row in rows:
        required = ("record_offset", "source_range", "disposition", "coverage", "fields") + (
            ("field_coverage",) if v2 else ()
        )
        _keys(row, required, ("entry_index", "evidence"), "observation")
        offset = _uint(row["record_offset"], "record offset")
        row["record_offset"] = str(offset)
        entry = row.get("entry_index")
        if entry is not None:
            entry = _uint(entry, "entry index")
            row["entry_index"] = str(entry)
        else:
            row.pop("entry_index", None)
        identity = offset, entry
        if identity in seen:
            raise InvalidResearch("duplicate BGP source anchor")
        seen.add(identity)
        span = row["source_range"]
        _keys(span, ("kind", "start", "end"), label="source range")
        start, end = _uint(span["start"]), _uint(span["end"])
        if span["kind"] != "source_range" or start != offset or not start < end <= length:
            raise InvalidResearch("record source range outside exact source or wrong anchor")
        span.update(start=str(start), end=str(end))
        if type(row["disposition"]) is not str or row["disposition"] not in DISPOSITIONS:
            raise InvalidResearch("invalid BGP disposition")
        coverage, fields = row["coverage"], row["fields"]
        if type(coverage) is not dict or any(
            type(x) is not str or x not in COVERAGE for x in coverage.values()
        ):
            raise InvalidResearch("invalid field-group coverage")
        if type(fields) is not dict or len(fields) > 64 or len(coverage) > 64:
            raise InvalidResearch("field-group budget")
        for group in coverage:
            _text(group, "coverage group")
        if fields.get("disposition"):
            raise InvalidResearch("disposition belongs in its canonical row field")
        for group, members in fields.items():
            _text(group, "field group")
            if type(members) is not dict or len(members) > 256:
                raise InvalidResearch("field budget")
            for name, field in members.items():
                _text(name, "field name")
                _keys(field, ("status", "value"), label="field")
                if type(field["status"]) is not str or field["status"] not in FIELD_STATES:
                    raise InvalidResearch("invalid field uncertainty")
        if v2:
            _keys(row["field_coverage"], ("nlri",), label="per-field coverage")
            availability = row["field_coverage"]["nlri"]
            _keys(availability, PER_FIELD_NAMES, label="NLRI field coverage")
            for name in PER_FIELD_NAMES:
                if availability[name] not in ("complete", "partial", "not_collected"):
                    raise InvalidResearch("invalid per-field coverage")
                if name not in fields.get("nlri", {}):
                    raise InvalidResearch("per-field coverage without its field")
        if "evidence" in row:
            _keys(
                row["evidence"],
                (
                    "record_sha256",
                    "record_ordinal",
                    "sequence_ordinal",
                    "source_id",
                    "checkpoint_id",
                    "store_seal",
                    "event",
                    "observation",
                )
                + (("field_availability",) if v2 else ()),
                label="native row evidence",
            )
            evidence = row["evidence"]
            for key in ("record_sha256", "store_seal"):
                _hash(evidence[key], key)
            for key in ("record_ordinal", "sequence_ordinal"):
                evidence[key] = str(_uint(evidence[key], key))
            for key in ("source_id", "checkpoint_id"):
                _text(evidence[key], key, 1024)
    if v2 and producer["origin"] == "native_evidence":
        manifest = out.get("native_evidence")
        if type(manifest) is not dict:
            raise InvalidResearch("native per-field manifest required")
        for row in rows:
            evidence = row.get("evidence")
            if type(evidence) is not dict:
                raise InvalidResearch("native per-field evidence required")
            declaration = evidence["field_availability"]
            expected_ref = {
                "source_sha256": source["sha256"],
                "record_offset": row["record_offset"],
                **{
                    key: evidence[key]
                    for key in ("sequence_ordinal", "store_seal", "record_ordinal", "record_sha256")
                },
                "entry_index": row.get("entry_index"),
            }
            entries = manifest["sequence"]["entries"]
            ordinal = _uint(evidence["sequence_ordinal"], "availability source ordinal")
            if ordinal >= len(entries):
                raise InvalidResearch("availability source ordinal absent")
            entry = entries[ordinal]
            if (
                str(_uint(entry["ordinal"], "source ordinal")) != str(ordinal)
                or entry["source_sha256"] != source["sha256"]
                or _uint(entry["source_bytes"], "source bytes") != length
                or entry["store_seal"] != evidence["store_seal"]
                or entry["source_id"] != evidence["source_id"]
                or entry["checkpoint_id"] != evidence["checkpoint_id"]
                or _uint(evidence["record_ordinal"], "record ordinal")
                >= _uint(entry["record_count"], "record count")
            ):
                raise InvalidResearch("availability manifest source reference mismatch")
            actions, prefixes, coverage = _availability(
                declaration, expected_ref, evidence["observation"]
            )
            for name, values in zip(PER_FIELD_NAMES, (actions, prefixes), strict=True):
                status = (
                    "observed"
                    if coverage == "complete"
                    else "incomplete"
                    if coverage == "partial"
                    else "unknown"
                )
                if row["field_coverage"]["nlri"][name] != coverage or fields_at(
                    row, name
                ) != _field(values, status):
                    raise InvalidResearch("native per-field projection contradicts declaration")
    if len(canonical(out)) > MAX_DOCUMENT:
        raise InvalidResearch("normalized BGP interpretation byte budget")
    return out


def read_interpretation(path):
    return validate(read_json(path))


def _anchor(row):
    return int(row["record_offset"]), -1 if "entry_index" not in row else int(row["entry_index"])


def compare(left, right, *, maximum=MAX_ROWS, output_limit=MAX_DOCUMENT):
    """Compare only exact source/config peers with explicit common coverage."""
    if type(maximum) is not int or not 1 <= maximum <= MAX_ROWS:
        raise InvalidResearch("comparison row budget")
    if type(output_limit) is not int or not 1 <= output_limit <= MAX_DOCUMENT:
        raise InvalidResearch("comparison output byte budget")
    left, right = validate(left), validate(right)
    if left["schema"] != right["schema"]:
        raise InvalidResearch("comparison interpretation schema mismatch")
    v2 = left["schema"] == SCHEMA_V2
    if left["source"] != right["source"]:
        raise InvalidResearch("comparison source identity mismatch")
    if left["normalization"] != right["normalization"]:
        raise InvalidResearch("comparison normalization profile/config mismatch")
    a = {_anchor(entry): entry for entry in left["observations"]}
    b = {_anchor(entry): entry for entry in right["observations"]}
    rows, first, used = [], None, 0
    counts = {"agreement": 0, "disagreement": 0, "not_comparable": 0}

    def add(anchor, group, field, outcome, reason, lv, rv, left_row, right_row):
        nonlocal first, used
        row = {
            "record_offset": str(anchor[0]),
            "group": group,
            "field": field,
            "result": outcome,
            "reason": reason,
            "left": lv,
            "right": rv,
            "left_source_range": None if left_row is None else left_row["source_range"],
            "right_source_range": None if right_row is None else right_row["source_range"],
        }
        if anchor[1] >= 0:
            row["entry_index"] = str(anchor[1])
        used += len(canonical(row)) + 1
        if len(rows) >= maximum or used > output_limit:
            raise InvalidResearch("comparison output budget exceeded; narrow the case")
        if first is None and outcome == "disagreement":
            first = len(rows)
        rows.append(row)
        counts[outcome] += 1

    for anchor in sorted(a.keys() | b.keys()):
        left_row, right_row = a.get(anchor), b.get(anchor)
        if left_row is None or right_row is None:
            add(
                anchor,
                "disposition",
                "/",
                "not_comparable",
                "missing_observation",
                left_row,
                right_row,
                left_row,
                right_row,
            )
            continue
        if left_row["source_range"] != right_row["source_range"]:
            add(
                anchor,
                "framing",
                "source_range",
                "disagreement",
                "source_range_differs",
                left_row["source_range"],
                right_row["source_range"],
                left_row,
                right_row,
            )
            add(
                anchor,
                "disposition",
                "/",
                "not_comparable",
                "source_range_mismatch",
                left_row["disposition"],
                right_row["disposition"],
                left_row,
                right_row,
            )
            for group in sorted(set(left_row["fields"]) | set(right_row["fields"])):
                lf, rf = left_row["fields"].get(group, {}), right_row["fields"].get(group, {})
                for name in sorted(lf.keys() | rf.keys()) or ["/"]:
                    add(
                        anchor,
                        group,
                        name,
                        "not_comparable",
                        "source_range_mismatch",
                        lf.get(name),
                        rf.get(name),
                        left_row,
                        right_row,
                    )
            continue
        complete = (
            left_row["coverage"].get("disposition")
            == right_row["coverage"].get("disposition")
            == "complete"
        )
        ld, rd = left_row["disposition"], right_row["disposition"]
        comparable = complete and ld in {"accepted", "rejected"} and rd in {"accepted", "rejected"}
        add(
            anchor,
            "disposition",
            "/",
            ("agreement" if ld == rd else "disagreement") if comparable else "not_comparable",
            "agreement_is_not_correctness"
            if comparable and ld == rd
            else "acceptance_differs"
            if comparable
            else "disposition_coverage_or_uncertainty",
            ld,
            rd,
            left_row,
            right_row,
        )
        groups = (
            set(left_row["fields"])
            | set(right_row["fields"])
            | set(left_row["coverage"])
            | set(right_row["coverage"])
        )
        groups.discard("disposition")
        for group in sorted(
            groups, key=lambda x: (GROUPS.index(x) if x in GROUPS else len(GROUPS), x)
        ):
            lf, rf = left_row["fields"].get(group, {}), right_row["fields"].get(group, {})
            complete = (
                left_row["coverage"].get(group) == right_row["coverage"].get(group) == "complete"
            )
            names = sorted(lf.keys() | rf.keys()) or ["/"]
            for name in names:
                lv, rv = lf.get(name), rf.get(name)
                reason = None
                if group not in GROUPS:
                    reason = "unknown_field_group"
                elif (
                    v2
                    and group == "nlri"
                    and name in PER_FIELD_NAMES
                    and not (
                        left_row["field_coverage"]["nlri"][name]
                        == right_row["field_coverage"]["nlri"][name]
                        == "complete"
                    )
                ):
                    reason = "per_field_coverage_gap"
                elif not complete and not (v2 and group == "nlri" and name in PER_FIELD_NAMES):
                    reason = "field_group_coverage_gap"
                elif lv is None or rv is None:
                    reason = "field_not_normalized_by_both_adapters"
                elif lv["status"] != "observed" or rv["status"] != "observed":
                    reason = "unknown_or_incomplete_field"
                if reason:
                    add(anchor, group, name, "not_comparable", reason, lv, rv, left_row, right_row)
                else:
                    same = canonical(lv["value"]) == canonical(rv["value"])
                    add(
                        anchor,
                        group,
                        name,
                        "agreement" if same else "disagreement",
                        "agreement_is_not_correctness" if same else "normalized_value_differs",
                        lv,
                        rv,
                        left_row,
                        right_row,
                    )
    result = {
        "schema": DIFFERENTIAL_SCHEMA_V2 if v2 else DIFFERENTIAL_SCHEMA,
        "source": left["source"],
        "normalization": left["normalization"],
        "producers": [left["producer"], right["producer"]],
        "counts": counts,
        "rows": rows,
        "first_observed_disagreement": first,
        "consensus_used": False,
        "state_admission": False,
        "comparison_changes_canonical_evidence": False,
        "producer_authentication": "not_established",
        "semantic_correctness_proven": False,
        "policy": "raw_source_witness_and_primary_specification_adjudication_required",
    }
    if "native_partition" in left or "native_partition" in right:
        result["native_partitions"] = [left.get("native_partition"), right.get("native_partition")]
    if "native_coverage_verification" in left or "native_coverage_verification" in right:
        result["native_coverage_verifications"] = [
            left.get("native_coverage_verification"),
            right.get("native_coverage_verification"),
        ]
    if len(canonical(result)) > output_limit:
        raise InvalidResearch("comparison output byte budget")
    return result


def _field(value, status=None):
    return {"status": status or ("unknown" if value is None else "observed"), "value": value}


def _native_observation(row, *, per_field=False):
    """Conservative projection; keep the original event/observation alongside it.

    The accepted tag means a decoded candidate interpretation, not reducer
    admission. Unknown parser statuses are deliberately not classified by
    substring or by outer-container success.
    """
    event, observation = row["event"], row["observation"]
    event = event if type(event) is dict else {}
    status = event.get("parse_status")
    accepted = {
        "decoded_open",
        "decoded_update_candidate",
        "decoded_notification_reset",
        "decoded_keepalive",
        "decoded_route_refresh",
    }
    disposition = (
        "accepted"
        if type(status) is str and status in accepted
        else "rejected"
        if status == "rejected"
        else "unknown"
    )
    # The MRT stream emits RIB announcements as imported carrier type 0, with
    # event.kind and no session parse status. Require its actual normalized
    # route evidence; neither arbitrary imports nor wire UPDATEs imply RIB
    # decoding. Semantic completeness remains a separate projection below.
    routes = observation.get("routes") if type(observation) is dict else None
    shared_attrs = observation.get("shared_attributes") if type(observation) is dict else None

    def _route_attrs(route: dict) -> dict | None:
        if "attributes" in route:
            return route["attributes"] if type(route["attributes"]) is dict else None
        ref = route.get("attributes_ref")
        if type(ref) is int and type(shared_attrs) is list and 0 <= ref < len(shared_attrs):
            return shared_attrs[ref] if type(shared_attrs[ref]) is dict else None
        return None

    if (
        status is None
        and event.get("kind") == "rib_entry"
        and type(observation) is dict
        and type(observation.get("message_type")) is int
        and observation["message_type"] == 0
        and type(routes) is list
        and routes
        and all(
            type(route) is dict
            and route.get("action") == "announce"
            and type(route.get("prefix")) is dict
            and _route_attrs(route) is not None
            for route in routes
        )
    ):
        disposition = "accepted"
    coverage = {group: "not_collected" for group in GROUPS}
    coverage["disposition"] = "complete" if disposition in {"accepted", "rejected"} else "partial"
    fields = {
        "framing": {
            "record_bytes": _field(str(_uint(row["record_bytes"]))),
            "record_type": _field(row["record_type"]),
            "subtype": _field(row["subtype"]),
            "mrt_record_time": _field(
                row["mrt_record_time"],
                "unknown" if row["mrt_record_time"]["time_ns"] is None else "observed",
            ),
        },
        "validation": {"parse_status": _field(status), "issues": _field(event.get("issues"))},
    }
    coverage["framing"] = "complete"
    coverage["validation"] = "partial"
    if type(observation) is dict:
        fields["message"] = {
            key: _field(observation.get(key)) for key in ("message_type", "message_detail")
        }
        coverage["message"] = "complete"
        routes = observation.get("routes")
        if type(routes) is list and all(type(route) is dict for route in routes):
            identities = [route.get("semantic_identity") for route in routes]
            detail = observation.get("message_detail")
            detail = detail if type(detail) is dict else {}
            # An explicit false also covers a family-header-only EOR with
            # opaque family metadata but no undecoded route payload. Older
            # carriers without the flag must preserve opaque NLRI uncertainty.
            projection_incomplete = (
                detail["route_projection_incomplete"] is not False
                if "route_projection_incomplete" in detail
                else bool(detail.get("opaque_nlri"))
            )
            complete = not projection_incomplete and all(
                type(identity) is dict
                and identity.get("schema") == NATIVE_PROFILE
                and identity.get("completeness") == "complete"
                for identity in identities
            )
            semantic_status = "observed" if complete else "incomplete"
            fields["nlri"] = {
                "routes": _field(
                    [{key: route.get(key) for key in ("action", "prefix")} for route in routes],
                    semantic_status,
                ),
                "semantic_identity": _field(identities, semantic_status),
            }
            shared_attrs = observation.get("shared_attributes")

            def route_attrs(route: dict) -> dict | None:
                if "attributes" in route:
                    return route["attributes"]
                if isinstance(shared_attrs, list) and isinstance(route.get("attributes_ref"), int):
                    idx = route["attributes_ref"]
                    if 0 <= idx < len(shared_attrs):
                        return shared_attrs[idx]
                return None

            resolved_attrs = [route_attrs(route) for route in routes]
            attributes_complete = complete and all(a is not None for a in resolved_attrs)
            fields["attributes"] = {
                "route_attributes": _field(
                    [{"attributes": a} if a is not None else {} for a in resolved_attrs],
                    "observed" if attributes_complete else "incomplete",
                )
            }
            raw_keys = ("attribute_ranges", "imported_attribute_occurrences")
            detail_ranges = (observation.get("message_detail") or {}).get("attribute_ranges")
            env_occ = observation.get("imported_attribute_occurrences")

            def raw_value(route: dict, key: str):
                if key in route:
                    return route[key]
                if key == "imported_attribute_occurrences" and env_occ is not None:
                    return env_occ
                if key == "attribute_ranges" and detail_ranges is not None:
                    return detail_ranges
                return None

            fields["raw_evidence"] = {
                key: _field(
                    [raw_value(route, key) for route in routes],
                    "observed"
                    if all(raw_value(route, key) is not None for route in routes)
                    else "unknown",
                )
                for key in raw_keys
            }
            coverage["raw_evidence"] = "complete"
            coverage["nlri"] = "complete" if complete else "partial"
            coverage["attributes"] = "complete" if attributes_complete else "partial"
        fields["validation"]["normalized_issues"] = _field(observation.get("issues"))
    projected = {
        "record_offset": row["record_offset"],
        "entry_index": row.get("entry_index"),
        "source_range": {
            "kind": "source_range",
            "start": row["record_offset"],
            "end": str(_uint(row["record_offset"]) + _uint(row["record_bytes"])),
        },
        "disposition": disposition,
        "coverage": coverage,
        "fields": fields,
        "evidence": {
            key: row[key]
            for key in (
                "record_sha256",
                "record_ordinal",
                "sequence_ordinal",
                "source_id",
                "checkpoint_id",
                "store_seal",
                "event",
                "observation",
            )
        },
    }
    if per_field:
        expected_ref = {
            key: row.get(key)
            for key in (
                "sequence_ordinal",
                "source_sha256",
                "store_seal",
                "record_ordinal",
                "record_offset",
                "record_sha256",
                "entry_index",
            )
        }
        actions, prefixes, available = _availability(
            row["field_availability"], expected_ref, row["observation"]
        )
        status = (
            "observed"
            if available == "complete"
            else "incomplete"
            if available == "partial"
            else "unknown"
        )
        fields.setdefault("nlri", {}).update(
            {
                name: _field(values, status)
                for name, values in zip(PER_FIELD_NAMES, (actions, prefixes), strict=True)
            }
        )
        projected["field_coverage"] = {"nlri": {name: available for name in PER_FIELD_NAMES}}
        projected["evidence"]["field_availability"] = row["field_availability"]
    return projected


def _native_lines(stream):
    """Bound each decode and the complete producer-sized export independently."""
    used = 0
    while True:
        part = stream.readline(MAX_DOCUMENT + 1)
        if not part:
            return
        used += len(part)
        if len(part) > MAX_DOCUMENT or used > MAX_NATIVE_DOCUMENT:
            raise InvalidResearch("native evidence byte budget")
        if not part.endswith(b"\n") or not part.strip():
            raise InvalidResearch("native NDJSON needs nonempty newline-terminated rows")
        yield part, decode_json(part)


def from_native(
    raw,
    manifest=None,
    *,
    source_ordinal=None,
    row_start=None,
    row_count=None,
    comparison_fields="legacy-v1",
):
    """Convert bounded native bytes; file callers use the streaming entrypoint."""
    if type(raw) is not bytes or len(raw) > MAX_NATIVE_DOCUMENT:
        raise InvalidResearch("native evidence byte budget")
    return _from_native_stream(
        io.BytesIO(raw),
        manifest,
        source_ordinal=source_ordinal,
        row_start=row_start,
        row_count=row_count,
        comparison_fields=comparison_fields,
    )


def _from_native_stream(
    stream,
    manifest=None,
    *,
    source_ordinal=None,
    row_start=None,
    row_count=None,
    comparison_fields="legacy-v1",
):
    """Verify the entire seekable export before publishing a bounded partition.

    A first pass verifies exact NDJSON commitments and the terminal manifest.
    The second pass verifies all source rows and retains only explicitly selected
    source-local rows. Each pass has its own digest, so changed backing bytes
    cannot pass through a previously checked commitment.
    """
    if comparison_fields not in COMPARISON_FIELDS:
        raise InvalidResearch("unsupported comparison fields mode")
    per_field = comparison_fields == "per-field-v2"
    manifest_schema = NATIVE_MANIFEST_V2 if per_field else "pcap-evidence.bgp.evidence-manifest.v1"
    narrowed = row_start is not None or row_count is not None
    if narrowed:
        row_start = 0 if row_start is None else _uint(row_start, "partition row start")
        if row_count is None or type(row_count) is not int or not 1 <= row_count <= MAX_ROWS:
            raise InvalidResearch("explicit partition row count between 1 and 10000 required")
    else:
        row_start = 0
    rows_count, rows_bytes, row_hash = 0, 0, hashlib.sha256()
    terminal = None
    for part, value in _native_lines(stream):
        if type(value) is dict and value.get("schema") in (
            "pcap-evidence.bgp.evidence-manifest.v1",
            NATIVE_MANIFEST_V2,
        ):
            if terminal is not None:
                raise InvalidResearch("multiple native manifests")
            terminal = value
        else:
            if terminal is not None:
                raise InvalidResearch("native rows after terminal manifest")
            rows_count += 1
            if rows_count > MAX_NATIVE_ROWS:
                raise InvalidResearch("native evidence record budget")
            rows_bytes += len(part)
            row_hash.update(part)
    if manifest is None:
        manifest = terminal
    elif terminal is not None and canonical(manifest) != canonical(terminal):
        raise InvalidResearch("sidecar/terminal manifest mismatch")
    _keys(
        manifest,
        MANIFEST_KEYS
        + ("semantic_identity",)
        + (("comparison_fields", "field_availability_schema") if per_field else ()),
        label="native manifest",
    )
    if terminal is None and rows_bytes + len(_compact(manifest)) + 1 > MAX_NATIVE_DOCUMENT:
        raise InvalidResearch("native evidence byte budget including manifest")
    if manifest["schema"] != manifest_schema or manifest["complete"] is not True:
        raise InvalidResearch("incomplete native evidence manifest")
    for flag in ("endpoint_state_claimed", "source_authenticated", "resume_cursor_supported"):
        if manifest[flag] is not False:
            raise InvalidResearch("native manifest authority flag")
    if type(manifest["replay_relationship"]) is not str or manifest["replay_relationship"] not in {
        "unknown",
        "internal",
        "external",
    }:
        raise InvalidResearch("native replay relationship")
    if manifest["semantic_profile"] != NATIVE_PROFILE:
        raise InvalidResearch("unsupported native semantic profile")
    if manifest["rows_digest_scope"] != "exact_ndjson_rows_including_newlines_excluding_manifest":
        raise InvalidResearch("native row digest scope")
    _hash(manifest["semantic_identity"], "native semantic identity")
    if (
        _uint(manifest["rows"]) != rows_count
        or _uint(manifest["rows_bytes"]) != rows_bytes
        or _hash(manifest["rows_sha256"], "native rows hash") != row_hash.hexdigest()
    ):
        raise InvalidResearch("native row count/bytes/digest mismatch")
    if per_field:
        entries, by_ordinal = _availability_manifest(manifest)
    else:
        entries, by_ordinal = _native_sequence(manifest["sequence"])
        payload = _native_manifest_payload(manifest)
        expected = _domain_hash("pcap-evidence/bgp-evidence-manifest/v1", _compact(payload))
        if manifest["semantic_identity"] != expected:
            raise InvalidResearch("native manifest semantic identity mismatch")
    coverage_keys = _coverage_keys(manifest["coverage"])
    quarantine_available = "quarantined" in coverage_keys
    for key in coverage_keys:
        if key not in {"witnesses", "count_unit"}:
            _uint(manifest["coverage"][key], "native coverage count")
    if (
        manifest["coverage"]["count_unit"]
        != "rows_except_records_unknown_mrt_record_time_and_timestamp_regressions"
        or _uint(manifest["coverage"]["rows"]) != rows_count
    ):
        raise InvalidResearch("native coverage row count/unit mismatch")
    if source_ordinal is None:
        if len(entries) != 1:
            raise InvalidResearch("multiple sources require explicit source ordinal")
        source_ordinal = 0
    source_ordinal = _uint(source_ordinal, "selected source ordinal")
    if source_ordinal not in by_ordinal:
        raise InvalidResearch("selected native source ordinal absent")
    selected, observations = by_ordinal[source_ordinal], []
    row_required = (
        "schema",
        "provisional",
        "sequence_ordinal",
        "source_id",
        "checkpoint_id",
        "source_sha256",
        "full_source_bytes",
        "store_seal",
        "record_ordinal",
        "record_offset",
        "record_bytes",
        "record_type",
        "subtype",
        "record_sha256",
        "mrt_record_time",
        "rib_originated_time_ns",
        "observation_time_ns",
        "event",
        "observation",
        "window_disposition",
        "asn_disposition",
        "selected",
        "certain_occurrence_time_claimed",
    )
    records = {
        ordinal: {"count": 0, "end": 0, "last": None, "time": None} for ordinal in by_ordinal
    }
    previous_anchor = None
    counts = {
        key: 0
        for key in coverage_keys
        if key not in {"witnesses", "witnesses_truncated", "count_unit"}
    }
    witnesses = manifest["coverage"]["witnesses"]
    witness_count = source_rows = retained_bytes = 0
    replay_hash, replay_bytes, replay_count = hashlib.sha256(), 0, 0
    replay_terminal = False
    row_schemas = set()
    stream.seek(0)
    for part, row in _native_lines(stream):
        if type(row) is dict and row.get("schema") in (
            "pcap-evidence.bgp.evidence-manifest.v1",
            NATIVE_MANIFEST_V2,
        ):
            if replay_terminal or terminal is None or canonical(row) != canonical(terminal):
                raise InvalidResearch("native manifest changed between verification passes")
            replay_terminal = True
            continue
        if replay_terminal:
            raise InvalidResearch("native rows after terminal manifest during verification")
        replay_hash.update(part)
        replay_bytes += len(part)
        replay_count += 1
        _keys(
            row,
            row_required + (("field_availability",) if per_field else ()),
            ("entry_index",),
            "native evidence row",
        )
        allowed_schemas = (
            (NATIVE_ROW_V2, NATIVE_ROW_V5) if per_field else (NATIVE_ROW_LEGACY, NATIVE_ROW_V5)
        )
        if row["schema"] not in allowed_schemas or row["provisional"] is not True:
            raise InvalidResearch("invalid native evidence row schema")
        row_schemas.add(row["schema"])
        if len(row_schemas) > 1:
            raise InvalidResearch("native evidence rows mix row schemas")
        ordinal = _uint(row["sequence_ordinal"], "native source ordinal")
        entry = by_ordinal.get(ordinal)
        if entry is None:
            raise InvalidResearch("native row source ordinal absent")
        if type(row["selected"]) is not bool or row["certain_occurrence_time_claimed"] is not False:
            raise InvalidResearch("native row selection/authority flags")
        for key in ("record_type", "subtype"):
            if type(row[key]) is not int or not 0 <= row[key] < 1 << 16:
                raise InvalidResearch("native MRT record type/subtype must be u16 JSON integers")
        time = row["mrt_record_time"]
        _keys(
            time,
            ("seconds", "microseconds", "validity", "precision", "time_ns"),
            label="native record time",
        )
        seconds = time["seconds"]
        micros = time["microseconds"]
        if (
            type(seconds) is not int
            or not 0 <= seconds < 1 << 32
            or micros is not None
            and (type(micros) is not int or not 0 <= micros < 1 << 32)
        ):
            raise InvalidResearch("native MRT raw timestamp must be u32 JSON integers")
        if row["record_type"] != 17:
            validity, precision, time_ns = "seconds", "seconds", seconds * 1_000_000_000
        elif micros is None:
            validity, precision, time_ns = "missing_microseconds", "unknown", None
        elif micros >= 1_000_000:
            validity, precision, time_ns = "invalid_microseconds", "unknown", None
        else:
            validity, precision, time_ns = (
                "microseconds",
                "microseconds",
                seconds * 1_000_000_000 + micros * 1000,
            )
        reported_ns = None if time["time_ns"] is None else _signed(time["time_ns"], "native time")
        if time["validity"] != validity or time["precision"] != precision or reported_ns != time_ns:
            raise InvalidResearch("native MRT time representation mismatch")
        for key in ("rib_originated_time_ns", "observation_time_ns"):
            if row[key] is not None:
                _signed(row[key], key)
        if time_ns is None and row["observation_time_ns"] is not None:
            raise InvalidResearch("unknown MRT time cannot establish an observation time label")
        for row_key, entry_key in (
            ("source_sha256", "source_sha256"),
            ("store_seal", "store_seal"),
            ("source_id", "source_id"),
            ("checkpoint_id", "checkpoint_id"),
        ):
            if row[row_key] != entry[entry_key]:
                raise InvalidResearch("native row source/seal mismatch")
        if _uint(row["full_source_bytes"]) != _uint(entry["source_bytes"]):
            raise InvalidResearch("native row source length mismatch")
        offset, size = _uint(row["record_offset"]), _uint(row["record_bytes"])
        if size < 12 or offset + size > _uint(entry["source_bytes"]):
            raise InvalidResearch("native record range outside source")
        record_ordinal = _uint(row["record_ordinal"])
        if record_ordinal >= _uint(entry["record_count"]):
            raise InvalidResearch("native record ordinal outside source")
        _hash(row["record_sha256"], "native record digest")
        if row.get("entry_index") is not None:
            _uint(row["entry_index"], "native entry index")
        anchor = (
            ordinal,
            offset,
            None if row.get("entry_index") is None else _uint(row["entry_index"]),
        )
        ordered_anchor = ordinal, record_ordinal, -1 if anchor[2] is None else anchor[2]
        if previous_anchor is not None and ordered_anchor <= previous_anchor:
            raise InvalidResearch("native chronology order mismatch")
        previous_anchor = ordered_anchor
        record_identity = (
            offset,
            size,
            row["record_sha256"],
            row["record_type"],
            row["subtype"],
            _compact(time),
        )
        inventory = records[ordinal]
        if record_ordinal == inventory["count"] - 1:
            if inventory["last"] != record_identity:
                raise InvalidResearch("native entry record identity mismatch")
        else:
            if record_ordinal != inventory["count"]:
                raise InvalidResearch("native chronology coverage incomplete")
            if offset != inventory["end"]:
                raise InvalidResearch("native record ranges leave source gap or overlap")
            inventory.update(count=inventory["count"] + 1, end=offset + size, last=record_identity)
            counts["records"] += 1
            counts["unknown_mrt_record_time"] += time_ns is None
            counts["timestamp_regressions"] += (
                time_ns is not None
                and inventory["time"] is not None
                and time_ns < inventory["time"]
            )
            # Unknown labels interrupt adjacent-record comparison. Each source
            # has its own clock and record inventory; entries do not multiply it.
            inventory["time"] = time_ns
        counts["rows"] += 1
        counts["observations"] += row["observation"] is not None
        counts["selected"] += row["selected"]
        routes = row["observation"].get("routes") if type(row["observation"]) is dict else None
        counts["route_free"] += not (type(routes) is list and routes)
        status = _native_status(row["event"])
        status_counts = _status_counts(status)
        for key, counted in status_counts.items():
            if key in counts:
                counts[key] += counted
        counts["unknown_time"] += row["window_disposition"] == "unknown_time"
        counts["unknown_asn"] += row["asn_disposition"] == "unknown_asn"
        reasons = []
        if row["window_disposition"] == "unknown_time":
            reasons.append("unknown_time")
        if time_ns is None:
            reasons.append(validity)
        if row["asn_disposition"] == "unknown_asn":
            reasons.append("unknown_asn")
        if any(
            counted
            for key, counted in status_counts.items()
            if key != "quarantined" or quarantine_available
        ):
            reasons.append(status)
        for reason in reasons:
            if witness_count < len(witnesses):
                expected_witness = {
                    "sequence_ordinal": str(ordinal),
                    "source_sha256": entry["source_sha256"],
                    "record_ordinal": str(record_ordinal),
                    "record_offset": str(offset),
                    "record_sha256": row["record_sha256"],
                    "entry_index": None if anchor[2] is None else str(anchor[2]),
                    "reason": reason,
                }
                if witnesses[witness_count] != expected_witness:
                    raise InvalidResearch("native coverage witness contradicts row evidence")
            witness_count += 1
        if per_field:
            reference = {
                key: row.get(key)
                for key in (
                    "sequence_ordinal",
                    "source_sha256",
                    "store_seal",
                    "record_ordinal",
                    "record_offset",
                    "record_sha256",
                    "entry_index",
                )
            }
            _availability(row["field_availability"], reference, row["observation"])
        if ordinal == source_ordinal:
            retain = source_rows >= row_start and (
                row_count is None or source_rows < row_start + row_count
            )
            source_rows += 1
            if retain:
                projected = _native_observation(row, per_field=per_field)
                retained_bytes += len(canonical(projected)) + 1
                if len(observations) >= MAX_ROWS or retained_bytes > MAX_DOCUMENT:
                    raise InvalidResearch(
                        "native interpretation output budget exceeded; use explicit row partition"
                    )
                observations.append(projected)
    if replay_terminal != (terminal is not None):
        raise InvalidResearch("native manifest changed between verification passes")
    if (
        replay_count != rows_count
        or replay_bytes != rows_bytes
        or replay_hash.digest() != row_hash.digest()
    ):
        raise InvalidResearch("native rows changed between verification passes")
    if any(
        inventory["count"] != _uint(by_ordinal[ordinal]["record_count"])
        for ordinal, inventory in records.items()
    ):
        raise InvalidResearch("native chronology coverage incomplete")
    if any(
        inventory["end"] != _uint(by_ordinal[ordinal]["source_bytes"])
        for ordinal, inventory in records.items()
    ):
        raise InvalidResearch("native record ranges do not cover full source")
    if any(_uint(manifest["coverage"][key]) != value for key, value in counts.items()):
        raise InvalidResearch("native coverage contradicts row evidence")
    if len(witnesses) > witness_count or _uint(
        manifest["coverage"]["witnesses_truncated"]
    ) != witness_count - len(witnesses):
        raise InvalidResearch("native coverage witness truncation contradicts row evidence")
    if narrowed and (row_start >= source_rows or row_start + row_count > source_rows):
        raise InvalidResearch("native partition outside selected source rows")
    config = {
        "semantic_profile": manifest["semantic_profile"],
        "replay_relationship": manifest["replay_relationship"],
    }
    result = {
        "schema": SCHEMA_V2 if per_field else SCHEMA,
        "source": {"sha256": selected["source_sha256"], "bytes": selected["source_bytes"]},
        "normalization": {
            "profile": NORMALIZATION_V2 if per_field else NORMALIZATION,
            "config_sha256": digest(canonical(config)),
        },
        "producer": {
            "id": "pcap-evidence-native",
            # The rows' own schema; an export without rows names the mode's.
            "version": next(
                iter(row_schemas), NATIVE_ROW_V2 if per_field else NATIVE_ROW_LEGACY
            ).removeprefix("pcap-evidence.bgp."),
            "adapter_version": "4" if per_field else "3",
            "origin": "native_evidence",
            "command": [],
        },
        "observations": observations,
        "native_evidence": manifest,
        "native_coverage_verification": "complete"
        if quarantine_available
        else "legacy_quarantine_unavailable",
    }
    if narrowed:
        result["native_partition"] = {
            "schema": "pcap-evidence.bgp.interpretation-partition.v1",
            "source_ordinal": str(source_ordinal),
            "row_start": str(row_start),
            "row_end": str(row_start + row_count),
            "source_rows": str(source_rows),
            "whole_export_verified": True,
        }
    return validate(result)


def convert_native_file(
    rows_path,
    manifest_path=None,
    *,
    source_ordinal=None,
    row_start=None,
    row_count=None,
    comparison_fields="legacy-v1",
):
    manifest = None if manifest_path is None else read_json(manifest_path)
    with Path(rows_path).open("rb") as stream:
        return _from_native_stream(
            stream,
            manifest,
            source_ordinal=source_ordinal,
            row_start=row_start,
            row_count=row_count,
            comparison_fields=comparison_fields,
        )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    native = commands.add_parser("native", help="convert native source-bound NDJSON")
    native.add_argument("rows", type=Path)
    native.add_argument("manifest", type=Path, nargs="?")
    native.add_argument("--source-ordinal", type=int)
    native.add_argument(
        "--comparison-fields", choices=sorted(COMPARISON_FIELDS), default="legacy-v1"
    )
    native.add_argument(
        "--row-start", type=int, help="source-local zero-based row start; requires --row-count"
    )
    native.add_argument("--row-count", type=int, help="explicit bounded partition size (1..10000)")
    compare_parser = commands.add_parser("compare", help="compare attributed interpretations")
    compare_parser.add_argument("left", type=Path)
    compare_parser.add_argument("right", type=Path)
    compare_parser.add_argument("--max-rows", type=int, default=MAX_ROWS)
    compare_parser.add_argument("--output-bytes", type=int, default=MAX_DOCUMENT)
    args = parser.parse_args(argv)
    if args.command == "native":
        result = convert_native_file(
            args.rows,
            args.manifest,
            source_ordinal=args.source_ordinal,
            row_start=args.row_start,
            row_count=args.row_count,
            comparison_fields=args.comparison_fields,
        )
    else:
        result = compare(
            read_interpretation(args.left),
            read_interpretation(args.right),
            maximum=args.max_rows,
            output_limit=args.output_bytes,
        )
    print(canonical(result).decode("utf-8"))
    return 0


if __name__ == "__main__":
    try:
        status = main()
    except (ValueError, OSError) as error:
        print(canonical({"status": "ERROR", "reason": str(error)}).decode("utf-8"))
        status = 1
    raise SystemExit(status)
