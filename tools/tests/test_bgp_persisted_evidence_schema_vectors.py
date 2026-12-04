"""Named v4 structural migration (decimal-string witness indices); no runtime proof."""

import copy
import json
import unittest

from tools.schemas import ValidationError, validate
from tools.tests import ROOT
from tools.tests import test_bgp_persisted_schema_vectors as legacy

SCHEMA = json.loads((ROOT / "docs/schemas/bgp.association.v7.schema.json").read_text())


def full_report():
    value = legacy.report(2, 3, "route_evidence")
    value["schema"] = "pcap-evidence.bgp.association.v7"
    value["associations"][0]["semantic_relation"] = "unavailable"
    value["selection_notes"] = [
        {
            "reason": "metadata_only",
            "source_event_kind": "gap",
            "witness": {
                "side": "right",
                "source_store": {
                    "sealed_store": {"schema": "pcap-evidence.bgp.mrt-source-store.v1"}
                },
                "note_plane": "source_container_event",
                "source_event_index": "2",
                "source_record_index": "1",
                "bound_observation_index": None,
                "context": None,
                "continuity_cuts": [],
                "source_event": {"schema": "pcap-evidence.bgp.mrt-session-event.v2"},
            },
        }
    ]
    return value


class EvidenceVersions(unittest.TestCase):
    def test_v4_and_route_free_shape_are_admitted(self):
        value = full_report()
        validate(value, SCHEMA)
        value["internal_evidence"] = []
        value["associations"][0]["internal"] = None
        validate(value, SCHEMA)

    def test_new_members_under_legacy_and_legacy_under_new_are_denied(self):
        value = full_report()
        with self.assertRaises(ValidationError):
            validate(value, legacy.SCHEMA)
        with self.assertRaises(ValidationError):
            validate(legacy.report(2, 3, "route_evidence"), SCHEMA)
        for key in ("semantic_relation",):
            changed = copy.deepcopy(value)
            del changed["associations"][0][key]
            with self.assertRaises(ValidationError):
                validate(changed, SCHEMA)
        for relation in ("incomparable", None, True):
            changed = copy.deepcopy(value)
            changed["associations"][0]["semantic_relation"] = relation
            with self.assertRaises(ValidationError):
                validate(changed, SCHEMA)
        changed = copy.deepcopy(value)
        changed["selection_notes"][0]["source_event_kind"] = "withdraw"
        with self.assertRaises(ValidationError):
            validate(changed, SCHEMA)

    def test_every_written_source_event_is_admitted(self):
        # An MRT record without a replay event is referenced by its summary.
        # A captured store's witness carries only the event and its index.
        captured = ("side", "source_store", "note_plane", "source_event_index", "source_event")
        for event in (
            "pcap-evidence.bgp.mrt-session-event.v2",
            "pcap-evidence.bgp.mrt-record-summary.v1",
            "pcap-evidence.bgp.bmp-event.v2",
            "pcap-evidence.bgp.captured-source-event.v5",
            "pcap-evidence.bgp.captured-source-event.v6",
        ):
            value = full_report()
            witness = value["selection_notes"][0]["witness"]
            witness["source_event"] = {"schema": event}
            validate(value, SCHEMA)
            value["selection_notes"][0]["witness"] = {key: witness[key] for key in captured}
            validate(value, SCHEMA)
        value = full_report()
        value["selection_notes"][0]["witness"]["source_event"] = {
            "schema": "pcap-evidence.bgp.route-evidence.v2"
        }
        with self.assertRaises(ValidationError):
            validate(value, SCHEMA)

    def test_v3_numeric_witness_indices_are_denied(self):
        for key in ("source_event_index", "source_record_index", "bound_observation_index"):
            changed = full_report()
            changed["selection_notes"][0]["witness"][key] = 1
            with self.assertRaises(ValidationError):
                validate(changed, SCHEMA)
        changed = full_report()
        changed["selection_notes"][0]["witness"]["source_event_index"] = "01"
        with self.assertRaises(ValidationError):
            validate(changed, SCHEMA)


OCCURRENCE_SCHEMA = json.loads(
    (ROOT / "docs/schemas/bgp.route-occurrence-reference.schema.json").read_text()
)


def occurrence(version):
    value = {
        "schema": f"pcap-evidence.bgp.route-occurrence-reference.v{version}",
        "record_id": "source-label",
        "source_occurrence_id": "journal:exact-ordinal",
        "normalized_observation_sha256": "ab" * 32,
        "route_index": "0",
        "route_key": {
            "source_id": "capture",
            "partition_id": "capture:life:1",
            "source_kind": "captured",
            "session": "1",
            "generation": "0",
            "direction": 0,
            "peer": None,
            "afi": 1,
            "safi": 1,
            "prefix": "203.0.113.0/24",
            "path_id": None,
        },
        "original_namespace": "capture",
        "captured_lifecycle": "1",
        "source_record_index": "3",
        "source_start": "100",
        "source_end": "200",
        "journal_record_sha256": "cd" * 32,
        "checkpoint_id": None,
        "clock": {
            "policy": "source_label",
            "clock_id": "capture:source",
            "reported_uncertainty_ns": None,
        },
        "observed_at_ns": "-1",
        "semantic_identity": None,
        "provenance": {
            "coordinate_system": "captured_packet",
            "import_context": None,
            "captured_evidence": {},
        },
        "normalized_observation": {"schema": "pcap-evidence.bgp.route-evidence.v2"},
    }
    if version == 4:
        value["native_origin"] = {
            "event_index": "2",
            "version_index": "0",
            "route_index": "0",
            "observation_sha256": "ab" * 32,
        }
    return value


class OccurrenceVersions(unittest.TestCase):
    def test_explicit_versions_admit_exact_shapes(self):
        for version in (3, 4):
            validate(occurrence(version), OCCURRENCE_SCHEMA)

    def test_origin_requires_v2_and_v2_requires_complete_origin(self):
        value = occurrence(4)
        for change in ("v3", "missing", "extra", "bool", "uppercase"):
            bad = copy.deepcopy(value)
            if change == "v3":
                bad["schema"] = "pcap-evidence.bgp.route-occurrence-reference.v3"
            if change == "missing":
                del bad["native_origin"]
            if change == "extra":
                bad["native_origin"]["current"] = True
            if change == "bool":
                bad["native_origin"]["event_index"] = True
            if change == "uppercase":
                bad["native_origin"]["observation_sha256"] = "AB" * 32
            with self.assertRaises(ValidationError):
                validate(bad, OCCURRENCE_SCHEMA)
        for version in (3, 4):
            bad = occurrence(version)
            bad["unrecognized"] = None
            with self.assertRaises(ValidationError):
                validate(bad, OCCURRENCE_SCHEMA)
