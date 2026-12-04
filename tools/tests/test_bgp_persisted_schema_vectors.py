"""Independent v5/v6 side/version consistency witnesses; no source authority."""

import json
import unittest

from tools.schemas import ValidationError, validate
from tools.tests import ROOT

SCHEMA = json.loads((ROOT / "docs/schemas/bgp.association.schema.json").read_text())


def report(version, input_version, side):
    value = {
        "schema": f"pcap-evidence.bgp.association.v{version}",
        "policy": {
            "policy_id": "fixture",
            "namespace": "require_equal",
            "session": "ignore",
            "generation": "ignore",
            "flow": "ignore",
            "direction": "ignore",
            "spatial": "equal_prefix",
            "time": {"mode": "ignore_labels", "reason": "explicit fixture"},
        },
        "candidate_snapshot_sha256": None,
        "endpoint_state_established": False,
        "rib_established": False,
        "best_path_selected": False,
        "reachability_established": False,
        "attack_established": False,
        "causality_established": False,
        "source_authority_established": False,
        "normative_conformance_certified": False,
        "issues": [],
        "route_evidence": [],
        "internal_evidence": [
            {
                "evidence": {
                    "schema": f"pcap-evidence.association-input.v{input_version}",
                    "side": side,
                },
                "input_sha256": "1" * 64,
                "occurrences": "1",
                "reasons": [],
            }
        ],
        "selection_notes": [],
        "associations": [
            {
                "route": None,
                "internal": "0",
                "status": "unresolved",
                "reasons": ["no_route_evidence"],
                "time": {
                    "label_distance_ns": None,
                    "minimum_distance_ns": None,
                    "maximum_distance_ns": None,
                    "uncertainty_used": False,
                },
            }
        ],
    }
    return value


class Versions(unittest.TestCase):
    def test_flow_and_security_reports_are_v5(self):
        for side in ("internal_flow", "internal_security"):
            validate(report(5, 4, side), SCHEMA)

    def test_route_projection_requires_v6(self):
        validate(report(6, 3, "route_evidence"), SCHEMA)
        typed = report(6, 3, "route_evidence")
        typed["internal_evidence"][0]["evidence"]["native_disposition"] = {
            "action": "announce",
            "current": False,
        }
        validate(typed, SCHEMA)
        for disposition in (
            {"action": "reset", "current": False},
            {"action": "announce", "current": "false"},
        ):
            typed["internal_evidence"][0]["evidence"]["native_disposition"] = disposition
            with self.assertRaises(ValidationError):
                validate(typed, SCHEMA)

    def test_mixed_versions_and_wrong_side_are_rejected(self):
        for version, input_version, side in (
            (5, 3, "route_evidence"),
            (6, 4, "route_evidence"),
            (6, 3, "internal_flow"),
            (6, 4, "internal_security"),
        ):
            with self.assertRaises(ValidationError):
                validate(report(version, input_version, side), SCHEMA)
        bad = report(6, 3, "route_evidence")
        bad["source_authority_established"] = True
        with self.assertRaises(ValidationError):
            validate(bad, SCHEMA)


if __name__ == "__main__":
    unittest.main()
