"""Offline contract tests for the investigation snapshot and projection checks."""

import hashlib
import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from tools.desktop.investigation import snapshots
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.schemas import Validator
from tools.tests import ROOT

HERE = Path(__file__).resolve()
SAMPLE = HERE.parent / "fixtures/schema_samples/investigation-snapshot.v1.json"
SCHEMA = HERE.parents[2] / "docs/schemas/investigation-snapshot.v1.schema.json"

# Committed receipt digests from the native, two-member milestone examples.
RECEIPTS = {
    "modbus": [
        "ffa4d990e726c0133d4af90dfa537855bd081b3271bd227ac8dc717ea4d2fee7",
        "a60868c0bd3b64870d2b0a9dd647144cec2d6c882091880d71ca1766bb97d0d1",
    ],
    "dnp3": [
        "20905f010c4b12368cd3690a88480a828f0df67ff1840ac91bd5e992bc09a730",
        "466b02c68a8d7f3dc28ea4984b6b027ac7c122e1d836fd61180f742d24ebf8ce",
    ],
}


def file_hash(path):
    return hashlib.sha256((ROOT / path).read_bytes()).hexdigest()


def inputs(name):
    header = json.loads((ROOT / f"fixtures/rotated/{name}/chain.json").read_bytes())["header"]
    receipts = RECEIPTS[name]
    # Only fields the snapshot consumes from a projection manifest.
    manifest = dict(
        schema="pcap-evidence.projection-manifest.v1",
        capture_point=header["capture_point"],
        epoch=header["epoch"],
        revision="1",
        members=[
            dict(member=i, revision="1", receipt_sha256=sha, status="committed", reason=None)
            for i, sha in enumerate(receipts, 1)
        ],
        indices=[dict(receipts=[sha]) for sha in receipts],
        template_revision=1,
        template_sha256=file_hash("docs/search/session-template.v1.json"),
        builder="pcap-evidence-search/0.1.0",
        index_format=5,
    )
    return header, manifest


def sample():
    # Fixed example executable bytes keep compiler versions out of this golden.
    roles = {
        role: hashlib.sha256(f"example {role}".encode()).hexdigest()
        for role in ("index", "search", "session", "bundle", "stream", "history", "snapshot")
    }
    model = dict(
        id="fc23-example",
        version="1",
        sha256=file_hash("crates/bundle/tests/fixtures/fc23-map.json"),
    )
    analysis = snapshots.analysis(roles, digest({"profile": "offline"}), [model])
    views = {
        name: dict(schema_version=1, builder_sha256=digest({"example": name}))
        for name in ("transactions", "quality", "topology", "timelines")
    }
    entries = [snapshots.chain_entry(*inputs(name)) for name in ("dnp3", "modbus")]
    return snapshots.build(entries, analysis, snapshots.search_identity(inputs("modbus")[1]), views)


class Snapshots(unittest.TestCase):
    def test_two_chains_match_the_canonical_golden_in_either_order(self):
        value = sample()
        self.assertEqual(Validator(json.loads(SCHEMA.read_bytes())).errors(value), [])
        self.assertEqual(SAMPLE.read_bytes(), canonical(value) + b"\n")
        self.assertEqual(digest(value), hashlib.sha256(SAMPLE.read_bytes()[:-1]).hexdigest())
        entries = value["inputs"]
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0], snapshots.chain_entry(*inputs("modbus")))
        self.assertEqual(entries[1], snapshots.chain_entry(*inputs("dnp3")))
        for entry in entries:
            self.assertEqual(entry["head"], 2)
            self.assertEqual(entry["revision"], "1")
        rebuilt = snapshots.build(reversed(entries), value["analysis"], **value["projections"])
        self.assertEqual(canonical(value), canonical(rebuilt))
        with self.assertRaises(Problem):
            snapshots.build([*entries, entries[0]], value["analysis"])

    def test_executables_are_bound_by_role_and_content_only(self):
        with tempfile.TemporaryDirectory() as directory:
            one, two = Path(directory) / "one", Path(directory) / "two"
            one.write_bytes(b"example history")
            two.write_bytes(b"example history")
            roles = snapshots.executable_hashes({"history": one, "stream": two})
            self.assertEqual(roles["history"], roles["stream"])
            old = sample()
            config = old["analysis"]
            config["executables"] = roles
            before = snapshots.build(old["inputs"], config)
            one.write_bytes(b"example history v2")
            config["executables"] = snapshots.executable_hashes({"history": one, "stream": two})
            after = snapshots.build(old["inputs"], config)
            self.assertNotEqual(digest(before), digest(after))
            self.assertEqual(before["inputs"], after["inputs"])
            self.assertEqual(before["analysis"]["executables"], roles)
            self.assertNotIn(str(one).encode(), canonical(after))
            two.unlink()
            with self.assertRaises(Problem):
                snapshots.executable_hashes({"stream": two})

    def test_map_and_profile_identity_does_not_include_request_options(self):
        baseline = sample()
        models = [*baseline["analysis"]["maps"], dict(id="a", version="2", sha256="f" * 64)]
        roles = baseline["analysis"]["executables"]
        original = snapshots.analysis(roles, "0" * 64, models)
        self.assertEqual(original, snapshots.analysis(roles, "0" * 64, reversed(models)))
        self.assertNotEqual(original, snapshots.analysis(roles, "1" * 64, models))
        self.assertNotEqual(original, snapshots.analysis(roles, "0" * 64, models, "1"))
        with self.assertRaises(Problem):
            snapshots.analysis(roles, "0" * 64, [*models, dict(models[0], sha256="e" * 64)])
        before = snapshots.build(baseline["inputs"], original)
        original["maps"].clear()
        baseline["inputs"][0]["revision"] = "3"
        self.assertEqual(len(before["analysis"]["maps"]), 2)
        self.assertEqual(before["inputs"][0]["revision"], "1")

    def test_lone_capture_and_declared_text_have_distinct_capture_points(self):
        obj = dict(store="local", key="test", version="1")
        receipt = dict(
            schema="pcap-evidence.ingest-receipt.v1",
            object=obj,
            source={"sha256": "f" * 64},
            capture_point={"declared": None},
        )
        implicit = snapshots.lone_entry(receipt, "a" * 64)
        # Deliberately use a string containing the object identity itself.
        text = canonical(obj).decode()
        receipt["capture_point"]["declared"] = text
        explicit = snapshots.lone_entry(receipt, "b" * 64)
        config = sample()["analysis"]
        result = snapshots.build([explicit, implicit], config)
        self.assertEqual(Validator(json.loads(SCHEMA.read_bytes())).errors(result), [])
        self.assertEqual(result["inputs"], [implicit, explicit])
        self.assertEqual(implicit["capture_point"], obj)
        self.assertEqual(explicit["capture_point"], text)
        for entry in result["inputs"]:
            self.assertIsNone(entry["header_sha256"])
            self.assertEqual(entry["epoch"], receipt["source"]["sha256"])
            self.assertEqual(entry["head"], 0)
            self.assertFalse(snapshots.matches_search(result, entry, inputs("modbus")[1]))
        self.assertIsNone(result["projections"]["session_search"])

    def test_committed_prefix_and_gaps_are_part_of_coverage(self):
        header, manifest = inputs("modbus")
        manifest["members"][0].update(status="gap", reason="chain_gap")
        gap = snapshots.chain_entry(header, manifest)
        old = snapshots.build([gap], sample()["analysis"], snapshots.search_identity(manifest))
        self.assertTrue(snapshots.matches_search(old, gap, manifest))
        # Keep the exact digests while changing the gap semantics.
        restored = inputs("modbus")[1]
        entry = snapshots.chain_entry(header, restored)
        self.assertNotEqual(entry["receipts_sha256"], gap["receipts_sha256"])
        self.assertFalse(snapshots.matches_search(old, gap, restored))
        self.assertFalse(snapshots.matches_search(old, entry, restored))
        manifest["members"].append(dict(member=3, status="committed", receipt_sha256="e" * 64))
        manifest["indices"].append({"receipts": ["e" * 64]})
        self.assertFalse(snapshots.matches_search(old, gap, manifest))
        self.assertEqual(gap["head"], 2)

    def test_mismatched_chain_or_projection_is_pending(self):
        value = sample()
        entry = value["inputs"][0]
        _, manifest = inputs("modbus")
        self.assertTrue(snapshots.matches_search(value, entry, manifest))
        # A different physical layout preserves logical coverage.
        manifest["indices"] = [{"receipts": RECEIPTS["modbus"]}]
        self.assertTrue(snapshots.matches_search(value, entry, manifest))
        for key, changed in (
            ("epoch", "f" * 64),
            ("capture_point", "south"),
            ("revision", "2"),
            ("template_revision", 2),
            ("template_sha256", "f" * 64),
            ("builder", "v-next"),
            ("index_format", 6),
            ("indices", []),
            ("members", []),
            ("members", list(reversed(manifest["members"]))),
            ("members", manifest["members"][:1]),
        ):
            with self.subTest(key=key):
                other = dict(manifest, **{key: changed})
                self.assertFalse(snapshots.matches_search(value, entry, other))
        changed = deepcopy(manifest)
        changed["members"][0]["receipt_sha256"] = "a" * 64
        changed["indices"][0]["receipts"][0] = "a" * 64
        self.assertFalse(snapshots.matches_search(value, entry, changed))

    def test_derived_view_must_bind_snapshot_analysis_and_builder(self):
        value = sample()
        for name, projection in value["projections"]["derived"].items():
            manifest = dict(projection, snapshot_sha256=digest(value), analysis=value["analysis"])
            self.assertTrue(snapshots.matches_derived(value, name, manifest))
            for key, changed in (
                ("snapshot_sha256", "0" * 64),
                ("schema_version", 2),
                ("builder_sha256", "f" * 64),
                ("analysis", dict(value["analysis"], annotation_revision="1")),
            ):
                other = dict(manifest, **{key: changed})
                self.assertFalse(snapshots.matches_derived(value, name, other))
            self.assertFalse(snapshots.matches_derived(value, "absent", manifest))

    def test_foreign_cursor_link_or_case_request_fails_before_resolution(self):
        for artifact in ("cursor", "link", "case_export"):
            snapshots.require_snapshot("a" * 64, "a" * 64, artifact)
            with self.assertRaises(Problem) as caught:
                snapshots.require_snapshot("a" * 64, "b" * 64, artifact)
            self.assertEqual(caught.exception.code, "snapshot_mismatch")

    def test_schema_refuses_paths_and_invalid_input_tags(self):
        validator = Validator(json.loads(SCHEMA.read_bytes()))
        for mutate in (
            lambda v: v.update(locator="/tmp/data"),
            lambda v: v["analysis"].update(options={}),
            lambda v: v["analysis"]["executables"].update(stream="stream"),
            lambda v: v["inputs"][0].update(header_sha256=None),
            lambda v: v["inputs"][0].update(capture_point=dict(store="a", key="b", version="c")),
        ):
            value = sample()
            mutate(value)
            self.assertTrue(validator.errors(value))
