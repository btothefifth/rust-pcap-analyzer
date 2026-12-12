"""Exercise the wire projection against committed jobs, including ordinal address proofs."""

import json
import os
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import case_writer, drilldown, job_key, transaction_rows
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import require_binary

HERE = Path(__file__).resolve()
SAMPLE = HERE.parent / "fixtures/schema_samples/transaction-row.v1.json"
SCHEMA = HERE.parents[2] / "docs/schemas/transaction-row.v1.schema.json"
CAPTURES = ROOT / "fixtures/semantics"


def committed(workspace, pin, row):
    job = workspace.call("run-job", dict(snapshot=pin, link=row["link"]))
    if job["state"] != "complete":
        raise AssertionError(job["state"])
    return workspace.call("open-job", dict(snapshot=pin, key=job["key"]))


def sample(workspace, snapshot, data, session, folder):
    # Fixed example executable IDs keep local compiler and debug paths out of the
    # sample. The same native export and evidence producers provide all references.
    snapshot = deepcopy(snapshot)
    snapshot["analysis"]["executables"] = {
        role: digest(["example", role]) for role in job_key.ROLES
    }
    job = job_key.envelope(snapshot, data, session)
    key = job["key"]
    folder.mkdir()
    native = workspace.native
    export = drilldown.export(native, data, session, key, folder)
    index = data["directory"] / data["runs"]["0"] / "range-index.bin"
    result = dict(
        job,
        export=export,
        replay=case_writer.replay(native, folder, key),
        bundles=case_writer.build(native, folder, key, {0: index}),
    )
    return transaction_rows.build(result, data)["rows"][1]


class TransactionRowsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.engine = require_binary(
            unittest.TestCase(), "pcap-session.exe" if os.name == "nt" else "pcap-session"
        )
        cls.ws = Workspace(cls.root / "ws", CAPTURES, cls.engine.parent)
        cls.oracle = read(CAPTURES / "modbus_transaction_search.expected.json")
        cls.ws.call("import", dict(path=cls.oracle["capture"], capture_point="local"))
        pin = cls.ws.call("refresh", {})["snapshot"]
        cls.snapshot, datasets = cls.ws.repo.open_snapshot(cls.ws.repo.load(), pin)
        (cls.data,) = datasets.values()
        cls.results = {}
        for link in cls.ws.call("query", dict(snapshot=pin))["sessions"]:
            result = committed(cls.ws, pin, link)
            first = result["export"]["packets"][0]["origin"]["frame"]
            name = cls.oracle["packets"][int(first) - 1]["session"]
            cls.results[name] = result
        cls.validator = Validator(json.loads(SCHEMA.read_bytes()))

    def test_sample_and_ordinal_address_proof(self):
        session = self.results["fc16"]["inputs"]["session"]
        row = sample(self.ws, self.snapshot, self.data, session, self.root / "stable")
        self.assertEqual(SAMPLE.read_bytes(), canonical(row) + b"\n")
        self.assertEqual(self.validator.errors(row), [])
        self.assertEqual((row["starting_address"], row["ordinal"], row["address"]), (99, 1, 100))
        self.assertNotEqual(row["start_reference"], row["address_reference"])
        altered = deepcopy(self.results["fc16"])
        bundle = altered["bundles"][0]
        target = next(f for f in bundle["fields"] if f["value"] == 3000)
        ref = next(r for r in bundle["references"] if r["sha256"] == target["address_reference"])
        ref["inputs"] = [target["reference"]]
        with self.assertRaises(Problem):
            transaction_rows.build(altered, self.data)
        with self.assertRaisesRegex(Problem, "transaction_evidence_mismatch"):
            transaction_rows.service_units(altered, self.data)

    def test_service_summary_preserves_wire_and_interpretation_limits(self):
        for result in self.results.values():
            full = transaction_rows.build(result, self.data)
            expected = {(digest(r["server"]), r["unit_id"]) for r in full["rows"]}
            summary = transaction_rows.service_units(result, self.data)
            self.assertCountEqual([(digest(r["server"]), r["unit_id"]) for r in summary], expected)
            self.assertTrue(all(set(r) == {"server", "unit_id"} for r in summary))
            size = sum(len(canonical(r)) + 1 for r in full["rows"] + full["maps"])
            if size:
                with patch.object(transaction_rows, "MAX_DOC", size - 1):
                    with self.assertRaisesRegex(Problem, "view_limit"):
                        transaction_rows.service_units(result, self.data)

    def test_all_items_and_witnesses_against_independent_oracle(self):
        self.assertEqual(self.results.keys(), self.oracle["sessions"].keys())
        ids = set()
        for name, want in self.oracle["sessions"].items():
            with self.subTest(name=name):
                result = self.results[name]
                projection = transaction_rows.build(result, self.data)
                self.assertTrue(set(want["undecoded"]) <= set(projection["undecoded"]))
                self.assertEqual(projection["maps"], [])
                observed = {(r["operation"], r["ordinal"]): r for r in projection["rows"]}
                self.assertEqual(len(projection["rows"]), len(want["rows"]))
                for item in want["rows"]:
                    row = observed[item["operation"], item["ordinal"]]
                    self.assertEqual(self.validator.errors(row), [])
                    self.assertEqual(row["analysis_key"], result["key"])
                    self.assertEqual(row["session"], result["inputs"]["session"])
                    self.assertEqual(row["scope"]["vlans"], [want["vlan"]])
                    self.assertEqual(row["source_function"], want["function"])
                    self.assertEqual(row["unit_id"], want["unit_id"])
                    self.assertEqual(
                        row["server"], dict(address=want["server"], port=want["server_port"])
                    )
                    self.assertEqual(row["request_time_ns"], want["request_time_ns"])
                    for key in ("space", "address", "address_basis", "value", "frame"):
                        self.assertEqual(row[key], item[key])
                    bundle = next(
                        b for b in result["bundles"] if b["bundle_sha256"] == row["bundle_sha256"]
                    )
                    refs = {r["sha256"]: r for r in bundle["references"]}
                    for key, value in row.items():
                        if key.endswith("_reference") and value is not None:
                            self.assertIn(value, refs)
                    for column, frame, offset in (
                        ("value_reference", item["frame"], item["value_offset"]),
                        ("start_reference", item["address_frame"], item["address_offset"]),
                    ):
                        if frame is not None:
                            (span,) = [refs[i] for i in refs[row[column]]["inputs"]]
                            self.assertEqual(
                                (span["frame"], span["packet_offset"], span["length"]),
                                (frame, offset, 2),
                            )
                    self.assertNotIn(row["id"], ids)
                    ids.add(row["id"])
        self.assertEqual(len(ids), 15)

    def test_pairing_limit_suppresses_only_read_address(self):
        result = deepcopy(self.results["fc23_read"])
        result["bundles"][0]["pairing"].update(status="unpaired", reason="transport_discontinuity")
        result["replay"]["analysis"]["transaction_candidates"][0].pop("read_mapping")
        rows = {r["operation"]: r for r in transaction_rows.build(result, self.data)["rows"]}
        self.assertEqual(rows["write"]["address"], 7)
        for name in (
            "request_time_ns",
            "address",
            "address_reference",
            "address_basis",
            "start_reference",
        ):
            self.assertIsNone(rows["read"][name])
        self.assertEqual(rows["read"]["value"], 3000)

    def test_split_fc23_selected_map_joins_wire_reference(self):
        workspace = Workspace(self.root / "rotated", ROOT, self.engine.parent)
        workspace.call("import", dict(path="fixtures/rotated/modbus/chain.json"))
        target = read(ROOT / "fixtures/rotated/modbus/expected.json")["sessions"]["target"]
        options = dict(register_map="crates/bundle/tests/fixtures/fc23-map.json")
        pin = workspace.call("refresh", options)["snapshot"]
        link = next(
            row
            for row in workspace.call("query", dict(snapshot=pin))["sessions"]
            if row["identity"] == target["identity"]
        )
        result = committed(workspace, pin, link)
        (_, datasets) = workspace.repo.open_snapshot(workspace.repo.load(), pin)
        projected = transaction_rows.build(result, datasets[link["input"]])
        speed = next(m for m in projected["maps"] if m["name"] == "pump_speed")
        wire = next(r for r in projected["rows"] if r["id"] == speed["row_id"])
        self.assertEqual(
            (wire["value"], wire["address"], wire["scope"]["interface"]), (4660, 0xABCD, 7)
        )
        self.assertEqual(speed["field_references"][0], wire["value_reference"])
        self.assertEqual(speed["value"], "4660")
        self.assertNotIn("map_id", wire)
        self.assertEqual(wire["request_time_ns"], speed["request_unix_ns"])
        self.assertEqual(wire["response_time_ns"], speed["response_unix_ns"])
        self.assertEqual(self.validator.errors(wire), [])
