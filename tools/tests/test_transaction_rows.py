"""Exercise the wire projection against committed jobs, including ordinal address proofs."""

import json
import os
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from scripts import timeline_fixture as fixture
from tools.desktop.investigation import case_writer, drilldown, job_key, transaction_rows
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import Plant, Site
from tools.tests.native import require_binary

HERE = Path(__file__).resolve()
SAMPLE = HERE.parent / "fixtures/schema_samples/transaction-row.v2.json"
SCHEMAS = HERE.parents[2] / "docs/schemas"
SCHEMA = SCHEMAS / "transaction-row.v2.schema.json"
EXCHANGE = HERE.parent / "fixtures/schema_samples/modbus-exchange.v2.json"
CAPTURES = ROOT / "fixtures/semantics"


EXCHANGES = Validator(json.loads((SCHEMAS / "modbus-exchange.v2.schema.json").read_bytes()))


def committed(workspace, pin, row):
    job = workspace.call("run-job", dict(snapshot=pin, link=row["link"]))
    if job["state"] != "complete":
        raise AssertionError(job["state"])
    return workspace.call("open-job", dict(snapshot=pin, key=job["key"]))


def stable(workspace, snapshot, data, session, folder):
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
        replay=drilldown.replay(native, folder, key),
        bundles=case_writer.build(native, folder, key, {0: index}),
    )
    return transaction_rows.build(result, data)


def sample(*args):
    projection = stable(*args)
    return projection["rows"][1], projection["exchanges"][0]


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
        row, exchange = sample(self.ws, self.snapshot, self.data, session, self.root / "stable")
        self.assertEqual(EXCHANGE.read_bytes(), canonical(exchange) + b"\n")
        self.assertEqual(EXCHANGES.errors(exchange), [])
        self.assertEqual(exchange["write"], dict(start=99, quantity=3))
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
            expected = {(digest(r["server"]), r["unit_id"]) for r in full["exchanges"]}
            summary = transaction_rows.service_units(result, self.data)
            self.assertCountEqual([(digest(r["server"]), r["unit_id"]) for r in summary], expected)
            self.assertTrue(all(set(r) == {"server", "unit_id"} for r in summary))
            charged = full["rows"] + full["exchanges"] + full["maps"]
            size = sum(len(canonical(r)) + 1 for r in charged)
            if size:
                with patch.object(transaction_rows, "MAX_REPLAY", size - 1):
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


class Association(unittest.TestCase):
    """How sure a pair is comes from the reason that the correlator gives."""

    known = read(ROOT / "tools/tests/fixtures/pair_reasons.json")

    def test_the_reasons_are_those_of_the_correlator(self):
        # A test of the correlator writes the same file from its own list.
        self.assertEqual(transaction_rows.PAIRED, self.known["paired"])
        self.assertEqual(transaction_rows.SEVERAL, {*self.known["ambiguous"]})
        for reason, sure in self.known["paired"].items():
            pair = dict(status="paired", reason=reason)
            self.assertEqual(transaction_rows.association(pair), sure)
        for reason in self.known["ambiguous"]:
            pair = dict(status="ambiguous", reason=reason)
            self.assertEqual(transaction_rows.association(pair), "ambiguous")

    def test_a_reason_that_nobody_knows_is_refused_and_not_taken_for_a_certain_one(self):
        for status, reason in (
            ("paired", "matched_by_something_new"),
            ("paired", "new_unverified_boundary"),
            ("paired", "identifier_reuse"),
            ("ambiguous", "another_reason"),
            ("unpaired", "matched_by_order"),
            ("likely", "response_not_observed"),
        ):
            with self.subTest(reason), self.assertRaises(Problem):
                transaction_rows.association(dict(status=status, reason=reason))


class ExchangeTests(unittest.TestCase):
    """Requests without a register value are the ones a value list cannot show."""

    CASES = {
        "read_coils": ("0100130025", "0105cd6bb20e1b"),
        "read_inputs": ("0200c40016", "0203acdb35"),
        "write_coil": ("050003ff00", "050003ff00"),
        "clear_coil": ("0500040000", "0500040000"),
        "write_coils": ("0f0013000a02cd01", "0f0013000a"),
        "mask": ("16000400f20025", "16000400f20025"),
        "rejected": ("0600640001", "8602"),
        "rejected_read": ("0300640001", "8302"),
        "unanswered": ("0600650007", ""),
        "device_id": ("2b0e0100", ""),
    }

    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        source = root / "captures"
        source.mkdir()
        capture = fixture.Capture()
        for name, (request, response) in cls.CASES.items():
            capture.start(name)
            capture.exchange(name, name, request, response, unit=len(capture.flows))
            capture.end(name)
        (source / "mixed.pcap").write_bytes(capture.raw)
        cls.ws = Workspace(root / "ws", source, require_binary(cls(), "pcap-session").parent)
        cls.ws.call("import", dict(path="mixed.pcap", capture_point="local"))
        cls.pin = cls.ws.call("refresh", {})["snapshot"]
        cls.exchanges = cls.search(relation="exchanges")
        cls.rows = cls.search()

    def runTest(self):
        pass

    @classmethod
    def search(cls, **request):
        return cls.ws.call(
            "search-transactions", dict(snapshot=cls.pin, mode="complete", **request)
        )

    def named(self, result):
        names = list(self.CASES)
        found = {name: [] for name in names}
        for row in result["rows"]:
            found[names[row["unit_id"] - 1]].append(row)
        return found

    def test_each_request_yields_one_exchange(self):
        found = self.named(self.exchanges)
        self.assertEqual({k: len(v) for k, v in found.items()}, dict.fromkeys(self.CASES, 1))
        for (row,) in found.values():
            self.assertEqual(EXCHANGES.errors(row), [])
            self.assertEqual(row["client"]["address"], "192.0.2.1")
            self.assertEqual(row["server"], dict(address="192.0.2.2", port=502))

        def show(name):
            (row,) = found[name]
            return tuple(
                row[k]
                for k in ("source_function", "operation", "space", "outcome", "exception_code")
            )

        self.assertEqual(show("read_coils"), (1, "read", "coil", "answered", None))
        self.assertEqual(show("read_inputs"), (2, "read", "discrete_input", "answered", None))
        self.assertEqual(show("mask"), (22, "write", "holding_register", "answered", None))
        self.assertEqual(show("rejected"), (6, "write", "holding_register", "exception", 2))
        self.assertEqual(show("rejected_read"), (3, "read", "holding_register", "exception", 2))
        self.assertEqual(show("unanswered"), (6, "write", "holding_register", "unanswered", None))
        self.assertEqual(show("device_id")[:3], (43, "other", None))
        self.assertEqual(found["read_coils"][0]["read"], dict(start=19, quantity=37))
        self.assertEqual(found["write_coils"][0]["write"], dict(start=19, quantity=10))
        self.assertEqual(found["mask"][0]["write"], dict(start=4, quantity=1))
        self.assertIsNone(found["write_coil"][0]["read"])

    def test_written_coils_are_items_and_rejected_writes_say_so(self):
        found = self.named(self.rows)
        errors = Validator(json.loads(SCHEMA.read_bytes())).errors
        for rows in found.values():
            for row in rows:
                self.assertEqual(errors(row), [])
        coils = [(r["address"], r["value"], r["space"]) for r in found["write_coils"]]
        bits = "1011001110"
        self.assertEqual(coils, [(19 + i, int(b), "coil") for i, b in enumerate(bits)])
        self.assertEqual([(r["address"], r["value"]) for r in found["write_coil"]], [(3, 1)])
        self.assertEqual([(r["address"], r["value"]) for r in found["clear_coil"]], [(4, 0)])
        self.assertEqual(found["rejected"][0]["outcome"], "exception")
        self.assertEqual(found["unanswered"][0]["outcome"], "unanswered")
        for name in ("read_coils", "read_inputs", "mask", "rejected_read", "device_id"):
            self.assertEqual(found[name], [], name)

    def test_a_refused_function_keeps_its_exception_without_a_pair(self):
        plant = Plant().connect("poll").exchange("poll", "0800040000", "880b")
        rows = Site(self, {("a.pcap", "local"): plant}).search(relation="exchanges")["rows"]
        found = [(r["role"], r["source_function"], r["outcome"], r["exception_code"]) for r in rows]
        self.assertEqual(
            found, [("request", 8, "unresolved", None), ("response", 8, "exception", 11)]
        )
        self.assertEqual({r["pairing_status"] for r in rows}, {"unpaired"})

    def test_exchange_predicates(self):
        def units(**where):
            result = self.search(relation="exchanges", where=where)
            self.assertEqual(result["relation"], "exchanges")
            return sorted(list(self.CASES)[r["unit_id"] - 1] for r in result["rows"])

        self.assertEqual(units(outcome="exception"), ["rejected", "rejected_read"])
        self.assertEqual(
            units(operation="write", outcome="answered"),
            ["clear_coil", "mask", "write_coil", "write_coils"],
        )
        self.assertEqual(units(source_function=43), ["device_id"])
        self.assertEqual(units(client="192.0.2.9"), [])
        for relation, where in (
            ("exchanges", dict(value=1)),
            ("exchanges", dict(map_name="x")),
            ("items", dict(client="192.0.2.1")),
            ("other", {}),
        ):
            with self.subTest(where=where), self.assertRaises(Problem):
                self.search(relation=relation, where=where)
