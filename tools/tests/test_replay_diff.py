"""Typed comparisons of workbench exports, native map results and product profiles."""

import json
import shutil
import tempfile
import unittest
from collections import Counter
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

from scripts.product_fixtures import conversation, examples, packet, pcap
from tools.desktop.investigation import diff, drilldown
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.desktop.workspace import Workspace
from tools.schemas import validate
from tools.tests import ROOT
from tools.tests.native import require_binary, run

SAMPLES = ROOT / "tools/tests/fixtures/schema_samples"
SCHEMA = ROOT / "docs/schemas/analysis-diff.v1.schema.json"
MODEL = ROOT / "crates/bundle/tests/fixtures/schema_samples/register-model.v2.json"


def side(bundles, export=None, **inputs):
    inputs.setdefault("session", digest("target"))
    return dict(
        snapshot=digest(["snapshot", inputs]),
        key=digest(inputs),
        inputs=inputs,
        bundles=bundles,
        export=export or {"packets": []},
    )


def fixture(version, role="request"):
    values = {"quantity": 2, "enabled": True}
    values.update({"count": 3} if version == 1 else {"count": 5})
    values["old" if version == 1 else "new"] = 23
    span = dict(
        sha256=digest("span"),
        object=dict(store="local", key="capture", version="1"),
        source_sha256=digest("capture"),
        member=1,
        frame="2",
        record_offset="88",
        packet_offset=54,
        length=12,
    )
    refs = [span]
    fields = []
    for name, value in values.items():
        ref = digest([version, name])
        kind = "boolean" if isinstance(value, bool) else "unsigned"
        refs.append(dict(sha256=ref, parameters=[dict(name="value_type", value=kind)]))
        fields.append(
            dict(role=role, name=name, value=value, reference=ref, witnesses=[span["sha256"]])
        )
    return side(
        [dict(protocol="modbus", fields=fields, references=refs, undecoded=[], interpretations=[])],
        profile_sha256=digest(version),
    )


def mapped(binary, root, version):
    model = json.loads(MODEL.read_bytes())
    entry = model["maps"][0]
    entry["version"] = str(version)
    entry["holding"][0]["scale_numerator"] = str(version)
    path = root / f"map-{version}.json"
    path.write_bytes(canonical(model))
    pin = sha256(path.read_bytes()).hexdigest()
    source = ROOT / "fixtures/semantics/modbus_fc23_split.pcap"
    bundles = json.loads(
        run(
            binary,
            "build",
            source,
            "--omit-payload",
            "--register-map",
            path,
            "--register-map-sha256",
            pin,
        ).stdout
    )["bundles"]
    return side(bundles, maps=[dict(id=entry["identifier"], version=str(version), sha256=pin)])


class ReplayDiff(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def golden(self, name, actual):
        validate(actual, json.loads(SCHEMA.read_bytes()))
        self.assertEqual(canonical(actual) + b"\n", (SAMPLES / name).read_bytes())

    def test_known_fields_and_provenance_are_independent(self):
        old, new = fixture(1), fixture(2)
        result = diff.compare(old, new)
        self.golden("analysis-diff.v1.json", result)
        self.assertEqual(
            {r["identity"]["path"]: r["outcome"] for r in result["rows"]},
            {
                "modbus.request.wire.quantity[0]": "unchanged",
                "modbus.request.wire.enabled[0]": "unchanged",
                "modbus.request.wire.count[0]": "changed",
                "modbus.request.wire.old[0]": "removed",
                "modbus.request.wire.new[0]": "added",
            },
        )
        for row in result["rows"]:
            self.assertEqual(row["changed_inputs"], ["profile_sha256"])
            if row["outcome"] == "unchanged":
                self.assertNotEqual(row["old"]["reference"], row["new"]["reference"])
        for key in ("old", "new"):
            self.assertEqual(result[key]["snapshot"], (old if key == "old" else new)["snapshot"])
        new["bundles"][0]["fields"].reverse()
        self.assertEqual(diff.compare(old, new), result)

    def test_snapshots_are_named_but_only_key_inputs_count(self):
        old = fixture(1)
        new = deepcopy(old)
        new["snapshot"] = digest("other dataset changed")
        result = diff.compare(old, new)
        self.assertNotEqual(result["old"]["snapshot"], result["new"]["snapshot"])
        self.assertEqual(result["changed_inputs"], [])
        self.assertTrue(all(r["outcome"] == "unchanged" for r in result["rows"]))

    def test_unpaired_response_uses_its_own_physical_record(self):
        path = self.root / "response.pcap"
        path.write_bytes(conversation([(False, bytes.fromhex("006400000005010302abcd"))], 502))

        def analyze():
            return side(
                json.loads(
                    run(require_binary(self, "pcap-bundle"), "build", path, "--omit-payload").stdout
                )["bundles"]
            )

        first, second = analyze(), analyze()
        self.assertEqual(first["bundles"][0]["pairing"]["reason"], "request_not_observed")
        result = diff.compare(first, second)
        self.assertEqual(result, diff.compare(second, first))
        for row in result["rows"]:
            self.assertEqual(row["identity"]["record_offset"], "234")
            self.assertEqual(row["identity"]["side"], "response")
            self.assertEqual(row["outcome"], "unchanged")
        self.assertTrue(any(r["old"]["value"] == 100 for r in result["rows"]))
        separate = diff.compare(fixture(1), fixture(1, "response"))
        self.assertEqual(Counter(r["outcome"] for r in separate["rows"]), dict(added=4, removed=4))

    def test_original_map_revision_only_changes_counter_interpretation(self):
        binary = require_binary(self, "pcap-bundle")
        old, new = [mapped(binary, self.root, v) for v in (1, 2)]
        result = diff.compare(old, new)
        self.golden("analysis-diff-map.v1.json", result)
        self.assertEqual(result["changed_inputs"], ["maps"])
        (changed,) = [r for r in result["rows"] if r["outcome"] != "unchanged"]
        self.assertEqual(changed["outcome"], "changed")
        self.assertEqual(
            changed["identity"]["path"], "modbus.response.interpretation.holding.43981[0]"
        )
        self.assertEqual(
            [changed[s]["value"]["value"] for s in ("old", "new")], ["305419896", "610839792"]
        )
        self.assertEqual(sum(".wire." in r["identity"]["path"] for r in result["rows"]), 19)

    def test_product_registries_compare_real_framing_fields(self):
        product = require_binary(self, "pcap-product")
        registry = json.loads(run(product, "registry").stdout)
        enabled = {r["protocol"]: r["feature"] for r in registry if r["enabled"]}
        self.assertEqual((enabled["netflow9"], enabled["tftp"]), ("standard", "extensions"))
        packets = [
            packet(examples()[name][2], "udp", src_port=40000 + n)
            for n, name in enumerate(("netflow9", "tftp"))
        ]
        path = self.root / "framing.pcap"
        raw = pcap(packets)
        path.write_bytes(raw)
        records = {}
        export = dict(packets=[])
        offset = 24
        for i, payload in enumerate(packets, 1):
            record = raw[offset : offset + 16 + len(payload)]
            records[0, str(i)] = record
            export["packets"].append(
                dict(
                    origin=dict(
                        member=0,
                        frame=str(i),
                        object=None,
                        source_sha256=sha256(raw).hexdigest(),
                        record_sha256=sha256(record).hexdigest(),
                        record_offset=str(offset),
                        data_offset=16,
                    ),
                    scope_sha256=digest("interface"),
                )
            )
            offset += len(record)

        def profile(name):
            data = run(
                product,
                "analyze",
                path,
                "--profile",
                name,
                "--evidence",
                "--max-packets",
                "4",
                "--max-source-bytes",
                "65536",
                "--max-output-bytes",
                "262144",
            ).stdout
            events = [json.loads(line) for line in data.splitlines()]
            plugins = events[0]["event"]["data"]["plugins"]
            self.assertIn("netflow9", plugins)
            self.assertEqual("tftp" in plugins, name == "it-full")
            output = side([], export, profile_sha256=digest([name, plugins]))
            output["registry"] = diff.registry_fields(events, export, records)
            return output

        light, full = profile("it-light"), profile("it-full")
        request = {
            "opcode",
            "mode",
            "option_count",
            "filename_length",
            "filename_sha256",
            "packet_kind",
        }
        for old, new, outcome in ((light, full, "added"), (full, light, "removed")):
            result = diff.compare(old, new)
            self.assertEqual(
                Counter(r["outcome"] for r in result["rows"]),
                Counter({"unchanged": 13, outcome: len(request)}),
            )
            self.assertEqual(
                {r["identity"]["path"] for r in result["rows"] if r["outcome"] == outcome},
                {f"tftp.message.{key}" for key in request},
            )

    def repaired(self, fixture_name, missing, mapped=False):
        cap = self.root / fixture_name
        shutil.copytree(ROOT / "fixtures/rotated" / fixture_name, cap)
        target = json.loads((cap / "expected.json").read_bytes())["sessions"]["target"]
        service = Workspace(
            self.root / ("workspace-" + fixture_name),
            cap,
            require_binary(self, "pcap-bundle").parent,
            max_bytes=160 << 20,
        )
        service.call("init", {})
        path = cap / f"{missing}.pcap"
        raw = path.read_bytes()
        path.unlink()
        for gapped in (True, False):
            if not gapped:
                path.write_bytes(raw)
            service.call("import", dict(path="chain.json", gaps=[missing] if gapped else []))
            pin = service.call("refresh", {})["snapshot"]
            _, inputs = service.repo.open_snapshot(service.repo.load(), pin)
            (data,) = inputs.values()
            out = self.root / f"{fixture_name}-{gapped}"
            out.mkdir()
            session = target["resume_identity" if gapped else "identity"]
            manifest = drilldown.export(service.native, data, session, pin, out, linked=True)
            flags = []
            receipts, gaps = [], []
            for row in manifest["pins"]["receipts"]:
                (receipts if row["source_sha256"] else gaps).append(
                    dict(member=row["member"], sha256=row["receipt_sha256"])
                )
                if row["source_sha256"]:
                    member = str(row["member"])
                    flags.extend(
                        (
                            "--index",
                            member,
                            data["directory"] / data["runs"][member] / "range-index.bin",
                        )
                    )
            if mapped:
                flags.extend(
                    (
                        "--register-map",
                        MODEL,
                        "--register-map-sha256",
                        sha256(MODEL.read_bytes()).hexdigest(),
                    )
                )
            bundles = service.native(
                "pcap-bundle", "build", out, "--export", "--omit-payload", "--snapshot", pin, *flags
            )["bundles"]
            result = side(
                bundles,
                manifest,
                session=session,
                header_sha256=data["entry"]["header_sha256"],
                receipts=receipts,
                gaps=gaps,
            )
            result["snapshot"] = pin
            yield result

    def test_repaired_gap_is_not_a_changed_value_or_a_decoder_addition(self):
        for fixture_name, missing, shared in (("modbus", 1, 8), ("boundary", 2, 19)):
            with self.subTest(fixture_name=fixture_name):
                gap, late = self.repaired(fixture_name, missing)
                self.assertNotEqual(gap["inputs"]["session"], late["inputs"]["session"])
                for old, new, outcome, missing_side in (
                    (gap, late, "newly_decoded", "old"),
                    (late, gap, "no_longer_decoded", "new"),
                ):
                    result = diff.compare(old, new)
                    validate(result, json.loads(SCHEMA.read_bytes()))
                    self.assertEqual(
                        Counter(r["outcome"] for r in result["rows"]),
                        Counter({"unchanged": shared, outcome: 11}),
                    )
                    for row in result["rows"]:
                        if row["outcome"] == outcome:
                            self.assertIn(".request.", row["identity"]["path"])
                            self.assertEqual(row["reason"], "chain_gap")
                            self.assertEqual(row[missing_side]["type"], "undecoded")
                            self.assertIn("gaps", row["changed_inputs"])

    def test_ambiguous_field_identity_fails_closed(self):
        old = fixture(1)
        old["bundles"] *= 2
        with self.assertRaisesRegex(Problem, "invalid_diff_input"):
            diff.compare(old, fixture(2))

    def test_unchanged_coordinates_in_unrelated_sessions_are_distinct(self):
        old, new = fixture(1), fixture(1)
        new["inputs"]["session"] = digest("other session")
        self.assertEqual(
            Counter(r["outcome"] for r in diff.compare(old, new)["rows"]),
            Counter(added=4, removed=4),
        )

    def test_byte_range_ending_where_a_gap_begins_is_not_covered(self):
        old, new = fixture(1), fixture(2)
        bundle = old["bundles"][0]
        span = dict(bundle["references"][0], packet_offset=66, sha256=digest("tail"))
        bundle["references"].append(span)
        bundle["observations"] = [dict(witnesses=[span["sha256"]])]
        bundle["undecoded"] = [dict(ranges=[0], reference=digest("gap"), reason="chain_gap")]
        self.assertEqual(
            Counter(r["outcome"] for r in diff.compare(old, new)["rows"]),
            Counter(added=1, removed=1, changed=1, unchanged=2),
        )

    def test_map_after_gap_restores_address_instead_of_changing_a_value(self):
        gap, late = self.repaired("modbus", 1, mapped=True)
        rows = diff.compare(gap, late)["rows"]
        self.assertEqual(
            Counter(r["outcome"] for r in rows), Counter(unchanged=8, newly_decoded=13)
        )
        (counter,) = [r for r in rows if ".interpretation.holding.43981" in r["identity"]["path"]]
        self.assertEqual(counter["reason"], "chain_gap")
        self.assertEqual(counter["new"]["value"]["value"], "305419896")

    def test_wire_type_is_part_of_the_value(self):
        old, new = fixture(1), fixture(1)
        current = new["bundles"][0]
        current["fields"][1]["value"] = 1
        current["references"][2]["parameters"][0]["value"] = "unsigned"
        (changed,) = [r for r in diff.compare(old, new)["rows"] if r["outcome"] == "changed"]
        self.assertEqual(changed["old"]["type"], "boolean")
        self.assertEqual(changed["new"]["type"], "unsigned")

    def test_limits_reject_the_whole_diff(self):
        from unittest.mock import patch

        old, new = fixture(1), fixture(2)
        for name, bound in (
            ("MAX_FIELDS", 4),
            ("MAX_DOC", len(canonical(diff.compare(old, new))) - 1),
        ):
            with self.subTest(name=name), patch.object(diff, name, bound):
                with self.assertRaisesRegex(Problem, "diff_limit"):
                    diff.compare(old, new)
