"""Pin the replay key encoding, snapshot bindings and recorded fail-only limits."""

import hashlib
import json
import os
import shutil
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from tools.desktop.investigation import basis, drilldown, job_key, snapshots
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import require_binary

HERE = Path(__file__).resolve()
SAMPLE = HERE.parent / "fixtures/schema_samples/replay-job.v1.json"
GOLDEN = HERE.parent / "fixtures/replay-key.v1.hex"
SCHEMA = HERE.parents[2] / "docs/schemas/replay-job.v1.schema.json"
BOUNDARY = ROOT / "fixtures/rotated/boundary"

# The three native receipt pins from #17's missing-member case, in cursor order.
PINS = (
    "09b6fc9f3ce876ef0fa6629a91b7217d2ba80c44f2a21bf906dfed8256aad6c8",
    "4da3a2cb60d3752b82bdfb228b85048499a7dcec4964661cfc0a85519e11f8a4",
    "61a2aebae99815f2bf9eb76b037c77d1e5a891356ab864f33468434f0a58827b",
)
AFTER_GAP = "ea8c18261c6be6485b36c49839f3ebb6122bafd51c10da5d087ba9f3e576da12"


def fixture():
    header = read(BOUNDARY / "chain.json")["header"]
    members = [
        dict(
            member=i,
            receipt_sha256=sha,
            status="gap" if i == 2 else "committed",
            reason="chain_gap" if i == 2 else None,
        )
        for i, sha in enumerate(PINS, 1)
    ]
    projection = dict(
        schema="pcap-evidence.projection-manifest.v1",
        capture_point=header["capture_point"],
        epoch=header["epoch"],
        revision="1",
        cursor_sequence="3",
        members=members,
    )
    runs = {str(i): "ledger/prepared/" + sha for i, sha in enumerate(PINS, 1)}
    dependencies = {runs[str(i)] + "/member.json": sha for i, sha in enumerate(PINS, 1)}
    entry = snapshots.chain_entry(header, projection)
    data = dict(entry=entry, projection=projection, runs=runs, dependencies=dependencies)
    # Stable example executable identities keep local compiler versions out of the golden.
    roles = {
        role: digest(["example", role]) for role in ("pcap-session", "pcap-bundle", "pcap-search")
    }
    model = (ROOT / "crates/bundle/tests/fixtures/fc23-map.json").read_bytes()
    maps = [dict(id="fc23-example", version="1", sha256=hashlib.sha256(model).hexdigest())]
    analysis = snapshots.analysis(roles, digest(dict(profile="offline")), maps)
    return snapshots.build([entry], analysis), data


def envelope(*source, members=(1, 3), **options):
    """The example has receipts but no index that would tell which of them are needed."""
    return job_key.envelope(*source, members=members, **options)


def example():
    snapshot, data = fixture()
    return envelope(snapshot, data, AFTER_GAP, with_predecessors=True)


class ReplayKeyTests(unittest.TestCase):
    def test_exact_bytes_key_and_envelope(self):
        job = example()
        job_key.validate(job)
        self.assertEqual(SAMPLE.read_bytes(), canonical(job) + b"\n")
        self.assertEqual(Validator(json.loads(SCHEMA.read_bytes())).errors(job), [])
        raw = bytes.fromhex(GOLDEN.read_text())
        self.assertEqual(raw, job_key.encode(job["inputs"]))
        self.assertEqual(hashlib.sha256(raw).hexdigest(), job["key"])

    def test_change_one_key_input_at_a_time(self):
        job = example()
        before = job["inputs"]
        other = "f" * 64
        for path, replacement in (
            (("session",), other),
            (("header_sha256",), other),
            (("receipts", 0, "sha256"), other),
            (("gaps", 0, "sha256"), other),
            (("gaps",), []),
            (("executables", "pcap-session"), other),
            (("executables", "pcap-bundle"), other),
            (("profile_sha256",), other),
            (("maps", 0, "version"), "2"),
            (("maps", 0, "sha256"), other),
            (("maps", 0, "id"), "other"),
            (("with_predecessors",), False),
            (("include_ambiguous",), True),
            (("payload_bytes_omitted",), True),
        ):
            with self.subTest(path=path):
                modified = deepcopy(before)
                target = modified
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = replacement
                self.assertNotEqual(job_key.key(modified), job["key"])
                with self.assertRaises(Problem):
                    job_key.validate(dict(job, inputs=modified))

    def test_other_ports_of_the_devices_have_their_own_key(self):
        inputs = example()["inputs"]
        ports = dict(dnp3=[20000], iec104=[2404], modbus=[502, 5020])
        keys = {
            job_key.key(inputs | dict(ports=changed))
            for changed in (
                ports,
                ports | dict(modbus=[5020]),
                ports | dict(dnp3=[502, 20000], modbus=[5020]),
            )
        }
        self.assertEqual(len(keys | {job_key.key(inputs)}), 4)
        # The usual ones are left out, and others have one form.
        for wrong in (
            None,
            {},
            ports | dict(modbus=[502]),
            ports | dict(modbus=[5020, 502]),
            ports | dict(modbus=[2404]),
            dict(modbus=[5020]),
        ):
            with self.subTest(wrong), self.assertRaises(Problem):
                job_key.key(inputs | dict(ports=wrong))

    def test_what_is_beside_a_part_has_one_key_each(self):
        inputs = example()["inputs"] | dict(with_predecessors=False)
        parts = [
            dict(first="1", last="4096"),
            dict(first="1", last="4096", start="1,2"),
            dict(first="1", last="4096", start="1,2,7:1:3"),
            dict(first="1", last="4096", later="none"),
            dict(first="1", last="4096", later="1,2"),
            dict(first="1", last="4096", later="1,?2"),
            dict(first="1", last="4096", start="1,2", later="none"),
            dict(first="1", last="4096", start="1,2", later="1,2"),
        ]
        keys = [job_key.key(inputs)] + [job_key.key(dict(inputs, part=part)) for part in parts]
        self.assertEqual(len(set(keys)), len(keys))
        # The first and the last packet stand in 16 bytes, and nothing follows them.
        raw = job_key.encode(dict(inputs, part=parts[0]))
        self.assertEqual(len(raw), len(job_key.encode(inputs)) + 16)
        for bad in ("", "1,", "None", "none,1", "??1", "1" * 11, "1\n", 1, None, ["1"]):
            with self.subTest(later=bad), self.assertRaises(Problem):
                job_key.key(dict(inputs, part=dict(parts[0], later=bad)))

    def test_unrelated_snapshot_input_and_fail_only_limits_do_not_change_key(self):
        snapshot, data = fixture()
        before = envelope(snapshot, data, AFTER_GAP)
        unrelated = dict(data["entry"], capture_point="other", epoch="a" * 64)
        after = snapshots.build([data["entry"], unrelated], snapshot["analysis"])
        second = envelope(after, data, AFTER_GAP)
        self.assertNotEqual(second["snapshot"], before["snapshot"])
        self.assertEqual(second["key"], before["key"])
        for name in before["limits"]:
            limits = dict(before["limits"])
            limits[name] += 1
            changed = envelope(snapshot, data, AFTER_GAP, limits=limits)
            self.assertNotEqual(changed["limits"], before["limits"])
            self.assertEqual(changed["key"], before["key"])
        snapshot["analysis"]["executables"]["pcap-search"] = "7" * 64
        self.assertEqual(envelope(snapshot, data, AFTER_GAP)["key"], before["key"])
        snapshot["analysis"]["maps"][0]["version"] = "2"
        self.assertEqual(before["inputs"]["maps"][0]["version"], "1")
        self.assertNotEqual(envelope(snapshot, data, AFTER_GAP)["key"], before["key"])

    def test_snapshot_and_committed_receipts_must_match(self):
        for field in ("header", "receipt", "dependency", "status"):
            snapshot, data = fixture()
            with self.subTest(field=field):
                if field == "header":
                    snapshot["inputs"][0]["header_sha256"] = "a" * 64
                elif field == "receipt":
                    data["projection"]["members"][1]["receipt_sha256"] = "a" * 64
                elif field == "dependency":
                    data["dependencies"][data["runs"]["2"] + "/member.json"] = "a" * 64
                else:
                    data["projection"]["members"][1].update(status="committed", reason=None)
                if field == "status":
                    with self.assertRaises(Problem):
                        basis.members(dict(data, directory="none"), AFTER_GAP)
                    continue
                with self.assertRaises(Problem):
                    envelope(snapshot, data, AFTER_GAP)

    def test_reject_malformed_envelopes_and_noncanonical_inputs(self):
        job = example()
        inputs = job["inputs"]
        for invalid in (
            dict(job, limits={"max_bytes": 0, "timeout_ms": 1}),
            dict(job, limits={"max_bytes": True, "timeout_ms": 1}),
            dict(job, snapshot="bad"),
            dict(job, path="external"),
            dict(job, inputs=dict(inputs, part=dict(first="01", last="2"))),
            dict(job, inputs=dict(inputs, part=dict(first="1", last=str(2**64)))),
            dict(job, inputs=dict(inputs, receipts=inputs["receipts"][::-1])),
            dict(job, inputs=dict(inputs, maps=inputs["maps"] * 2)),
            dict(job, inputs=dict(inputs, include_ambiguous=1)),
            dict(job, inputs=dict(inputs, engine="untrusted")),
        ):
            with self.assertRaises(Problem):
                job_key.validate(invalid)
        missing = dict(inputs, gaps=[])
        with self.assertRaises(Problem):
            job_key.validate(dict(job, inputs=missing, key=job_key.key(missing)))

    def test_workspace_gap_is_the_exported_member_receipt_and_lone_has_no_header(self):
        binary = require_binary(self, "pcap-session.exe" if os.name == "nt" else "pcap-session")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            captures = root / "captures"
            captures.mkdir()
            for name in ("chain.json", "1.pcap", "3.pcap"):
                shutil.copyfile(BOUNDARY / name, captures / name)
            ws = Workspace(root / "ws", captures, binary.parent)
            ids = ws.call("import", dict(path="chain.json", gaps=[2]))
            pin = ws.call("refresh", {})["snapshot"]
            snapshot, datasets = ws.repo.open_snapshot(ws.repo.load(), pin)
            data = datasets[ids["input"]]
            sessions = ws.call("query", dict(snapshot=pin))["sessions"]
            (successor,) = [row["identity"] for row in sessions if row["members"] == [3]]
            job = job_key.envelope(snapshot, data, successor, with_predecessors=True)
            job_key.validate(job)
            inputs = job["inputs"]
            self.assertEqual(inputs["header_sha256"], snapshot["inputs"][0]["header_sha256"])
            out = root / "export"
            out.mkdir()
            exported = drilldown.export(
                ws.native,
                data,
                successor,
                pin,
                out,
                linked=True,
            )
            self.assertEqual(len(exported["sessions"]), 2)
            self.assertIn("chain_gap", [b["reason"] for b in exported["boundaries"]])
            self.assertEqual([row["member"] for row in inputs["receipts"]], [1, 3])
            self.assertEqual(
                inputs["gaps"],
                [dict(member=2, sha256=exported["pins"]["receipts"][1]["receipt_sha256"])],
            )
            self.assertNotEqual(job["key"], job_key.key(dict(inputs, gaps=[])))

            lone = ws.call("import", dict(path="1.pcap"))["input"]
            newer = ws.call("refresh", {})["snapshot"]
            snapshot, datasets = ws.repo.open_snapshot(ws.repo.load(), newer)
            sessions = ws.call("query", dict(snapshot=newer))["sessions"]
            selected = next(row for row in sessions if row["input"] == lone)
            standalone = job_key.envelope(snapshot, datasets[lone], selected["identity"])
            job_key.validate(standalone)
            self.assertIsNone(standalone["inputs"]["header_sha256"])
            self.assertEqual(standalone["inputs"]["receipts"][0]["member"], 0)
            reused = job_key.envelope(
                snapshot, datasets[ids["input"]], successor, with_predecessors=True
            )
            self.assertNotEqual(reused["snapshot"], job["snapshot"])
            self.assertEqual(reused["key"], job["key"])
