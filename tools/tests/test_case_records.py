"""Exercise case verification with actual #18 workspace receipts and #8 exports."""

import copy
import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from scripts.product_fixtures import tcp_capture
from tools.desktop.investigation import drilldown, records
from tools.desktop.investigation.common import Problem, read
from tools.desktop.workspace import Workspace
from tools.tests import ROOT
from tools.tests.native import require_binary


def changed(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1 :]


def export(root, captures, path, identity=None):
    binary = require_binary(
        unittest.TestCase(), "pcap-session.exe" if os.name == "nt" else "pcap-session"
    )
    ws = Workspace(root / "ws", captures, binary.parent)
    ws.call("import", dict(path=path))
    pin = ws.call("refresh", {})["snapshot"]
    _, inputs = ws.repo.open_snapshot(ws.repo.load(), pin)
    (data,) = inputs.values()
    if identity is None:
        identity = ws.call("query", dict(snapshot=pin))["sessions"][0]["identity"]
    out = root / "export"
    out.mkdir()
    manifest = drilldown.export(ws.native, data, identity, pin, out)
    kwargs = dict(
        manifest=manifest,
        records=records.collect(data, manifest),
        indexes={},
        receipts={},
        sources={},
        session=(out / "session.pcapng").read_bytes(),
        mode="self_contained",
    )
    for member, directory in data["runs"].items():
        n = int(member)
        run = data["directory"] / directory
        kwargs["indexes"][n] = (run / "range-index.bin").read_bytes()
        kwargs["receipts"][n] = read(run / ("member.json" if n else "receipt.json"))
    return data, kwargs


class CaseRecordsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        captures = ROOT / "fixtures/rotated"
        target = read(captures / "modbus/expected.json")["sessions"]["target"]
        cls.data, cls.inputs = export(root, captures, "modbus/chain.json", target["identity"])
        cls.sources = {n: (captures / f"modbus/{n}.pcap").read_bytes() for n in (1, 2)}

    def verify(self, **changes):
        return records.verify(**(self.inputs | changes))

    def refused(self, layer, path, **changes):
        with self.assertRaises(Problem) as caught:
            self.verify(**changes)
        self.assertEqual(caught.exception.artifact, path)
        self.assertEqual(caught.exception.details["layer"], layer)

    def test_fc23_offline_records_both_coordinates_and_source_audit(self):
        result = self.verify()
        self.assertEqual(result["records"], "record_verified")
        self.assertEqual(result["index_binding"], "verified")
        self.assertEqual(result["source_version_binding"], "as_declared_in_receipt")
        self.assertEqual(result["full_source_audit"], "not_performed")
        self.assertEqual(len(result["coordinates"]), 10)
        for i, row in enumerate(result["coordinates"], 1):
            self.assertEqual(row["export_frame"], str(i))
            origin = row["origin"]
            member, frame = origin["member"], origin["frame"]
            self.assertEqual(origin["object"]["version"], f"v{member}")
            self.assertTrue(
                self.sources[member].startswith(
                    self.inputs["records"][member, frame], int(origin["record_offset"])
                )
            )
        self.assertEqual(self.verify(indexes={})["index_binding"], "not_checkable_in_package")
        self.assertEqual(self.verify(sources=self.sources)["full_source_audit"], "audited")
        self.refused("full_source_audit", "sources/2", sources={2: changed(self.sources[2], 0)})

    def test_original_timestamp_packet_and_interpreting_block_are_bound(self):
        for frame, byte in (("1", 12), ("1", 28), ("metadata-0", 16), ("metadata-28", 8)):
            with self.subTest(frame=frame, byte=byte):
                originals = self.inputs["records"].copy()
                originals[1, frame] = changed(originals[1, frame], byte)
                self.refused("records", f"records/1/{frame}", records=originals)

    def test_export_must_match_original_even_with_recomputed_digest(self):
        session = self.inputs["session"]
        for byte in (28 + 12, 28 + 44 + 12, 28 + 44 + 28):
            with self.subTest(byte=byte):
                forged = changed(session, byte)
                manifest = dict(self.inputs["manifest"], sha256=hashlib.sha256(forged).hexdigest())
                self.refused("records", "session.pcapng", session=forged, manifest=manifest)

    def test_receipt_index_and_original_coordinates_must_agree(self):
        receipts = copy.deepcopy(self.inputs["receipts"])
        receipts[1]["context"]["object"]["version"] = "different"
        self.refused("source_version_binding", "receipts/1", receipts=receipts)
        self.refused(
            "index_binding", "indexes/1", indexes={1: changed(self.inputs["indexes"][1], 20)}
        )
        manifest = copy.deepcopy(self.inputs["manifest"])
        manifest["packets"][0]["origin"]["record_offset"] = "61"
        self.refused("index_binding", "indexes/1", manifest=manifest)

    def test_selected_frames_retain_their_export_ordinal_and_metadata(self):
        manifest = self.inputs["manifest"]
        key = (1, "4")
        selected = records.collect(self.data, manifest, [key])
        self.assertEqual(selected.keys(), {key, (1, "metadata-0"), (1, "metadata-28")})
        result = self.verify(mode="selected_records", records=selected, session=None)
        (row,) = result["coordinates"]
        self.assertEqual(row["export_frame"], "2")
        self.assertEqual(row["origin"]["frame"], "4")
        self.assertEqual(row["status"], "record_verified")

    def test_unreadable_reference_and_wrong_record_bytes_are_distinct(self):
        opts = dict(mode="references_only", records={}, indexes={}, session=None)
        self.assertEqual(self.verify(**opts)["records"], "unavailable")
        result = self.verify(**opts, sources=self.sources)
        self.assertEqual(result["records"], "record_verified")
        self.assertEqual(result["full_source_audit"], "not_performed")
        invalid = self.verify(**opts, sources={1: changed(self.sources[1], 60 + 12)})
        self.assertEqual(invalid["records"], "invalid")
        self.assertEqual(invalid["coordinates"][0]["status"], "invalid")
        self.assertEqual(invalid["coordinates"][-1]["status"], "unavailable")

    def test_full_source_still_binds_metadata_when_index_left_out(self):
        originals = self.inputs["records"].copy()
        originals[1, "metadata-0"] = changed(originals[1, "metadata-0"], 16)
        self.refused(
            "records", "records/1/metadata-0", records=originals, indexes={}, sources=self.sources
        )

    def test_dnp3_both_members_match_the_export_without_native_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            captures = ROOT / "fixtures/rotated"
            target = read(captures / "dnp3/expected.json")["sessions"]["target"]
            _, inputs = export(Path(directory), captures, "dnp3/chain.json", target["identity"])
            result = records.verify(**inputs)
            self.assertEqual(result["records"], "record_verified")
            self.assertEqual({row["origin"]["member"] for row in result["coordinates"]}, {1, 2})

    def test_lone_classic_pcap_includes_raw_file_header(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "classic.pcap").write_bytes(tcp_capture(b"synthetic"))
            _, inputs = export(root, root, "classic.pcap")
            self.assertEqual(len(inputs["records"][0, "metadata-0"]), 24)
            self.assertEqual(records.verify(**inputs)["records"], "record_verified")
