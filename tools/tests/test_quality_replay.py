"""Offline quality from real committed results and tiny replay witnesses."""

import json
import shutil
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import job_key, quality_evidence, quality_frames, quality_replay
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.desktop.workspace import Workspace
from tools.tests import ROOT
from tools.tests.native import binary


def _row(view, reason, metric=None):
    (item,) = [
        item
        for item in view["rows"]
        if item["reason"] == reason and (metric is None or item["metric"] == metric)
    ]
    return item


def _ids(item):
    return [(link["member"], link["frame"]) for link in item["links"]]


class QualityReplayTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.src = self.root / "capture"
        self.src.mkdir()
        self.ws = Workspace(self.root / "ws", self.src, binary().parent)
        self.ws.call("init", {})

    def load(self, path, identity=None, **kwargs):
        data_id = self.ws.call("import", dict(path=path, **kwargs))["input"]
        self.pin = self.ws.call("refresh", {})["snapshot"]
        sessions = self.ws.call("query", dict(snapshot=self.pin))["sessions"]
        (self.session,) = [s for s in sessions if not identity or s["identity"] == identity]
        self.snapshot, inputs = self.ws.repo.open_snapshot(self.ws.repo.load(), self.pin)
        self.data = inputs[data_id]
        self.frames = quality_frames.build(self.data)

    def single(self, fixture):
        shutil.copyfile(
            ROOT / f"fixtures/semantics/dnp3_split_{fixture}.pcap", self.src / "one.pcap"
        )
        self.load("one.pcap")

    def rotated(self, gap=False):
        shutil.copytree(ROOT / "fixtures/rotated/modbus", self.src / "rotation")
        target = json.loads((self.src / "rotation/expected.json").read_bytes())["sessions"][
            "target"
        ]
        if gap:
            (self.src / "rotation/1.pcap").unlink()
            self.load("rotation/chain.json", target["resume_identity"], gaps=[1])
        else:
            self.load("rotation/chain.json", target["identity"])

    def build(self, **options):
        return quality_replay.build(self.ws, self.snapshot, self.data, self.frames, **options)

    def prepare(self, **options):
        job = self.ws.call("run-job", dict(snapshot=self.pin, link=self.session["link"], **options))
        self.assertEqual(job["state"], "complete", job)
        return job

    def test_only_committed_default_results_can_replace_unknown(self):
        self.single("conflict")
        cold = self.build()
        self.assertEqual((cold["replayed"], cold["not_replayed"]), (0, 1))
        self.assertEqual(
            {r["metric"] for r in cold["rows"]},
            {"stream.gap", "stream.conflict", "coverage.boundary", "inferred_loss", "extent"},
        )
        for item in cold["rows"]:
            self.assertEqual(
                (item["reason"], item["quantity"], item["count"]),
                ("not_replayed", "extent_unknown", "unknown"),
            )
            self.assertNotIn("length", item)
        self.prepare(payload_bytes_omitted=True)
        self.assertEqual(self.build(), cold)
        job = self.prepare()
        restarted = Workspace(self.root / "ws", self.src, binary().parent)
        with patch("subprocess.Popen", side_effect=AssertionError("implicit analysis")):
            warm = self.build()
            self.assertEqual(
                quality_replay.build(restarted, self.snapshot, self.data, self.frames), warm
            )
        self.assertNotEqual(warm["key"], cold["key"])
        self.assertEqual(warm["manifests_sha256"], digest([digest(job["manifest"])]))
        self.assertEqual((warm["replayed"], warm["not_replayed"]), (1, 0))
        conflict = _row(warm, "conflicting_capture_bytes")
        self.assertEqual((conflict["metric"], conflict["count"]), ("stream.conflict", 1))
        self.assertEqual(_ids(conflict), [(0, "6"), (0, "7")])
        self.assertNotIn("length", conflict)
        bpath = self.ws.repo.path / "results" / job["key"] / "bundles.json"
        reference = json.loads(bpath.read_bytes())[0]["undecoded"][0]["reference"]
        for link in conflict["links"]:
            self.assertEqual(link["reference"], reference)
            self.assertEqual(link["analysis_key"], job["key"])
        self.assertFalse(any(r["metric"] == "stream.gap" or r["additive"] for r in warm["rows"]))
        self.assertNotIn(b'"bytes_hex"', canonical(warm))
        bpath.write_bytes(b"[]")
        with self.assertRaisesRegex(Problem, "cache_entry_corrupt"):
            self.build()

    def test_gap_uses_segment_edges_and_loss_uses_transaction_witness(self):
        self.single("gap")
        self.prepare()
        view = self.build()
        gap = _row(view, "missing_capture_bytes")
        self.assertEqual(
            (gap["metric"], gap["quantity"], gap["length"]), ("stream.gap", "measured", 1)
        )
        self.assertEqual(_ids(gap), [(0, "5"), (0, "6")])
        loss = _row(view, "response_may_lie_in_transport_loss")
        self.assertEqual((loss["metric"], loss["quantity"]), ("inferred_loss", "inferred"))
        self.assertEqual(_ids(loss), [(0, "4")])
        self.assertIn("reference", loss["links"][0])
        self.assertNotEqual(gap["links"][0]["reference"], loss["links"][0]["reference"])
        self.assertEqual([r for r in view["rows"] if "length" in r], [gap])
        self.assertEqual(_row(view, "unclosed_end")["quantity"], "extent_unknown")

    def test_remove_handshake_preserves_unknown_edges(self):
        source = (ROOT / "fixtures/semantics/dnp3_split_valid.pcap").read_bytes()
        pos = 24
        for _ in range(3):
            pos += 16 + struct.unpack_from("<I", source, pos + 8)[0]
        (self.src / "midstream.pcap").write_bytes(source[:24] + source[pos:])
        self.load("midstream.pcap")
        self.prepare()
        view = self.build()
        for reason in ("midstream_start", "unclosed_end"):
            self.assertEqual(_row(view, reason, "extent")["quantity"], "extent_unknown")
        self.assertEqual(
            _row(view, "midstream_start", "coverage.boundary")["kind"], "pairing-limiting"
        )
        self.assertFalse(any("length" in row for row in view["rows"]))

    def test_member_and_budget_boundaries_remain_distinct(self):
        self.rotated()
        self.prepare()
        ordinary = self.build()
        self.assertEqual(_row(ordinary, "member_boundary")["kind"], "informational")
        self.assertEqual(ordinary["not_replayed"], len(self.frames["sessions"]) - 1)
        self.assertGreater(ordinary["not_replayed"], 0)
        active = self.build(active_flows=1)
        self.assertNotEqual(ordinary["key"], active["key"])
        self.assertEqual(ordinary["manifests"], active["manifests"])
        budget = _row(active, "active_state_budget")
        self.assertEqual(budget["metric"], "coverage.boundary")
        self.assertEqual(budget["source"], "physical_export_stream")
        self.assertEqual(budget["kind"], "reconstruction-limiting")
        self.assertEqual(_ids(budget), [(1, "8")])
        self.assertNotIn("length", budget)
        sid = self.session["identity"]
        job = job_key.envelope(self.snapshot, self.data, sid)
        output = quality_replay.run_stream(self.ws, self.snapshot, job, 1)
        self.assertEqual(self.build(streams={sid: output}), active)
        for field in ("producer_sha256", "source_sha256"):
            with self.assertRaisesRegex(Problem, "quality_replay_mismatch"):
                self.build(streams={sid: dict(output, **{field: "0" * 64})})
        for value in (0, 257, True):
            with self.assertRaisesRegex(Problem, "quality_limit"):
                self.build(active_flows=value)

    def test_missing_member_extent_is_unknown(self):
        self.rotated(gap=True)
        self.prepare()
        view = self.build()
        gap = _row(view, "chain_gap")
        self.assertEqual(gap["kind"], "reconstruction-limiting")
        self.assertEqual(gap["quantity"], "extent_unknown")
        self.assertEqual(gap["links"][0]["member"], 1)
        self.assertNotIn("frame", gap["links"][0])
        self.assertNotIn("length", gap)

    def test_extra_analysis_requires_valid_complete_chain(self):
        self.single("gap")
        self.prepare()
        with patch.object(quality_replay.process, "run", return_value=dict(status="FAIL")):
            with self.assertRaisesRegex(Problem, "quality_stream_failed"):
                self.build(active_flows=1)
        truncated = self.root / "stream.ndjson"
        truncated.write_bytes(b"{}\n")
        with patch.object(
            quality_replay.process, "run", return_value=dict(status="PASS", stdout=str(truncated))
        ):
            with self.assertRaisesRegex(Problem, "quality_stream_invalid"):
                self.build(active_flows=1)

    def test_tracker_witness_cut_and_discontinuity(self):
        # Inject tracker observations unattainable from a strict #6 index that
        # leaves payload-truncated IPv4 frames unassigned. Never count a generic
        # length discrepancy alone as a tracker witness.
        packet = dict(member=0, frame="1")
        cut = quality_frames.row(
            "session", "frame", "snaplen_truncated_packet", [dict(packet, cut_bytes=7)]
        )
        time = quality_frames.row(
            "session", "time", "unknown_time", [packet], bin_start_ns="unknown_time"
        )
        flow = dict(
            id="0",
            midstream=False,
            closed=True,
            streams=[],
            packets=[packet],
            uncertain_payload_packet=None,
        )
        edge = dict(
            member=0,
            frame="0",
            kind="reconstruction-limiting",
            reason="cut_by_budget",
            missing_bytes="unknown",
        )
        candidate = dict(
            flow="0",
            requests=[],
            responses=[],
            reason="transport_discontinuity",
            unclassified_messages=[dict(application="0", message="0")],
        )
        data = dict(messages=[dict(raw=dict(packets=[packet]))])
        analysis = dict(
            flows=[flow], transaction_candidates=[candidate], applications=[dict(data=data)]
        )
        replay = dict(applied_boundaries=[edge], analysis=analysis)

        def project():
            sink = quality_replay._Rows(dict(rows=[time, cut], frame_times={0: ["unknown_time"]}))
            sink.session, sink.scope, sink.key = digest("session"), {}, digest("key")
            for item in quality_evidence.observe(dict(bundles=[], replay=replay, export={})):
                sink.place(item)
            return dict(rows=sink.rows)

        view = project()
        self.assertFalse(any(r["reason"] == "uncertain_payload_packet" for r in view["rows"]))
        self.assertEqual(_row(view, "cut_by_budget")["kind"], "reconstruction-limiting")
        self.assertEqual(_ids(_row(view, "transport_discontinuity")), [(0, "1")])
        flow["uncertain_payload_packet"] = packet
        tracker = _row(project(), "uncertain_payload_packet")
        self.assertEqual(tracker["quantity"], "inferred")
        self.assertEqual(tracker["bin_start_ns"], "unknown_time")
        self.assertEqual(tracker["cut_bytes"], 7)
        self.assertNotIn("length", tracker)
        self.assertEqual(_ids(tracker), [(0, "1")])

    def test_a_gap_over_captured_bytes_is_refused(self):
        spans = [dict(member=0, frame="4")]
        chunk = dict(offset="4", evidence=dict(byte_length="4", spans=spans))
        for start, end, fits in ((0, 4, True), (8, 12, True), (0, 5, False), (7, 12, False)):
            gap = dict(start=str(start), end=str(end), reason="missing_capture_bytes")
            stream = dict(gaps=[gap], chunks=[chunk], conflicts=[], anchored_by_syn=False)
            sink = quality_evidence._Observations({})
            with self.subTest(gap=(start, end)):
                if fits:
                    sink.stream(dict(id="0"), 1, stream, {})
                    self.assertEqual(sink.found[0]["length"], 4)
                    continue
                with self.assertRaisesRegex(Problem, "quality_replay_mismatch"):
                    sink.stream(dict(id="0"), 1, stream, {})
