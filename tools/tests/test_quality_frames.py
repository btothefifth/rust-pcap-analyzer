"""Native receipts plus a header-only read of miniature private captures."""

import hashlib
import json
import os
import shutil
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import fixture_builder as build
from scripts.make_semantic_fixtures import CLIENT, SERVER, handshake
from scripts.product_fixtures import packet, pcap
from tools.desktop.investigation import ingest, quality_frames
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.desktop.workspace import Workspace
from tools.tests import ROOT
from tools.tests.native import require_binary


def _rows(view, metric, reason=None, level="capture_point"):
    return [
        row
        for row in view["rows"]
        if row["scope"] == level
        and row["metric"] == metric
        and (reason is None or row["reason"] == reason)
    ]


def section(frame, endian="<", clock=6, offset=0, simple=False):
    def pack(fmt, *values):
        return struct.pack(endian + fmt, *values)

    idb = (
        pack("HHI", 1, 0, 65535)
        + build.pcapng_option(9, bytes([clock]), endian)
        + build.pcapng_option(14, pack("q", offset), endian)
        + bytes(4)
    )
    header = build.pcapng_section_header(endian) + build.pcapng_block(1, idb, endian)
    if simple:
        return header + build.pcapng_block(3, pack("I", len(frame)) + frame, endian)
    return header + build.pcapng_block(
        6, pack("IIIII", 0, 0, 1, len(frame), len(frame)) + frame, endian
    )


class QualityFramesTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root / "capture"
        self.source.mkdir()
        engine = require_binary(self, "pcap-index.exe" if os.name == "nt" else "pcap-index")
        self.ws = Workspace(self.root / "ws", self.source, engine.parent)

    def dataset(self, request):
        name = self.ws.call("import", request)["input"]
        pin = self.ws.call("refresh", {})["snapshot"]
        snapshots, datasets = self.ws.repo.open_snapshot(self.ws.repo.load(), pin)
        data = datasets[name]
        self.assertIn(data["entry"], snapshots["inputs"])
        return data

    def single(self, raw):
        (self.source / "tiny.pcap").write_bytes(raw)
        return self.dataset(dict(path="tiny.pcap"))

    def reconcile(self, data):
        view = quality_frames.build(data)
        totals = view["totals"]
        self.assertEqual(totals["assigned"] + totals["unassigned"], totals["packets"])
        self.assertEqual(
            totals["packet_record_bytes"] + totals["non_packet_record_bytes"],
            totals["source_bytes"],
        )
        self.assertLessEqual(view["pass_cost"]["bytes_read"], totals["source_bytes"])
        for m in view["members"]:
            if m["status"] == "gap":
                continue
            rows = [
                r for r in _rows(view, "disposition", level="member") if r["member"] == m["member"]
            ]
            self.assertEqual(sum(r["count"] for r in rows), m["source"]["packets"])
            self.assertEqual(
                m["packet_record_bytes"] + m["non_packet_record_bytes"], m["source"]["bytes"]
            )
        self.assertEqual(sum(r["count"] for r in _rows(view, "time")), totals["packets"])
        for row in view["rows"]:
            self.assertTrue(row["links"])
            self.assertEqual(row["additive"], row["metric"] == "disposition")
        return view

    def test_automatic_bins_and_bounded_dense_packet_summaries(self):
        packet = handshake(502)[-1]
        data = self.single(build.pcap([packet] * 4100, lambda i: (i, 0)))
        pin = self.ws.call("status", {})["snapshot"]
        with self.assertRaisesRegex(Problem, "quality_limit"):
            self.ws.call("quality", dict(snapshot=pin, bin_ns=10**9))
        page = self.ws.call("quality", dict(snapshot=pin))
        self.assertEqual(page["receipt"]["bin_ns"], 60 * 10**9)
        self.assertEqual(page["receipt"]["totals"]["packets"], 4100)
        cost = page["receipt"]["pass_cost"]
        self.assertGreater(cost["records_visited"], 4100)
        with self.assertRaisesRegex(Problem, "quality_limit"):
            self.ws.call(
                "quality", dict(snapshot=pin, limits=dict(source_bytes=cost["bytes_read"] - 1))
            )
        self.assertEqual(len(quality_frames.build(data, bin_ns=60 * 10**9)["frame_times"][0]), 4100)
        rows = quality_frames._Rows(1, 4096, 4096)
        for frame in range(25000):
            link = dict(member=0, session="a" * 64, frame=str(frame + 1))
            rows.add("time", "timed", link, {}, at="0")
            rows.add("disposition", "assigned", link, {})
        self.assertEqual(len(rows.rows), 8)
        for row in rows.rows.values():
            self.assertEqual(row["count"], 25000)
            self.assertEqual(len(row["links"]), 4)

    def test_empty_segment_keeps_the_previous_member_and_frame(self):
        identity = "f" * 64
        segment = dict(
            schema="pcap-evidence.session-segment.v1",
            identity=identity,
            member=3,
            scope={},
            frames=dict(offset="0", count="0"),
        )
        files = {
            "session-frames.bin": b"",
            "unassigned-frames.ndjson": b"",
            "sessions.ndjson": json.dumps(segment).encode() + b"\n",
        }
        member = dict(
            source=dict(packets=0), sessions=dict(records=1), frames=dict(assigned=0, unassigned=0)
        )
        link = dict(member=2, session=identity, frame="7")
        latest = {identity: (dict(scope={}), link)}
        quality_frames._partition(files, 3, member, latest, None)
        self.assertEqual(latest[identity], (segment, link))

    def test_clock_reversals_and_exact_header_and_view_budgets(self):
        raw = build.pcap(handshake(502), lambda i: (3 - i, 0), endian=">", nanos=True)
        data = self.single(raw)
        view = self.reconcile(data)
        self.assertEqual(view["pass_cost"], dict(bytes_read=4 + 3 * 16, records_visited=4))
        events = _rows(view, "frame", "capture_clock_reversal")
        self.assertEqual(
            [(r["links"][0]["previous_frame"], r["links"][0]["frame"]) for r in events],
            [("1", "2"), ("2", "3")],
        )
        self.assertEqual(_rows(view, "session_anomaly", "capture_clock_reversal")[0]["count"], 1)
        self.assertEqual(view["bins"], 3)
        for name, key, n in (
            ("source_bytes", "source_bytes", 52),
            ("max_bins", "bins", 3),
            ("max_scopes", "scopes", view["scopes"]),
        ):
            self.assertEqual(view, quality_frames.build(data, **{name: n}))
            with self.assertRaises(Problem) as exc:
                quality_frames.build(data, **{name: n - 1})
            self.assertEqual(exc.exception.code, "quality_limit")
            self.assertEqual(exc.exception.details["field"], key)

    def test_simple_packet_inexact_ticks_binary_clocks_and_mixed_endian(self):
        frame = packet(b"small", "udp")
        raw = (
            section(frame, simple=True)
            + section(frame, ">", clock=10)
            + section(frame, "<", clock=0x81, offset=-1)
        )
        view = self.reconcile(self.single(raw))
        self.assertEqual(view["totals"]["unknown_time"], 2)
        self.assertEqual(view["totals"]["packets_without_timestamp"], 2)
        self.assertEqual(view["pass_cost"], dict(bytes_read=3 * 4 + 12 + 2 * 28, records_visited=9))
        self.assertEqual(view["bins"], 1)
        self.assertEqual(_rows(view, "time", "timed")[0]["bin_start_ns"], "-1000000000")
        self.assertEqual(_rows(view, "time", "unknown_time")[0]["count"], 2)
        self.assertNotIn(b"timestamp_absent", canonical(view))

    def test_loss_overlap_ledger_cut_and_forgotten_links(self):
        frames = [
            packet(b"private-content", "tcp", src_port=p) for p in (41000, 41001, 41002, 41000)
        ]
        # Keep the IP datagram intact and truncate its link trailer. Cutting
        # into the datagram itself would cause the index to reject the frame.
        cut = 7
        frames[0] += bytes(cut)
        raw = bytearray(pcap(frames))
        struct.pack_into("<I", raw, 32, len(frames[0]) - cut)
        del raw[40 + len(frames[0]) - cut : 40 + len(frames[0])]
        flags = list(ingest.INDEX_FLAGS)
        flags[flags.index("--max-sessions") + 1] = "1"
        with patch.object(ingest, "INDEX_FLAGS", (*flags, "--ledger-full", "cut")):
            data = self.single(raw)
        view = self.reconcile(data)
        m = view["members"][0]
        self.assertEqual(
            m["sessions"],
            dict(
                records=4,
                peak_open=1,
                ledger_cuts=3,
                predecessor_links_forgotten=2,
                tcp_late_syn_after_data=0,
            ),
        )
        self.assertEqual(
            _rows(view, "receipt", "sessions.predecessor_links_forgotten", "member")[0]["count"], 2
        )
        self.assertEqual(m["frames"], dict(assigned=4, unassigned=0))
        self.assertEqual(_rows(view, "inferred_loss"), [])
        (truncated,) = _rows(view, "frame", "snaplen_truncated_packet")
        self.assertEqual(truncated["count"], 1)
        link = truncated["links"][0]
        self.assertEqual((link["frame"], link["cut_bytes"]), ("1", 7))
        self.assertIn(
            link["session"],
            [r["session"] for r in _rows(view, "session_end", "ledger_cut", "session")],
        )
        self.assertEqual(
            _rows(view, "boundary", "cut_by_budget")[0]["kind"], "reconstruction-limiting"
        )
        self.assertEqual(_rows(view, "boundary", "midstream_start")[0]["kind"], "pairing-limiting")
        for reason in ("midstream_start", "unclosed_end"):
            for item in _rows(view, "boundary", reason):
                self.assertEqual(item["quantity"], "extent_unknown")
                self.assertNotIn("length", item)
        self.assertNotIn(b"private-content", canonical(view))

    def test_tcp_payload_loss_requires_a_header_witness_and_charges_each_read(self):
        tcp = packet(b"cut-content", "tcp")
        udp = packet(b"cut-content", "udp")
        fragment = bytearray(tcp)
        fragment[20] = 0x20  # More fragments.
        incomplete = bytearray(tcp)
        incomplete[46] = 0xF0  # TCP header length exceeds captured bytes.
        raw = bytearray(pcap([]))
        for frame in (tcp, udp, fragment, incomplete):
            raw += struct.pack("<IIII", 1, 0, len(frame) - 11, len(frame)) + frame[:-11]
        data = self.single(raw)
        view = self.reconcile(data)
        self.assertEqual(_rows(view, "frame", "snaplen_truncated_packet")[0]["count"], 4)
        (item,) = _rows(view, "inferred_loss", "tcp_payload_truncated")
        self.assertEqual((item["count"], item["quantity"]), (1, "inferred"))
        link = item["links"][0]
        self.assertEqual((link["frame"], link["cut_bytes"]), ("1", 11))
        self.assertNotIn("session", link)
        self.assertNotIn("length", item)
        self.assertNotIn(b"cut-content", canonical(view))
        # The short UDP frame rules out TCP from the Ethernet header and caplen.
        # The fragment needs only IP, the direct TCP frames also need TCP headers.
        cost = 4 + 4 * (16 + 14) + 3 * 20 + 2 * 20
        self.assertEqual(view["pass_cost"]["bytes_read"], cost)
        self.assertEqual(view, quality_frames.build(data, source_bytes=cost))
        with self.assertRaisesRegex(Problem, "quality_limit") as exc:
            quality_frames.build(data, source_bytes=cost - 1)
        self.assertEqual(exc.exception.details["field"], "source_bytes")

    def test_two_unfinished_fragment_sets_are_accounted_for(self):
        def head(identifier, payload):
            return build.ethernet(
                build.ipv4(payload, 17, CLIENT, SERVER, identification=identifier, fragment=0x2000)
            )

        # Neither set has a last fragment. A disagreeing prefix settles the first
        # before EOF. The second still has its one pending fragment at EOF.
        view = self.reconcile(
            self.single(pcap([head(1, bytes(16)), head(1, b"\x01" * 16), head(2, bytes(16))]))
        )
        self.assertEqual(_rows(view, "disposition", "fragment_incomplete")[0]["count"], 2)
        self.assertEqual(
            _rows(view, "disposition", "fragment_set_open_at_member_end")[0]["count"], 1
        )
        self.assertEqual(view["totals"]["unassigned"], 3)

    def test_unsupported_link_and_forged_partition(self):
        data = self.single(pcap([packet(b"", "udp")], link=147))
        view = self.reconcile(data)
        link = _rows(view, "disposition", "link_decode_rejected")[0]["links"][0]
        self.assertEqual(link["error_code"], "unsupported_link")
        # Reseal the byte inventories. Reconciliation must still catch a duplicate.
        run = data["runs"]["0"]
        directory = data["directory"] / run
        name = "unassigned-frames.ndjson"
        extra = (directory / name).read_bytes() * 2
        (directory / name).write_bytes(extra)
        seal = hashlib.sha256(extra).hexdigest()
        data["dependencies"][run + "/" + name] = seal
        receipt = read(directory / "receipt.json")
        next(r for r in receipt["outputs"] if r["name"] == name).update(
            bytes=str(len(extra)), sha256=seal
        )
        raw = canonical(receipt) + b"\n"
        (directory / "receipt.json").write_bytes(raw)
        with self.assertRaisesRegex(Problem, "quality_reconciliation"):
            quality_frames.build(data)
        sha = hashlib.sha256(raw).hexdigest()
        data["dependencies"][run + "/receipt.json"] = sha
        data["entry"]["receipts_sha256"] = digest(
            [dict(member=0, status="committed", receipt_sha256=sha)]
        )
        with self.assertRaisesRegex(Problem, "quality_reconciliation"):
            quality_frames.build(data)

    def test_gap_and_repair_keep_revision_views_independent(self):
        fixture = ROOT / "fixtures/rotated/boundary"
        for name in ("chain.json", "1.pcap", "3.pcap"):
            shutil.copyfile(fixture / name, self.source / name)
        old = self.dataset(dict(path="chain.json", gaps=[2]))
        before = self.reconcile(old)
        self.assertEqual(before["members"][1]["source"]["packets"], "unknown")
        for level in ("capture_point", "member"):
            (gap,) = _rows(before, "boundary", "chain_gap", level)
            self.assertEqual(
                (gap["kind"], gap["quantity"]), ("reconstruction-limiting", "extent_unknown")
            )
            self.assertEqual(gap["links"], [dict(member=2)])
        shutil.copyfile(fixture / "2.pcap", self.source / "2.pcap")
        new = self.dataset(dict(path="chain.json"))
        after = self.reconcile(new)
        self.assertEqual((old["entry"]["revision"], new["entry"]["revision"]), ("1", "2"))
        self.assertEqual(_rows(after, "boundary", "chain_gap"), [])
        self.assertEqual(_rows(after, "boundary", "member_boundary")[0]["kind"], "informational")
        self.assertEqual(canonical(quality_frames.build(old)), canonical(before))
