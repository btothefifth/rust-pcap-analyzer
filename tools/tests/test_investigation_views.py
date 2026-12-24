"""Bounded snapshot views, including stale projections and the standalone scan."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tools.desktop.investigation import snapshots, views
from tools.desktop.investigation.common import Problem, canonical, digest

SCOPE = dict(section=0, interface=7, link_interface=None, vlans=[4], tunnel_path=[])
SINGLE = "1" * 64
CHAIN = "2" * 64
ANALYSIS = snapshots.analysis({"index": "a" * 64}, "b" * 64)


def row(n):
    return dict(
        schema="pcap-evidence.session-record.v1",
        identity=digest(n),
        frames={"count": "2"},
        payload_bytes=dict(initiator="3", responder="4"),
        first_timestamp_ns="10",
        last_timestamp_ns="20",
        tcp={"closed": True},
        end={"reason": "capture_end"},
        transport="tcp",
        scope=SCOPE,
        initiator=dict(address="2001:db8::1", port=101),
        responder=dict(address="2001:db8::2", port=502),
    )


class Views(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.run = self.root / "standalone"
        self.run.mkdir()
        self.sessions = self.run / "sessions.ndjson"
        self.sessions.write_bytes(canonical(row(1)) + b"\n" + canonical(row(2)) + b"\n")
        lone = dict(
            capture_point="tap",
            epoch="0" * 64,
            header_sha256=None,
            head=0,
            revision="1",
            receipts_sha256="1" * 64,
        )
        header = dict(capture_point="tap", epoch="2" * 64, sha256="3" * 64)
        self.projection = dict(
            schema="pcap-evidence.projection-manifest.v1",
            capture_point="tap",
            epoch=header["epoch"],
            revision="1",
            members=[
                dict(member=1, receipt_sha256="4" * 64, status="gap", reason="chain_gap"),
                dict(member=2, receipt_sha256="5" * 64, status="committed", reason=None),
            ],
            indices=[dict(receipts=["4" * 64, "5" * 64])],
            template_revision=1,
            template_sha256="6" * 64,
            builder="native",
            index_format=5,
            cursor_sequence="2",
            supersedes=None,
        )
        chain = snapshots.chain_entry(header, self.projection)
        self.pin = [None, "7" * 64]
        self.snap = snapshots.build(
            [chain, lone], ANALYSIS, snapshots.search_identity(self.projection)
        )
        self.records = {
            CHAIN: dict(
                directory=self.root,
                entry=chain,
                projection=self.projection,
                pin=self.pin,
                runs={"2": "member"},
                objects=[dict(member=1, status="gap"), dict(member=2, status="committed")],
            ),
            SINGLE: dict(
                directory=self.root,
                entry=lone,
                projection=None,
                pin=None,
                runs={"0": self.run.name},
                objects=[dict(member=0, status="committed")],
            ),
        }
        self.call = Mock()
        self.sid = digest(self.snap)

    def query(self, *, unassigned=False, **options):
        return views.query(
            self.call, self.snap, self.records, dict(snapshot=self.sid, **options), unassigned
        )

    def test_single_uses_bidirectional_endpoints_full_scope_and_half_open_time(self):
        filters = dict(
            input=SINGLE,
            scope=SCOPE,
            tuple=["[2001:db8::2]:502", "[2001:db8:0::1]:101"],
            time_ns=["20", "21"],
            transport="tcp",
        )
        hits = self.query(**filters)["sessions"]
        self.assertEqual([r["identity"] for r in hits], [digest(1), digest(2)])
        self.assertEqual(hits[0]["link"], dict(input=SINGLE, snapshot=self.sid, session=digest(1)))
        self.assertEqual(hits[0]["payload_bytes"], "7")
        for exclusion in (
            dict(scope=dict(SCOPE, vlans=[])),
            dict(time_ns=["0", "10"]),
            dict(time_ns=["21", "22"]),
            dict(transport="udp"),
            dict(tuple=["[2001:db8::2]:503", "[2001:db8::1]:101"]),
        ):
            self.assertEqual(self.query(**(filters | exclusion))["sessions"], [])
        self.sessions.write_bytes(
            canonical(dict(row(1), first_timestamp_ns=None, last_timestamp_ns=None)) + b"\n"
        )
        self.assertFalse(self.query(**filters)["sessions"])
        self.call.assert_not_called()

    def test_filters_and_cursor_are_checked_before_projection_access(self):
        for bad in (
            {"limit": True},
            {"limit": 0},
            {"limit": 101},
            {"scope": dict(SCOPE, interface=False)},
            {"time_ns": ["5", "5"]},
            {"time_ns": ["-1", str(2**127)]},
            {"transport": "other"},
            {"tuple": ["192.0.2.1:100", "192.0.2.2:65536"]},
            {"tuple": ["host:2", "host:3"]},
            {"unassigned": True, "scope": SCOPE},
            {"path": "/tmp"},
        ):
            with self.assertRaises(Problem):
                self.query(**bad)
        cursor = self.query(input=SINGLE, limit=1)["next_cursor"]
        for changed in (dict(transport="tcp"), dict(unassigned=True), dict(input=CHAIN)):
            with self.assertRaisesRegex(Problem, "invalid_cursor"):
                self.query(cursor=cursor, **({"input": SINGLE} | changed))
        self.call.assert_not_called()

    def test_continuation_across_inputs_reuses_native_pin_and_filters(self):
        reply = dict(
            visibility_sequence=self.pin[0],
            projection_manifest_sha256=self.pin[1],
            sessions=[dict(identity=digest(3), members=[2])],
        )
        self.call.side_effect = [self.projection, reply] * 2
        first = self.query(scope=SCOPE, transport="tcp", limit=2)
        self.assertEqual([r["input"] for r in first["sessions"]], [SINGLE, SINGLE])
        self.assertTrue(first["next_cursor"])
        last = self.query(scope=SCOPE, transport="tcp", cursor=first["next_cursor"])
        self.assertEqual(
            last["sessions"][0]["link"], dict(input=CHAIN, snapshot=self.sid, session=digest(3))
        )
        self.assertIsNone(last["next_cursor"])
        for call in self.call.call_args_list:
            args = call.args
            self.assertEqual(args[args.index("--cursor-sequence") + 1], "2")
            if args[1] == "query":
                self.assertEqual(args[args.index("--scope") + 1], canonical(SCOPE).decode())
                self.assertEqual(args[args.index("--transport") + 1], "tcp")

    def test_stale_chain_is_pending_without_suppressing_other_inputs_or_masking_failures(self):
        for mismatch in (
            dict(revision="2"),
            dict(members=self.projection["members"][:1]),
            dict(indices=[dict(receipts=["0" * 64, "5" * 64])]),
            dict(builder="other"),
        ):
            self.call.return_value = self.projection | mismatch
            result = self.query()
            self.assertEqual(result["pending"], [CHAIN])
            self.assertEqual(len(result["sessions"]), 2)
            self.assertEqual(self.call.call_args.args[1], "manifest")
        self.call.side_effect = [
            self.projection,
            Problem("invalid_index", "pcap-search", "retry", field="projection_unavailable"),
        ]
        self.assertEqual(self.query()["pending"], [CHAIN])
        for code in ["import_cancelled", "limit_exceeded", "native_failure"]:
            self.call.side_effect = Problem(
                code, "pcap-search", "retry", field="projection_manifest"
            )
            with self.assertRaisesRegex(Problem, code):
                self.query()

    def test_unassigned_rows_skip_gaps_and_check_row_and_byte_limits(self):
        folder = self.root / "member"
        folder.mkdir()
        path = folder / "unassigned-frames.ndjson"
        source = (
            canonical(
                dict(
                    schema="pcap-evidence.unassigned-frame.v1",
                    frame="9",
                    reason="fragment_set_open_at_member_end",
                )
            )
            + b"\n"
        )
        path.write_bytes(source)
        with patch.object(views, "MAX_LINES", len(source)), patch.object(views, "MAX_ROWS", 1):
            result = self.query(input=CHAIN, unassigned=True)
            self.assertEqual(
                [(r["input"], r["member"], r["frame"]) for r in result["rows"]], [(CHAIN, 2, "9")]
            )
            path.write_bytes(b" " + source)
            with self.assertRaisesRegex(Problem, "view_limit"):
                self.query(input=CHAIN, unassigned=True)
        path.write_bytes(source * 2)
        with patch.object(views, "MAX_ROWS", 1), self.assertRaisesRegex(Problem, "view_limit"):
            self.query(input=CHAIN, unassigned=True)
        self.call.assert_not_called()
