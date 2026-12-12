"""Synthetic local events only. These tests never start a capture provider."""

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.evidence.common import InvalidEvidence, canonical
from tools.evidence.containers import Reader
from tools.product import live, live_watch
from tools.product.live_watch import WatchStopped, watch
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.test_evidence import chain, event, event_fixture, pcapng
from tools.tests.test_live_preview_schema import SAMPLE as PREVIEW

SAMPLE = ROOT / "tools/tests/fixtures/schema_samples/live-watch.v1.ndjson"


def recording():
    source = pcapng()
    start, packet, _, _, message, _, _, complete = event_fixture(source)
    # Reuse the product configuration captured by the quiet preview test.
    start["data"] = json.loads(PREVIEW.read_bytes().splitlines()[0])["data"]["data"]
    metadata = []
    for record, kind, detail in zip(
        Reader(io.BytesIO(source)).records(),
        ("section", "interface"),
        (
            dict(id=0, declared_length=None),
            dict(
                id=0,
                section=0,
                link_type=1,
                snaplen=65535,
                clock=dict(resolution_code=6, offset_seconds="0"),
            ),
        ),
        strict=False,
    ):
        data = dict(
            kind=kind,
            detail=detail,
            record_offset=str(record.offset),
            record_length=str(len(record.raw)),
            record_sha256=hashlib.sha256(record.raw).hexdigest(),
            secrets_redacted=False,
        )
        metadata.append(event("capture.metadata", data))
    packet["data"].update(snaplen_truncated=False, warnings=[])
    packet["evidence"]["packets"][0]["record_offset"] = packet["data"]["record_offset"]
    message["evidence"]["spans"][0]["record_offset"] = packet["data"]["record_offset"]
    message["data"]["credential"] = "private-field"
    complete["data"].update(
        events="6",
        records="3",
        degraded_events="0",
        windows="1",
        peak_active_keys="1",
        peak_retained_tcp_payload="0",
        complete_container_read=True,
        complete_protocol_history=False,
        product_supplementary_events=True,
    )
    return source, [start, *metadata, packet, message, complete]


class LiveWatch(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.partial = self.directory / "events.ndjson.partial"
        self.final = self.directory / "events.ndjson"
        self.marker = self.directory / "receipt.json"
        source, self.events = recording()
        self.source = self.directory / "capture.pcapng"
        self.source.write_bytes(source)
        self.raw = chain(self.events)
        self.output = io.BytesIO()
        self.limits = dict(
            max_source_bytes=len(source),
            max_output_bytes=len(self.raw),
            max_packets=1,
            max_view_bytes=32768,
            timeout_seconds=1,
        )

    def commit(self, raw=None):
        if raw is None:
            raw = self.raw
        self.final.write_bytes(raw)
        receipt = dict(
            schema="pcap-evidence.live.v1",
            provider="dumpcap",
            interface="private-interface",
            promiscuous_requested=False,
            filter="private-filter",
            duration_limit_seconds="3",
            packet_limit="2",
            source_byte_limit="4096",
            event_byte_limit="65536",
            requested_snaplen=65535,
            requested_buffer_mib=1,
            profile="ics-full",
            run_id="test",
            source_sha256=hashlib.sha256(self.source.read_bytes()).hexdigest(),
            source_bytes=str(self.source.stat().st_size),
            packets="1",
            events="6",
            events_bytes=str(len(raw)),
            last_event_sha256=json.loads(raw.splitlines()[-1])["event_sha256"],
            lossless_capture_established=False,
            statistics=dict(
                link_type=1,
                snaplen=65535,
                truncated_packets="0",
                statistics_record_offset=None,
                isb_ifrecv=None,
                isb_ifdrop=None,
                isb_filteraccept=None,
                isb_osdrop=None,
                isb_usrdeliv=None,
            ),
        )
        self.marker.write_bytes(canonical(receipt))

    def rows(self):
        return [json.loads(line) for line in self.output.getvalue().splitlines()]

    def follow(self, **limits):
        watch(self.directory, self.output, **(self.limits | limits))

    def test_capture_profile_names_stay_visible(self):
        from scripts.compare_protocols import COMPARED

        self.assertFalse((COMPARED | {"melsec_3e"}) - live_watch.PROTOCOLS)

    def test_watch_schema(self):
        self.commit()
        self.follow()
        self.assertEqual(self.output.getvalue(), SAMPLE.read_bytes())
        schemas = ROOT / "docs/schemas"
        view = Validator(json.loads((schemas / "live-watch.v1.schema.json").read_bytes()))
        for row in self.rows():
            self.assertEqual(view.errors(row), [])

        envelope = json.loads((schemas / "event.v2.schema.json").read_bytes())
        events = Validator(envelope)
        for event_data in self.events:
            self.assertEqual(events.errors(event_data), [])
        fields = view.root["oneOf"][0]["properties"]
        kinds = set(envelope["properties"]["kind"]["enum"]) - {"capture.aborted"}
        self.assertEqual(set(fields["event_kind"]["enum"]), kinds)
        self.assertCountEqual(fields["status"]["enum"], envelope["$defs"]["status"]["enum"])
        self.assertCountEqual(fields["protocol"]["enum"], [None, *live_watch.PROTOCOLS])

        start, _, _, packet, message, complete, verified = self.rows()
        self.assertEqual(view.errors(dict(packet, timestamp_ns="-1", direction=255)), [])
        self.assertEqual(view.errors(dict(packet, timestamp_ns=None)), [])
        self.assertEqual(view.errors(dict(verified, packets="0")), [])
        for bad in (
            dict(start, first_frame="1"),
            dict(start, sequence="0"),
            dict(packet, direction=256),
            dict(packet, timestamp_ns="-0"),
            dict(packet, packet_references=1),
            dict(message, first_frame=None),
            dict(message, timestamp_ns="1"),
            dict(message, protocol="arbitrary"),
            dict(message, session="01"),
            dict(message, data={}),
            dict(complete, event_kind="capture.aborted"),
            dict(complete, provisional=False),
            dict(complete, local_bytes_verified=True),
            dict(complete, event_sha256="A" * 64),
            dict(verified, provisional=True),
            dict(verified, local_bytes_verified=1),
            dict(verified, events_bytes="0"),
            dict(verified, statistics=dict(verified["statistics"], isb_ifdrop=-1)),
            dict(verified, statistics=dict(verified["statistics"], isb_ifrecv="unknown")),
            dict(verified, statistics=dict(verified["statistics"], interface="private")),
            dict(verified, events_sha256="a" * 63),
            dict(verified, sequence="7"),
            {k: v for k, v in verified.items() if k != "last_event_sha256"},
        ):
            with self.subTest(row=bad):
                self.assertTrue(view.errors(bad))

    def test_committed_read_only_and_exact_output_cap(self):
        self.commit()
        before = {p: p.read_bytes() for p in self.directory.iterdir()}
        self.follow()
        *rows, end = self.rows()
        self.assertEqual([row["sequence"] for row in rows], list("123456"))
        self.assertTrue(all(row["provisional"] for row in rows))
        self.assertEqual(rows[3]["timestamp_ns"], "1000000")
        self.assertEqual(rows[4]["first_frame"], "1")
        self.assertEqual(rows[4]["protocol"], "dns")
        self.assertEqual(rows[5]["event_kind"], "capture.complete")
        self.assertEqual(end["kind"], "watch.verified")
        self.assertEqual(end["statistics"], json.loads(self.marker.read_bytes())["statistics"])
        self.assertTrue(end["local_bytes_verified"])
        self.assertEqual(end["events_sha256"], hashlib.sha256(self.raw).hexdigest())
        self.assertNotIn(b"example.test", self.output.getvalue())
        self.assertNotIn(b"private-", self.output.getvalue())
        self.assertEqual(before, {p: p.read_bytes() for p in self.directory.iterdir()})
        expected = self.output.getvalue()
        self.output = io.BytesIO()
        self.follow(max_view_bytes=len(expected))
        self.assertEqual(self.output.getvalue(), expected)
        self.output = io.BytesIO()
        with self.assertRaises(WatchStopped):
            self.follow(max_view_bytes=len(expected) - 1)
        self.assertEqual(self.rows(), rows)

    def test_fragment_then_publication_without_duplicate_or_skipped_lines(self):
        self.commit()
        marker = self.marker.read_bytes()
        self.marker.unlink()
        self.final.unlink()
        cut = self.raw.index(b"\n") + 13
        for publish in ("link", "rename"):
            self.output = io.BytesIO()
            self.partial.write_bytes(self.raw[:cut])

            def finish(_delay, publish=publish):
                self.assertEqual([r["sequence"] for r in self.rows()], ["1"])
                with self.partial.open("ab") as out:
                    out.write(self.raw[cut:])
                if publish == "link":
                    os.link(self.partial, self.final)
                    self.partial.unlink()
                else:
                    self.partial.rename(self.final)
                self.marker.write_bytes(marker)

            with patch.object(live_watch.time, "sleep", finish):
                self.follow()
            self.assertEqual(self.rows()[-1]["kind"], "watch.verified")
            self.assertEqual(len(self.rows()), 7)
            self.marker.unlink()
            self.final.unlink()

    def test_terminal_without_receipt_is_provisional_until_cancel_or_timeout(self):
        self.partial.write_bytes(self.raw)
        with patch.object(live_watch.time, "sleep", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.follow()
        self.assertEqual(self.rows()[-1]["event_kind"], "capture.complete")
        self.assertTrue(all(row["provisional"] for row in self.rows()))
        self.output = io.BytesIO()
        with patch.object(live_watch.time, "monotonic", side_effect=[0, 2]):
            with self.assertRaisesRegex(WatchStopped, "deadline"):
                self.follow()
        self.assertEqual(self.rows(), [])

    def test_last_write_and_publication_between_empty_read_and_marker_check(self):
        self.partial.write_bytes(self.raw[: self.raw.index(b"\n") + 1])
        read = live._EventReader.readline

        def publish(reader, size):
            part = read(reader, size)
            if not part and not self.marker.exists():
                self.partial.rename(self.final)
                self.commit()
            return part

        with patch.object(live._EventReader, "readline", publish):
            self.follow()
        self.assertEqual([r["sequence"] for r in self.rows()[:-1]], list("123456"))
        self.assertEqual(self.rows()[-1]["kind"], "watch.verified")

    def test_publication_alias_cleanup_precedes_stable_verification(self):
        self.commit()
        marker_alias = self.directory / "receipt.json.partial"
        os.link(self.final, self.partial)
        os.link(self.marker, marker_alias)

        def cleanup(_delay):
            self.assertEqual(len(self.rows()), 6)
            self.partial.unlink()
            marker_alias.unlink()

        with patch.object(live_watch.time, "sleep", cleanup):
            self.follow()
        self.assertFalse(marker_alias.exists())
        self.assertEqual(self.rows()[-1]["kind"], "watch.verified")

    def test_cancel_callback_and_short_output_never_verify(self):
        self.commit()

        def cancel():
            if self.output.tell():
                raise RuntimeError("cancelled")

        with self.assertRaisesRegex(RuntimeError, "cancelled"):
            self.follow(check_cancel=cancel)
        self.assertEqual(len(self.rows()), 1)
        with patch.object(self.output, "write", return_value=0):
            with self.assertRaisesRegex(WatchStopped, "incomplete output"):
                self.follow()
        self.assertTrue(all(row["provisional"] for row in self.rows()))

    def test_in_place_change_to_independently_valid_equal_length_chain(self):
        self.final.write_bytes(self.raw)
        self.events[-2]["protocol"] = "ftp"
        changed = chain(self.events)
        self.assertEqual(len(changed), len(self.raw))
        with patch.object(live_watch.time, "sleep", lambda _: self.commit(changed)):
            with self.assertRaisesRegex(InvalidEvidence, "watched event bytes"):
                self.follow()
        live.verify(self.directory)
        self.assertTrue(all(row["provisional"] for row in self.rows()))

    def test_refuses_replaced_inode_trailing_fragment_and_bad_chain(self):
        self.partial.write_bytes(self.raw)
        with patch.object(live_watch.time, "sleep", lambda _: self.commit()):
            with self.assertRaises(WatchStopped):
                self.follow()
        self.partial.unlink()
        for raw in (
            self.raw[:-1],
            self.raw.replace(b'"dns"', b'"ftp"'),
            self.raw + b"\n",
            chain(self.events[:-1]),
            chain(self.events[:-1] + [event("capture.aborted", {})]),
        ):
            self.output = io.BytesIO()
            self.final.write_bytes(raw)
            with self.assertRaises(InvalidEvidence):
                self.follow(max_output_bytes=len(raw))
            self.assertTrue(all(row["provisional"] for row in self.rows()))

    def test_source_limit_precedes_metadata_or_packet_even_without_a_receipt(self):
        for index in [1, 2, 3]:
            with self.subTest(index=index):
                self.output = io.BytesIO()
                self.partial.write_bytes(self.raw)
                data = self.events[index]["data"]
                if index == 3:
                    # Include the mandatory padding and trailing length, not just the payload.
                    bound = self.source.stat().st_size - 1
                else:
                    bound = int(data["record_offset"]) + int(data["record_length"]) - 1
                with self.assertRaisesRegex(WatchStopped, "source byte limit"):
                    self.follow(max_source_bytes=bound)
                self.assertEqual(len(self.rows()), index)
                self.assertFalse(self.marker.exists())

    def test_completion_stops_at_the_full_source_size(self):
        size = self.source.stat().st_size
        self.events[-1]["data"]["source_bytes"] = str(size + 4)
        raw = chain(self.events)
        self.partial.write_bytes(raw)
        with self.assertRaisesRegex(WatchStopped, "source byte limit"):
            self.follow(max_source_bytes=size, max_output_bytes=len(raw))
        self.assertEqual(len(self.rows()), len(self.events) - 1)

    def test_known_capture_names_and_provisional_envelope_filter(self):
        for name in ("ieee802154", "ptp", "private-producer-value"):
            with self.subTest(name=name):
                self.output = io.BytesIO()
                self.events[-2]["protocol"] = name
                raw = chain(self.events)
                self.commit(raw)
                self.follow(max_output_bytes=len(raw))
                self.assertEqual(
                    self.rows()[4]["protocol"], None if name.startswith("private") else name
                )
                self.assertNotIn(b"private-", self.output.getvalue())
        for field in ("status", "kind"):
            self.output = io.BytesIO()
            changed = self.events.copy()
            changed[-2] = self.events[-2] | {field: "private-producer-value"}
            raw = chain(changed)
            self.final.write_bytes(raw)
            with self.assertRaises(InvalidEvidence):
                self.follow(max_output_bytes=len(raw))
            self.assertEqual(len(self.rows()), 4)
            self.assertNotIn(b"private-", self.output.getvalue())

    def test_source_event_and_packet_limits(self):
        self.commit()
        for key in ("max_output_bytes", "max_source_bytes"):
            self.output = io.BytesIO()
            with self.assertRaises((InvalidEvidence, WatchStopped)):
                self.follow(**{key: self.limits[key] - 1})
            self.assertTrue(all(row["provisional"] for row in self.rows()))
        self.output = io.BytesIO()
        self.marker.unlink()
        self.final.write_bytes(chain(self.events[:4] + [self.events[3]]))
        with self.assertRaisesRegex(WatchStopped, "packet limit"):
            self.follow()
        self.assertEqual(len(self.rows()), 4)

    def test_closed_consumer_stops_without_retrying_the_buffer_at_exit(self):
        self.commit()
        reader, writer = os.pipe()
        os.close(reader)
        with os.fdopen(writer, "wb") as sink:
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "tools.product.live",
                    "watch",
                    self.directory,
                    "--timeout-seconds",
                    "2",
                    "--max-packets",
                    "1",
                    "--max-source-bytes",
                    "4096",
                    "--max-output-bytes",
                    "65536",
                    "--max-view-bytes",
                    "32768",
                ],
                cwd=ROOT,
                stdout=sink,
                stderr=subprocess.PIPE,
                timeout=5,
            )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn(b"Exception ignored", result.stderr)

    def test_cli_suppresses_untrusted_fields_and_rejects_bad_recording(self):
        self.commit()
        self.final.write_bytes(b'{"private-duplicate":0,"private-duplicate":0}\n')
        with patch("sys.stdout") as stdout, patch("sys.stderr", new_callable=io.StringIO) as err:
            stdout.buffer = io.BytesIO()
            self.assertEqual(live.main(["watch", str(self.directory)]), 1)
            self.assertNotIn("private-", err.getvalue())
            self.assertEqual(stdout.buffer.getvalue(), b"")

    @unittest.skipUnless(os.name == "posix", "FIFO and symlink")
    def test_nonregular_files_fail_without_waiting(self):
        self.final.symlink_to(self.source)
        with self.assertRaises(WatchStopped):
            self.follow()
        self.final.unlink()
        os.mkfifo(self.partial)
        with self.assertRaises(WatchStopped):
            self.follow()

    def test_selection_still_checks_the_entire_recording(self):
        self.commit()
        self.follow(protocols=frozenset({"dns"}))
        message, marker = self.rows()
        self.assertEqual((message["sequence"], message["protocol"]), ("5", "dns"))
        self.assertTrue(message["provisional"])
        self.assertEqual(marker["events"], "6")
        self.assertEqual(marker["events_sha256"], hashlib.sha256(self.raw).hexdigest())
        self.output = io.BytesIO()
        self.follow(protocols=frozenset({"ptp"}))
        self.assertEqual(self.rows(), [marker])
        self.output = io.BytesIO()
        with self.assertRaises(WatchStopped):
            self.follow(
                protocols=frozenset({"ptp"}), max_source_bytes=self.source.stat().st_size - 1
            )
        self.assertEqual(self.output.getvalue(), b"")

    def test_protocol_log_checks_before_release_and_preserves_chain_coordinates(self):
        self.commit()
        selected = frozenset({"dns", "mqtt"})
        expected = self.raw.splitlines(keepends=True)[4]
        output = io.BytesIO()
        status = live.protocol_log(self.directory, output, selected, max_view_bytes=len(expected))
        self.assertEqual(output.getvalue(), expected)
        self.assertEqual(status["selected_bytes"], str(len(expected)))
        self.assertEqual(status["selected_events"], "1")
        self.assertEqual(status["selected_sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(
            status["last_event_sha256"], json.loads(self.raw.splitlines()[-1])["event_sha256"]
        )
        self.assertEqual(
            status["source_sha256"], hashlib.sha256(self.source.read_bytes()).hexdigest()
        )
        for limit in (0, len(expected) - 1):
            with self.assertRaises(InvalidEvidence):
                live.protocol_log(self.directory, self.output, selected, max_view_bytes=limit)
        empty = live.protocol_log(self.directory, self.output, frozenset({"ptp"}))
        self.assertEqual(empty["selected_events"], "0")

        class PartialWriter(io.BytesIO):
            def write(self, chunk):
                return super().write(chunk[:1])

        with self.assertRaisesRegex(OSError, "incomplete output"):
            live.protocol_log(self.directory, PartialWriter(), selected)
        raw = self.source.read_bytes()
        self.source.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        with self.assertRaises(InvalidEvidence):
            live.protocol_log(self.directory, self.output, selected)
        self.source.write_bytes(raw)
        self.final.write_bytes(self.raw[:-2] + b"!\n")
        with self.assertRaises(InvalidEvidence):
            live.protocol_log(self.directory, self.output, selected)
        self.assertEqual(self.output.getvalue(), b"")

    def test_protocol_log_cli(self):
        self.commit()
        cmd = [
            sys.executable,
            "-B",
            "-m",
            "tools.product.live",
            "log",
            self.directory,
            "--max-source-bytes",
            "4096",
            "--max-output-bytes",
            "65536",
            "--max-packets",
            "1",
            "--max-view-bytes",
            "32768",
        ]

        def invoke(*args):
            return subprocess.run(cmd + list(args), cwd=ROOT, capture_output=True, timeout=4)

        for args in ((), ("--protocol", "typo"), ("--timeout-seconds", "1", "--protocol", "dns")):
            result = invoke(*args)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
        result = invoke("--protocol", "mqtt", "--protocol", "dns")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, self.raw.splitlines(keepends=True)[4])
        self.assertEqual(json.loads(result.stderr)["selected_events"], "1")
        cmd[4] = "watch"
        result = invoke("--protocol", "dns")
        self.assertEqual(result.returncode, 0, result.stderr)
        selected, verified = map(json.loads, result.stdout.splitlines())
        self.assertEqual(selected["protocol"], "dns")
        self.assertEqual(verified["kind"], "watch.verified")
        self.assertEqual(verified["events"], "6")
        self.assertNotIn(b"private-", result.stdout)
        cmd[4] = "log"
        self.marker.unlink()
        failure = invoke("--protocol", "dns")
        self.assertEqual(failure.returncode, 1)
        self.assertEqual(failure.stdout, b"")
