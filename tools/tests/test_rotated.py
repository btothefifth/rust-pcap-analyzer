"""Trace a pinned session from a catalog query to bytes in two original files."""

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.golden import binary_dir
from tools.evidence import citations, containers

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures/rotated"
MAP = ROOT / "crates/bundle/tests/fixtures/fc23-map.json"


def native(tool, *args):
    reply = subprocess.run([binary_dir() / tool, *args], capture_output=True, timeout=10)
    if reply.returncode:
        raise AssertionError((args, reply.stderr[:500]))
    return reply.stdout


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Rotation(unittest.TestCase):
    def select(self, name):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        self.inputs = FIXTURES / name
        self.oracle = json.loads((self.inputs / "expected.json").read_text())
        self.target = self.oracle["sessions"]["target"]
        self.ledger = root / "ledger"
        self.export = root / "export"
        self.export.mkdir()
        limits = [
            "--source-bytes",
            "65536",
            "--work-bytes",
            "4194304",
            "--sort-memory",
            "131072",
            "--max-sessions",
            "32",
            "--projection-bytes",
            "2097152",
            "--documents",
            "200",
        ]
        if name == "long":
            limits.extend(["--stream-span", str(self.oracle["limits"]["stream_span"])])

        def search(command, *args):
            return json.loads(
                native(
                    "pcap-search",
                    command,
                    self.inputs / "chain.json",
                    self.ledger,
                    root / "catalog",
                    *args,
                    *limits,
                )
            )

        search("ingest", self.inputs)
        first = search("query")
        search("ingest", self.inputs)
        self.assertEqual(first, search("query"))
        t = self.target
        endpoints = [f"{t[k]['address']}:{t[k]['port']}" for k in ("initiator", "responder")]
        q = search(
            "query",
            "--scope",
            json.dumps(t["scope"]),
            "--time-ns",
            t["first_timestamp_ns"],
            str(int(t["last_timestamp_ns"]) + 1),
            "--tuple",
            *endpoints,
            "--transport",
            "tcp",
        )
        self.assertEqual([r["identity"] for r in q["sessions"]], [t["identity"]])
        hit = q["sessions"][0]
        self.assertEqual(hit["members"], [1, 2])
        self.assertEqual(int(hit["frame_count"]), len(t["packets"]))
        self.snapshot = q["projection_manifest_sha256"]
        self.manifest = search(
            "export-session",
            hit["identity"],
            self.export,
            "--pin",
            q["visibility_sequence"],
            self.snapshot,
        )
        self.assertEqual(self.manifest, json.loads((self.export / "manifest.json").read_text()))
        self.assertEqual(self.manifest["snapshot_sha256"], self.snapshot)
        self.assertEqual(self.manifest["verification"], "record_verified")
        self.pcap = self.export / "session.pcapng"
        self.assertEqual(digest(self.pcap.read_bytes()), self.manifest["sha256"])
        with self.pcap.open("rb") as f:
            self.records = [r for r in containers.Reader(f).records() if r.packet]
        self.originals = {}
        for saved, row, packet in zip(
            self.records, self.manifest["packets"], t["packets"], strict=True
        ):
            origin = row["origin"]
            self.assertEqual(origin, {key: packet[key] for key in origin})
            with (self.inputs / f"{packet['member']}.pcap").open("rb") as src:
                src.seek(int(packet["record_offset"]))
                record = src.read(packet["record_length"])
            self.assertEqual(digest(record), packet["record_sha256"])
            self.originals[(packet["member"], packet["frame"])] = record[packet["data_offset"] :][
                : packet["captured_length"]
            ]
            self.assertEqual(saved.packet.data, self.originals[packet["member"], packet["frame"]])
            for key in (
                "timestamp_ns",
                "ticks",
                "resolution",
                "offset_seconds",
                "original_length",
                "packet_sha256",
            ):
                self.assertEqual(saved.packet.row()[key], packet[key])
            self.assertEqual(saved.packet.interface, row["export_interface"])

    def bundles(self, *settings):
        args = ["build", self.export, "--export", "--snapshot", self.snapshot, *settings]
        for receipt in self.manifest["pins"]["receipts"]:
            path = self.ledger / "prepared" / receipt["receipt_sha256"] / "range-index.bin"
            args.extend(("--index", str(receipt["member"]), path))
        return json.loads(native("pcap-bundle", *args))["bundles"]

    def check_field(self, bundle, name, value):
        ref = {r["sha256"]: r for r in bundle["references"]}
        (field,) = [f for f in bundle["fields"] if f["name"] == name and f["value"] == value]
        (expected,) = [
            f for f in self.target["fields"] if f["name"] == name and f["value"] == value
        ]
        self.assertEqual(field["status"], "observed")
        for key, part in zip(field["witnesses"], expected["spans"], strict=True):
            r = ref[key]
            for tag in ("member", "frame", "packet_offset", "length", "bytes_sha256"):
                self.assertEqual(r[tag], part[tag])
            (origin,) = [
                p["origin"]
                for p in self.manifest["packets"]
                if (p["origin"]["member"], p["origin"]["frame"]) == (r["member"], r["frame"])
            ]
            for tag in ("object", "record_offset", "record_sha256", "source_sha256", "data_offset"):
                self.assertEqual(r[tag], origin[tag])
            packet = self.originals[r["member"], r["frame"]]
            offset = r["packet_offset"]
            observed = packet[offset : offset + r["length"]]
            self.assertEqual(digest(observed), r["bytes_sha256"])
            self.assertEqual(observed.hex(), part["hex"])
        return field

    def test_modbus_address_basis_and_summary_citations(self):
        self.select("modbus")
        (plain,) = self.bundles()
        (mapped,) = self.bundles("--register-map", MAP)
        self.assertEqual(plain["fields"], mapped["fields"])
        address = self.check_field(plain, "read_start_zero_based", 0xABCD)
        word = self.check_field(plain, "register_u16", 0x1234)
        self.assertEqual(word["address"], 0xABCD)
        self.assertIsNotNone(word["address_reference"])
        self.assertEqual(
            {(i["role"], i["address"], i["value"]) for i in mapped["interpretations"]},
            {("request", 7, "39612"), ("response", 43981, "4660"), ("response", 43982, "22136")},
        )
        for text in ["Read starts at 43981.", "Read starts at 100."]:
            resolved = citations.resolve(
                plain, {"claims": [{"text": text, "references": [address["reference"]]}]}
            )
            self.assertTrue(resolved["citations_resolved"])
            self.assertNotIn("verified", resolved)
            self.assertNotIn("verified", resolved["claims"][0])

    def test_dnp3_iin_little_endian_across_objects(self):
        self.select("dnp3")
        (bundle,) = [b for b in self.bundles() if any(f["name"] == "iin" for f in b["fields"])]
        self.check_field(bundle, "iin", 0x0890)

    def test_window_closures_and_all_decoded_words_in_the_export(self):
        self.select("long")
        limits = self.oracle["limits"]
        output = native(
            "pcap-stream",
            "analyze",
            self.pcap,
            "--window-packets",
            str(limits["window_packets"]),
            "--window-bytes",
            str(limits["window_bytes"]),
            "--source-bytes",
            "65536",
            "--event-bytes",
            "131072",
            "--plugin-events",
            "50",
            "--run-id",
            "rotated",
        )
        events = [json.loads(s)["event"] for s in output.splitlines()]
        self.assertEqual(events[-1]["kind"], "capture.complete")
        cuts = {
            e["data"]["last_frame"]: e["data"]["reason"]
            for e in events
            if e["kind"] == "coverage.boundary"
        }
        # This pass runs on the exported physical clocks. The two interfaces
        # close independently. Logical replay is checked in the export crate.
        self.assertEqual(
            cuts,
            {
                "5": "reconstruction_window_budget",
                "9": "eof",
                "13": "reconstruction_window_budget",
                "15": "eof",
            },
        )
        fields = []
        for e in events:
            if e["kind"] != "protocol.message":
                continue
            d = e["data"]
            (report,) = d["semantic_subset"]["interpretations"]
            for record in report["records"]:
                for f in record["fields"]:
                    ranges = []
                    for span in f["evidence"]["spans"]:
                        i = int(span["frame"]) - 1
                        src = self.target["packets"][i]
                        self.assertEqual(int(span["record_offset"]), self.records[i].offset)
                        ranges.append(
                            (
                                src["member"],
                                src["frame"],
                                int(span["packet_start"]),
                                int(span["end"]) - int(span["start"]),
                            )
                        )
                    fields.append(
                        (d["transaction_id"], d["role"], f["name"], int(f["value"]), ranges)
                    )
        expected = [
            (
                f["transaction"],
                f["role"],
                f["name"],
                f["value"],
                [(s["member"], s["frame"], s["packet_offset"], s["length"]) for s in f["spans"]],
            )
            for f in self.target["fields"]
        ]
        # A one-word write also projects the address of its first register.
        expected.extend(
            (tx, role, "address_zero_based", value, spans)
            for tx, role, name, value, spans in tuple(expected)
            if name == "write_start_zero_based"
        )
        self.assertCountEqual(fields, expected)
