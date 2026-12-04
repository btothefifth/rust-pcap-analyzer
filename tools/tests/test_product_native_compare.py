"""Native pcap-depth exports joined by the independent research comparator.

These were Python subprocesses inside the product crate's Rust tests
(`bgp_comparison_fields.rs`, `bgp_stream_cli.rs`). The Rust tests keep the checks they
can make on the native output alone; the join through `tools.research.bgp_compare`
lives here so that `cargo test` needs no interpreter. Finite synthetic fixtures; they
establish availability behaviour, not protocol qualification.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools.research import bgp_compare as bgp
from tools.research.contract import InvalidResearch
from tools.tests import ROOT
from tools.tests.native import require_binary, run

LIMITS = [
    "--max-source-bytes",
    "1048576",
    "--max-store-bytes",
    "4194304",
]
IMPORT_LIMITS = [*LIMITS, "--max-record-bytes", "65536", "--max-records", "128"]
IMPORT_LIMITS += ["--max-work", "8388608"]
EXPORT_LIMITS = [*LIMITS, "--max-output-bytes", "2097152"]


def mrt_record(seconds: int, kind: int, subtype: int, body: bytes) -> bytes:
    return struct.pack(">IHHI", seconds, kind, subtype, len(body)) + body


def bgp_message(kind: int, body: bytes) -> bytes:
    return b"\xff" * 16 + struct.pack(">HB", 19 + len(body), kind) + body


def comparison_source(case: str) -> bytes:
    """The MRT source of bgp_comparison_fields.rs `source(case)`."""

    def carrier(payload: bytes) -> bytes:
        return (
            struct.pack(">HHHH", 64512, 64513, 7, 1)
            + bytes([198, 51, 100, 1, 198, 51, 100, 2])
            + payload
        )

    def record(time: int, subtype: int, body: bytes) -> bytes:
        return mrt_record(time, 16, subtype, body)

    def open_(asn: int, identifier: bytes) -> bytes:
        return bgp_message(1, bytes([4]) + struct.pack(">HH", asn, 90) + identifier + b"\x00")

    def state(time: int, old: int, new: int) -> bytes:
        return record(time, 0, carrier(struct.pack(">HH", old, new)))

    update = bytes([0, 4, 24, 198, 51, 100]) if case in ("withdraw", "hidden") else bytes([0, 0])
    attrs = (
        b""
        if case == "withdraw"
        else bytes([0x40, 1, 1, 0, 0x40, 2, 4, 2, 1, 0xFC, 0x00, 0x40, 3, 4, 192, 0, 2, 9])
    )
    if case == "incomplete":
        attrs += bytes([0xC0, 99, 1, 7])
    if case == "hidden":
        attrs += bytes([0x80, 14, 13, 0, 99, 1, 4, 192, 0, 2, 9, 0, 24, 192, 0, 2])
    update += struct.pack(">H", len(attrs)) + attrs
    if case != "withdraw":
        update += bytes([24, 203, 0, 113])
    return b"".join(
        [
            state(10, 3, 4),
            record(11, 1, carrier(open_(64512, bytes([198, 51, 100, 1])))),
            record(12, 6, carrier(open_(64513, bytes([198, 51, 100, 2])))),
            state(13, 4, 5),
            state(14, 5, 6),
            record(15, 1, carrier(bgp_message(2, update))),
        ]
    )


def stream_source() -> bytes:
    """The MRT source of bgp_stream_cli.rs
    `ordinary_rib_chronology_joins_native_comparison_without_admitting_incomplete_identity`."""

    def attributes(asn: int) -> bytes:
        return (
            bytes([0x40, 1, 1, 0, 0x40, 2, 6, 2, 1])
            + struct.pack(">I", asn)
            + bytes([0x40, 3, 4, 192, 0, 2, 9])
        )

    def rib(seconds: int, originated: int, sequence: int, attrs: bytes) -> bytes:
        body = struct.pack(">I", sequence) + bytes([24, 198, 51, 100, 0, 1, 0, 0])
        body += struct.pack(">IH", originated, len(attrs)) + attrs
        return mrt_record(seconds, 13, 2, body)

    table = bytes([192, 0, 2, 1, 0, 0, 0, 1, 2, 192, 0, 2, 2, 203, 0, 113, 9]) + struct.pack(
        ">I", 65551
    )
    return b"".join(
        [
            mrt_record(10, 13, 1, table),
            rib(20, 19, 1, attributes(65551)),
            # A supported partial COMMUNITY is decoded but cannot establish identity.
            rib(21, 19, 2, attributes(65551) + bytes([0xE0, 8, 4, 0, 0, 0, 1])),
            rib(22, 19, 3, attributes(65551) + bytes([0xC0, 99, 1, 0x42])),
            mrt_record(23, 64512, 99, bytes([0x42, 0x43])),
        ]
    )


class NativeCompareTests(unittest.TestCase):
    def setUp(self):
        self.binary = require_binary(self)
        self.temp = tempfile.TemporaryDirectory(prefix="product-native-compare-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def import_stream(self, name: str, source: bytes, source_id: str, checkpoint: str) -> Path:
        path = self.root / f"{name}.mrt"
        path.write_bytes(source)
        workspace = self.root / f"{name}-import"
        run(
            self.binary,
            "bgp",
            "import-mrt-stream",
            path,
            "--workspace",
            workspace,
            "--source-id",
            source_id,
            "--checkpoint",
            checkpoint,
            *IMPORT_LIMITS,
        )
        return workspace / "bgp.mrt-stream"

    def chronology(self, name: str, store: Path, relationship: str, *extra: str) -> Path:
        output = self.root / name
        run(
            self.binary,
            "bgp",
            "chronology",
            store,
            "--workspace",
            output,
            *extra,
            "--peer-relationship",
            relationship,
            *EXPORT_LIMITS,
        )
        return output

    def test_per_field_exports_join_the_comparator_with_tamper_controls(self):
        """bgp_comparison_fields.rs:
        native_per_field_exports_reach_python_comparison_with_tamper_controls."""
        self.assertEqual(
            Path(bgp.__file__).resolve(), (ROOT / "tools/research/bgp_compare.py").resolve()
        )
        for case in ("valid", "withdraw", "incomplete", "hidden"):
            with self.subTest(case=case):
                store = self.import_stream(
                    case, comparison_source(case), "fixture-source", "fixture-checkpoint"
                )
                directory = self.chronology(
                    f"{case}-export", store, "external", "--comparison-fields", "per-field-v2"
                )
                self.check_per_field_case(case, directory)

    def check_per_field_case(self, case: str, directory: Path):
        raw = (directory / "evidence.ndjson").read_bytes()
        manifest = json.loads((directory / "manifest.json").read_bytes())
        doc = bgp.from_native(raw, manifest, comparison_fields="per-field-v2")
        row = doc["observations"][-1]
        results = {
            r["field"]: r
            for r in bgp.compare(doc, doc)["rows"]
            if r["record_offset"] == row["record_offset"] and r["group"] == "nlri"
        }
        for name in ("route_actions", "route_prefixes"):
            expected = "not_comparable" if case == "hidden" else "agreement"
            self.assertEqual(results[name]["result"], expected, results)
        if case in ("withdraw", "incomplete", "hidden"):
            self.assertEqual(results["semantic_identity"]["result"], "not_comparable")
            self.assertEqual(
                row["fields"]["attributes"]["route_attributes"]["status"], "incomplete"
            )
        if case != "hidden":
            action = "withdraw" if case == "withdraw" else "announce"
            address = "198.51.100.0" if case == "withdraw" else "203.0.113.0"
            self.assertEqual(
                row["fields"]["nlri"]["route_actions"]["value"],
                [{"route_index": "0", "action": action}],
            )
            self.assertEqual(
                row["fields"]["nlri"]["route_prefixes"]["value"],
                [
                    {
                        "route_index": "0",
                        "prefix": {"afi": 1, "safi": 1, "length": 24, "address": address},
                        "path_id": None,
                    }
                ],
            )

        def rejects(data, changed_manifest):
            with self.assertRaises(InvalidResearch, msg="tampered carrier accepted"):
                bgp.from_native(data, changed_manifest, comparison_fields="per-field-v2")

        rejects(raw.replace(b'"fixture-source"', b'"changed-source"', 1), manifest)
        bad = copy.deepcopy(manifest)
        bad["field_availability_schema"] = "unknown"
        rejects(raw, bad)
        # Rebuild only candidate-controlled commitments; contradictions must still reject.
        objects = [json.loads(line) for line in raw.splitlines()]
        rows = objects[:-1]
        self.assertEqual(objects[-1]["schema"], "pcap-evidence.bgp.evidence-manifest.v2")
        if case == "hidden":
            rows[-1]["field_availability"]["status"] = "complete"
        else:
            rows[-1]["field_availability"]["routes"][0]["action"] = (
                "withdraw" if case != "withdraw" else "announce"
            )
        rewritten = b"".join(json.dumps(r, separators=(",", ":")).encode() + b"\n" for r in rows)
        bad = copy.deepcopy(manifest)
        bad["rows_bytes"] = str(len(rewritten))
        bad["rows_sha256"] = hashlib.sha256(rewritten).hexdigest()
        payload = {key: value for key, value in bad.items() if key != "semantic_identity"}
        bad["semantic_identity"] = hashlib.sha256(
            b"pcap-evidence/bgp-evidence-manifest/v2\0"
            + json.dumps(payload, separators=(",", ":")).encode()
        ).hexdigest()
        rejects(rewritten, bad)

    def comparator(self, *arguments: str | Path) -> dict:
        done = subprocess.run(
            [sys.executable, "-m", "tools.research.bgp_compare", *map(str, arguments)],
            cwd=ROOT,
            capture_output=True,
            timeout=120,
            check=False,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
        )
        self.assertEqual(done.returncode, 0, done.stderr.decode("utf-8", "replace"))
        return done.stdout

    def test_rib_chronology_joins_the_comparator_without_admitting_incomplete_identity(self):
        """bgp_stream_cli.rs:
        ordinary_rib_chronology_joins_native_comparison_without_admitting_incomplete_identity."""
        source = stream_source()
        store = self.import_stream("source", source, "collector-a", "source")
        export = self.chronology("chronology", store, "unknown")
        interpretation = self.root / "interpretation.json"
        interpretation.write_bytes(self.comparator("native", export / "evidence.ndjson"))
        document = json.loads(interpretation.read_bytes())
        comparison = json.loads(self.comparator("compare", interpretation, interpretation))
        rows = [
            json.loads(line) for line in (export / "evidence.ndjson").read_bytes().splitlines()
        ][:-1]
        self.assertEqual(document["source"]["sha256"], hashlib.sha256(source).hexdigest())
        self.assertEqual(len(rows), 5)
        self.assertEqual(len(document["observations"]), 5)
        for ordinal, kind, disposition in [
            (0, "peer_index", "unknown"),
            (1, "rib_entry", "accepted"),
            (2, "rib_entry", "accepted"),
            (3, "unsupported_rib_entry", "unknown"),
            (4, "opaque_record", "unknown"),
        ]:
            row = next(row for row in rows if int(row["record_ordinal"]) == ordinal)
            observation = next(
                item
                for item in document["observations"]
                if item["record_offset"] == row["record_offset"]
            )
            self.assertEqual(row["event"]["kind"], kind, row)
            self.assertEqual(observation["disposition"], disposition, observation)
            if ordinal in (1, 2):
                self.assertEqual(observation["coverage"]["disposition"], "complete", observation)
                for group in ("nlri", "attributes"):
                    status = "observed" if ordinal == 1 else "incomplete"
                    for field in observation["fields"][group].values():
                        self.assertEqual(field["status"], status, observation)
                    votes = [
                        item
                        for item in comparison["rows"]
                        if item["record_offset"] == row["record_offset"] and item["group"] == group
                    ]
                    self.assertTrue(votes)
                    result = "agreement" if ordinal == 1 else "not_comparable"
                    for item in votes:
                        self.assertEqual(item["result"], result, votes)
            else:
                self.assertEqual(observation["coverage"]["disposition"], "partial", observation)
        self.assertIs(comparison["state_admission"], False)
        self.assertIs(comparison["semantic_correctness_proven"], False)


if __name__ == "__main__":
    unittest.main()
