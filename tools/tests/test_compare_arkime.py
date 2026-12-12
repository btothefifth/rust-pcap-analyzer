"""Saved-export comparisons across one real, synthetic, two-member native session."""

import csv
import json
import shutil
import struct
import unittest
from pathlib import Path

from tools.compare_arkime import compare
from tools.schemas import Validator
from tools.tests import test_rotated


class Saved(unittest.TestCase):
    def setUp(self):
        native = test_rotated.Rotation()
        self.addCleanup(native.doCleanups)
        native.select("modbus")
        self.root = native.export
        self.sid = native.target["identity"]
        self.parts = [
            s
            for f in native.ledger.rglob("sessions.ndjson")
            for s in map(json.loads, f.read_bytes().splitlines())
            if s["identity"] == self.sid
        ]
        self.sources = {}
        for n in ("1", "2"):
            name = f"{n}.pcap"
            shutil.copyfile(native.inputs / name, self.root / name)
            self.sources[n] = name
        self.rows = [
            {
                "id": "a",
                "source.ip": "192.0.2.1",
                "source.port": 41000,
                "destination.ip": "192.0.2.2",
                "destination.port": 502,
                "ipProtocol": 6,
                "firstPacket": 1700000000000,
                "lastPacket": 1700000000018,
                "modbus.unit": 1,
                "dnp3.src": 7,
            }
        ]
        self.q = dict(
            arkime="saved.json",
            segments="segments.ndjson",
            capture_point="local",
            native_fields={self.sid: {"modbus.unit": 1, "dnp3.src": 8}},
            parameters=dict(
                expression="",
                fields=list(self.rows[0]),
                bounding="last",
                strictly=False,
                length=100,
                startTime=1700000000,
                stopTime=1700000100,
            ),
        )
        self.spec = dict(
            api_version="7",
            settings=dict(
                tcpTimeout=480,
                udpTimeout=60,
                tcpSaveTimeout=480,
                maxPackets=10000,
                freeSpaceG="5%",
                s3ExpireDays=None,
                metadataOnly=False,
                rules=[],
            ),
            queries=[self.q],
        )
        self.packets = native.records
        self.sample = dict(
            export="session.pcapng",
            manifest="manifest.json",
            sources=self.sources,
            pcap="arkime.pcapng",
        )
        self.raw = native.pcap.read_bytes()

    def report(self):
        (self.root / "spec.json").write_text(json.dumps(self.spec))
        (self.root / "segments.ndjson").write_text(
            "".join(json.dumps(s) + "\n" for s in self.parts)
        )
        (self.root / "saved.json").write_text(json.dumps(dict(data=self.rows)))
        return compare(self.root / "spec.json")

    def sessions(self):
        return self.report()["queries"][0]["sessions"]

    def packets_result(self, data):
        (self.root / "arkime.pcapng").write_bytes(data)
        self.q["samples"] = {self.sid: self.sample}
        return self.sessions()[0]["packets"]

    def test_merged_root_requires_disjoint_unique_starts(self):
        self.rows.append(
            dict(
                self.rows[0],
                id="b",
                rootId="a",
                firstPacket=1700000000020,
                lastPacket=1700000000040,
            )
        )
        self.parts.append(
            dict(
                self.parts[0],
                identity="e" * 64,
                first_timestamp_ns="1700000000020000000",
                last_timestamp_ns="1700000000040000000",
            )
        )
        self.assertEqual(self.sessions()[0]["status"], "merged")
        self.parts[0]["last_timestamp_ns"] = "1700000000020000001"
        self.assertEqual(self.sessions()[0]["status"], "unresolved")

    def test_export_cannot_omit_a_session_member(self):
        self.parts.pop()
        self.assertEqual(self.packets_result(self.raw)["status"], "failed_provenance")

    def test_rotation_exact_manifest_and_schema(self):
        self.assertEqual(self.packets_result(self.raw)["status"], "matched")
        row = self.sessions()[0]
        self.assertEqual(row["members"], [1, 2])
        self.assertEqual([f["status"] for f in row["fields"]], ["different", "matched"])
        schema = Path("docs/schemas/arkime-comparison.v1.schema.json")
        self.assertEqual(Validator(json.loads(schema.read_bytes())).errors(self.report()), [])
        sample = Path(__file__).parent / "fixtures/schema_samples/arkime-comparison.v1.json"
        self.assertEqual(json.loads(sample.read_bytes()), self.report())

    def test_exact_origin_and_export_required(self):
        path = self.root / "manifest.json"
        doc = json.loads(path.read_bytes())
        doc["packets"][0]["origin"]["record_sha256"] = "0" * 64
        path.write_text(json.dumps(doc))
        self.assertEqual(self.packets_result(self.raw)["status"], "failed_provenance")
        path.unlink()
        self.assertEqual(self.packets_result(self.raw)["status"], "failed_provenance")

    def test_multiplicity_one_different_and_coarser_time(self):
        diff = self.packets_result(self.raw + self.packets[-1].raw)
        self.assertEqual(diff["status"], "different")
        self.assertEqual([(x["native"], x["arkime"]) for x in diff["differences"]], [(1, 2)])
        changed = bytearray(self.raw)
        changed[self.packets[0].packet.data_offset] ^= 1
        self.assertEqual(self.packets_result(changed)["differences"][0]["native_first"]["frame"], 1)
        coarse = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for r in self.packets:
            p = r.packet
            s, us = divmod(int(p.row()["timestamp_ns"]) // 1000, 10**6)
            coarse.extend(struct.pack("<IIII", s, us, len(p.data), p.original_length) + p.data)
        report = self.packets_result(coarse)
        self.assertEqual(report["status"], "matched_after_normalization")
        self.assertNotEqual(report["native_clock"][-1], report["arkime_clock"][-1])

    def test_split_expired_csv_only_and_range_semantics(self):
        self.q["samples"] = {self.sid: dict(unavailable="expired")}
        self.rows.append(dict(self.rows[0], id="b", rootId="a", firstPacket=1700000000001))
        result = self.sessions()[0]
        self.assertEqual(result["status"], "split")
        self.assertEqual(result["packets"]["reason"], "expired")
        del self.q["samples"]
        self.rows.pop()
        with (self.root / "data.csv").open("w") as f:
            writer = csv.DictWriter(f, fieldnames=list(self.rows[0]))
            writer.writeheader()
            writer.writerows(self.rows)
        self.q["arkime"] = "data.csv"
        self.assertEqual(self.sessions()[0]["status"], "matched")
        self.q["arkime"] = "saved.json"
        self.rows[0]["source.port"] = 41001
        self.assertEqual([x["status"] for x in self.sessions()], ["only_in_arkime", "only_here"])
        self.parts[0]["last_timestamp_ns"] = "1700000100000000000"
        self.assertEqual(self.sessions()[1]["status"], "range_semantics")
        self.q["parameters"]["bounding"] = "first"
        self.assertEqual(self.sessions()[1]["status"], "only_here")

    def test_missing_scope_and_first_time_collision_do_not_choose_a_candidate(self):
        orig = self.parts[0]
        self.parts.append(dict(orig, identity="a" * 64, scope=dict(orig["scope"], vlans=[10])))
        self.assertEqual(self.sessions()[0]["candidates"], sorted([self.sid, "a" * 64]))
        self.rows[0]["vlan"] = []
        self.parts.append(dict(orig, identity="b" * 64, first_timestamp_ns="1700000000000000009"))
        row = self.sessions()[0]
        self.assertEqual(row["candidates"], sorted([self.sid, "b" * 64]))
        self.assertEqual(row["status"], "unresolved")
