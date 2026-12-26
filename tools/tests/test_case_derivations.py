"""Independent digest checks against small native transaction bundles."""

import copy
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import derivations
from tools.desktop.investigation.common import Problem
from tools.tests import ROOT
from tools.tests.native import require_binary

MODEL = ROOT / "crates/bundle/tests/fixtures/fc23-map.json"
SNAPSHOT = "1f" * 32


class CaseDerivations(unittest.TestCase):
    def build(self, name="modbus_fc23_split", *, model=None, omit=False):
        # The native binary only prepares test inputs. Verification never invokes it.
        path = ROOT / f"fixtures/semantics/{name}.pcap"
        binary = require_binary(self, "pcap-bundle.exe" if os.name == "nt" else "pcap-bundle")
        args = [binary, "build", path, "--snapshot", SNAPSHOT]
        self.options = {}
        if omit:
            args.append("--omit-payload")
        if model:
            args.extend(["--register-map", model, "--capture-point", "test lab"])
            self.options = dict(
                map_sha256=hashlib.sha256(model.read_bytes()).hexdigest(),
                register_map=json.loads(model.read_bytes()),
                capture_point="test lab",
            )
        document = subprocess.check_output(args, timeout=8)
        (self.bundle,) = json.loads(document)["bundles"]
        self.records = {}
        data = path.read_bytes()
        for ref in self.bundle["references"]:
            if ref["type"] == "span":
                offset = int(ref["record_offset"])
                self.records[ref["member"], ref["frame"]] = data[
                    offset : offset + ref["record_length"]
                ]
        with patch("subprocess.Popen", side_effect=AssertionError):
            for records in (self.records, {}, dict(list(self.records.items())[:1])):
                derivations.verify(self.bundle, records, **self.options)

    def rejected(self, field=None):
        with self.assertRaises(Problem) as result:
            derivations.verify(self.bundle, self.records, **self.options)
        error = result.exception
        self.assertEqual(error.code, "derived_mismatch")
        self.assertEqual(error.artifact, "bundle.json")
        self.assertEqual(error.action, "check_package")
        self.assertEqual(error.details["layer"], "derived")
        if field is not None:
            self.assertEqual(error.details["field"], field)

    def tamper(self, row, key, value, field=None):
        with self.subTest(key=key), patch.dict(row, {key: value}):
            self.rejected(field)

    def test_standalone_span_matches_native_and_refuses_invalid_ranges(self):
        self.build()
        source = next(row for row in self.bundle["references"] if row["type"] == "span")
        span = source.copy()
        expected = span.pop("sha256")
        self.assertEqual(derivations.span_digest(span), expected)
        self.assertNotEqual(derivations.span_digest(dict(source, member=2)), expected)
        for bad in (
            dict(span, data_offset=-1),
            dict(span, frame="0"),
            dict(span, length=span["record_length"]),
            dict(span, type="derived"),
        ):
            with self.assertRaisesRegex(Problem, "derived_mismatch"):
                derivations.span_digest(bad)

    def test_split_read_register_and_pairing(self):
        self.build()
        fields = self.bundle["fields"]
        start = next(row for row in fields if row["name"] == "read_start_zero_based")
        word = next(row for row in fields if row["address"] == 43981)
        self.assertEqual(word["value"], 0x1234)
        self.assertEqual(len(start["witnesses"]), 2)
        self.assertEqual(len(word["witnesses"]), 2)
        self.tamper(start, "value", 0xABCC, "field_output")
        self.tamper(word, "value", 0x1235, "field_output")
        self.tamper(word, "witnesses", list(reversed(word["witnesses"])), "field_inputs")
        self.tamper(word, "address", 43982, "address")
        self.tamper(word, "address_reference", word["reference"], "address_inputs")
        self.tamper(self.bundle["pairing"], "status", "unpaired", "pairing_output")
        self.tamper(self.bundle["pairing"], "boundaries", ["chain_gap"], "boundary")
        self.tamper(self.bundle, "snapshot_sha256", "00" * 32, "bundle_sha256")
        self.tamper(self.bundle, "fields", fields[:-1], "unused_reference")

    def test_identity_of_span_derived_parameters_and_original_bytes(self):
        self.build()
        refs = self.bundle["references"]
        span = next(row for row in refs if row["type"] == "span")
        derived = next(row for row in refs if row.get("kind") == "field")
        self.tamper(span, "source_sha256", "af" * 32, "reference_sha256")
        self.tamper(derived, "parameters", derived["parameters"][::-1], "parameter_order")
        self.tamper(derived, "output_sha256", "00" * 32, "reference_sha256")
        self.tamper(derived, "version", "other", "reference_sha256")
        self.tamper(self.bundle, "references", refs + [span], "reference")
        key = span["member"], span["frame"]
        data = bytearray(self.records[key])
        data[span["data_offset"] + span["packet_offset"]] ^= 1
        self.records[key] = bytes(data)
        self.rejected("bytes_sha256")
        del self.records[key]
        derivations.verify(self.bundle, self.records)

    def test_packet_hex_against_original_including_header_offset(self):
        self.build()
        packet = self.bundle["packets"][0]
        raw = bytearray.fromhex(packet["hex"])
        raw[0] ^= 1
        self.tamper(packet, "hex", raw.hex(), "packet_hex")

    def test_interpretation_and_map_version_have_distinct_digests(self):
        self.build(model=MODEL)
        row = next(row for row in self.bundle["interpretations"] if row["name"] == "pump_speed")
        self.assertNotEqual(self.options["map_sha256"], row["map_sha256"])
        self.assertEqual(row["value"], "4660")
        self.tamper(row, "value", "4661", "interpretation_output")
        self.tamper(row, "raw_bits", "1235", "interpretation_output")
        self.tamper(row, "unit", "Hz", "unit")
        self.tamper(row, "response_version", "99", "response_version")
        self.tamper(row, "matched_scope", "null")
        self.tamper(row, "map_sha256", "00" * 32, "model")
        self.tamper(self.options, "map_sha256", "00" * 32, "map_file")
        self.tamper(self.options, "capture_point", "unknown", "bundle_sha256")
        changed = copy.deepcopy(self.options["register_map"])
        changed["maps"][0]["holding"][0]["scale_denominator"] = "100"
        self.tamper(self.options, "register_map", changed)
        # The model is only referenced. The interpretation output still has a digest.
        del self.options["register_map"]
        derivations.verify(self.bundle, {}, **self.options)
        self.tamper(row, "value", "4661", "interpretation_output")

    def test_nondefault_word_order_swap_scaling_and_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "map.json"
            doc = json.loads(MODEL.read_bytes())
            model = doc["maps"][0]
            model["scope"].update(capture_point="test lab", vlans=[], tunnel_path=[])
            model["scope"]["interface"] = dict(section=0, interface=0, link_interface=None)
            first, _, write = model["holding"]
            model["holding"] = [first, write]
            write.update(
                type="i16",
                scale_numerator="3",
                scale_denominator="5",
                offset_numerator="1",
                offset_denominator="3",
            )
            first.update(word_order=["1", "0"], swap_bytes_in_word=True)
            for kind in ("u32", "ieee754_binary32"):
                first.update(type=kind)
                path.write_text(json.dumps(doc), encoding="utf-8")
                self.build(model=path, omit=True)
                rows = self.bundle["interpretations"]
                self.assertEqual(rows[-1]["raw_bits"], "78563412")
                self.assertEqual(rows[0]["raw_decimal"], str(0x9ABC - 65536))

    def test_dnp3_booleans_conflicts_and_sequence_gap(self):
        self.build("dnp3_iin_split", omit=True)
        row = next(f for f in self.bundle["fields"] if f["value"] is True)
        self.tamper(row, "value", False, "field_output")
        self.tamper(row, "value", 1, "boolean")
        self.tamper(self.bundle, "payload_bytes_omitted", False, "payload_bytes_omitted")
        for suffix in ("conflict", "gap"):
            self.build("dnp3_split_" + suffix, omit=True)
            row = next(r for r in self.bundle["undecoded"] if r["reason"] != "no_framed_message")
            self.tamper(row, "reason", "no_framed_message", "reason")
            self.tamper(row, "ranges", [-1], "ranges")
            self.tamper(self.bundle, "undecoded", [])

    def test_typed_output_encodings(self):
        encode = derivations._field_value
        self.assertEqual(encode("signed", "-2"), b"\xfe" + b"\xff" * 7)
        self.assertEqual(encode("unsigned", str(2**64 - 1)), b"\xff" * 8)
        self.assertEqual(encode("wire_milliseconds_48", "256"), b"\x00\x01" + bytes(6))
        self.assertEqual(encode("relative_milliseconds_16_unresolved", 257), b"\x01\x01")
        self.assertEqual(encode("ieee754_binary32_bits", "7fc10002"), bytes.fromhex("0200c17f"))
        self.assertEqual(encode("ieee754_binary64_bits", "8000000000000000"), bytes(7) + b"\x80")
        self.assertEqual(
            encode("octets_sha256", dict(length="1", sha256="ab" * 32)),
            b"\x01" + bytes(7) + b"\xab" * 32,
        )
