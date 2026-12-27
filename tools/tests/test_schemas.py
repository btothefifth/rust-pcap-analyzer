"""The standard-library schema validator (`tools.schemas`) and the strictness of
the schemas in docs/schemas/ on real outputs: checked-in golden cases validate,
and each encoding rule broken in a copy of one is rejected."""

from __future__ import annotations

import copy
import json
import re
import unittest

from tools.desktop.investigation.common import LATER, START
from tools.schemas import SchemaError, ValidationError, Validator, check_schema, validate
from tools.tests import ROOT

SCHEMAS = ROOT / "docs" / "schemas"
GOLDEN = ROOT / "golden"


def errors(instance, schema) -> list[str]:
    return Validator(schema).errors(instance)


class Keywords(unittest.TestCase):
    def test_type_distinguishes_booleans_integers_and_numbers(self):
        self.assertEqual(errors(1, {"type": "integer"}), [])
        self.assertTrue(errors(True, {"type": "integer"}))
        self.assertTrue(errors(1.5, {"type": "integer"}))
        self.assertEqual(errors(1, {"type": "number"}), [])
        self.assertEqual(errors(None, {"type": ["null", "string"]}), [])
        self.assertTrue(errors([], {"type": ["null", "string"]}))

    def test_const_and_enum_use_json_equality(self):
        self.assertTrue(errors(1, {"const": True}))
        self.assertTrue(errors(False, {"enum": [0, None]}))
        self.assertEqual(errors(1.0, {"const": 1}), [])
        self.assertEqual(errors({"a": [1]}, {"enum": [{"a": [1]}]}), [])

    def test_string_and_number_bounds(self):
        schema = {"type": "string", "pattern": "^-?[0-9]+$", "minLength": 1, "maxLength": 3}
        self.assertEqual(errors("-12", schema), [])
        self.assertTrue(errors("12a", schema))
        self.assertTrue(errors("1234", schema))
        self.assertTrue(errors("", schema))
        # pattern is searched, as JSON Schema specifies; anchors are the schema's.
        self.assertEqual(errors("x1", {"pattern": "[0-9]"}), [])
        self.assertEqual(errors(5, {"minimum": 5, "maximum": 5}), [])
        self.assertTrue(errors(6, {"maximum": 5}))
        self.assertTrue(errors(4, {"minimum": 5}))

    def test_objects(self):
        schema = {
            "type": "object",
            "required": ["a"],
            "properties": {"a": {"type": "string"}},
            "patternProperties": {"^x_": {"type": "integer"}},
            "additionalProperties": False,
        }
        self.assertEqual(errors({"a": "1", "x_n": 2}, schema), [])
        self.assertTrue(errors({}, schema))
        self.assertTrue(errors({"a": "1", "b": 2}, schema))
        self.assertTrue(errors({"a": "1", "x_n": "2"}, schema))
        open_schema = {"additionalProperties": {"type": "integer"}}
        self.assertEqual(errors({"k": 1}, open_schema), [])
        self.assertTrue(errors({"k": "1"}, open_schema))

    def test_arrays(self):
        schema = {
            "type": "array",
            "items": {"type": "integer"},
            "minItems": 1,
            "maxItems": 3,
            "uniqueItems": True,
            "contains": {"const": 2},
            "minContains": 1,
        }
        self.assertEqual(errors([1, 2], schema), [])
        self.assertTrue(errors([], schema))
        self.assertTrue(errors([1, 2, 3, 4], schema))
        self.assertTrue(errors([2, 2], schema))
        self.assertTrue(errors([1, 3], schema))
        self.assertTrue(errors([1, "2"], schema))

    def test_combinators_and_conditionals(self):
        one = {"oneOf": [{"type": "integer"}, {"minimum": 0}]}
        self.assertEqual(errors(-1, one), [])
        self.assertTrue(errors(1, one))
        self.assertTrue(errors(None, {"anyOf": [{"type": "integer"}, {"type": "string"}]}))
        self.assertTrue(errors(1, {"allOf": [{"type": "integer"}, {"minimum": 2}]}))
        conditional = {
            "if": {"properties": {"k": {"const": "a"}}},
            "then": {"required": ["a"]},
            "else": {"required": ["b"]},
        }
        self.assertEqual(errors({"k": "a", "a": 1}, conditional), [])
        self.assertTrue(errors({"k": "a", "b": 1}, conditional))
        self.assertEqual(errors({"k": "z", "b": 1}, conditional), [])
        self.assertTrue(errors({"k": "z"}, conditional))
        self.assertTrue(errors(1, False))
        self.assertEqual(errors(1, True), [])

    def test_references_are_local(self):
        schema = {
            "$defs": {"n": {"type": "integer"}},
            "type": "object",
            "properties": {"n": {"$ref": "#/$defs/n"}, "child": {"$ref": "#"}},
        }
        self.assertEqual(errors({"n": 1, "child": {"n": 2}}, schema), [])
        self.assertTrue(errors({"child": {"n": "2"}}, schema))
        with self.assertRaises(SchemaError):
            Validator({"$ref": "other.json#/x"})
        with self.assertRaises(SchemaError):
            Validator({"$ref": "#/$defs/missing"}).errors(1)

    def test_keywords_outside_the_subset_are_refused(self):
        for schema in (
            {"format": "date-time"},
            {"not": {}},
            {"properties": {"a": {"unevaluatedProperties": False}}},
            {"type": "integral"},
            {"anyOf": []},
        ):
            with self.subTest(schema=schema), self.assertRaises(SchemaError):
                check_schema(schema)

    def test_validate_raises_with_the_errors(self):
        validate(1, {"type": "integer"})
        with self.assertRaisesRegex(ValidationError, "string is not integer"):
            validate("1", {"type": "integer"})


def golden_stdout(path: str) -> str:
    case = json.loads((GOLDEN / path).read_text())
    assert isinstance(case["stdout"], str), path
    return case["stdout"]


def schema(name: str) -> Validator:
    return Validator(json.loads((SCHEMAS / name).read_text()))


class SchemaFiles(unittest.TestCase):
    def test_every_file_is_in_the_subset_and_names_itself(self):
        files = sorted(SCHEMAS.glob("*.schema.json"))
        self.assertTrue(files)
        for path in files:
            with self.subTest(file=path.name):
                document = json.loads(path.read_text())
                check_schema(document)
                self.assertIn("$id", document)

    def test_every_document_takes_the_start_that_the_planner_names(self):
        keys = "1:1:3", "d1:2:3", "c0:1:45:0:9", "s0:1:45:0:9", "o0:1:45:0:9", "u0:1"
        self.assertTrue(START.fullmatch(",".join(("iec104", "1,2", *keys))))
        texts = (path.read_text() for path in SCHEMAS.glob("*.schema.json"))
        found = {p for text in texts for p in re.findall(r'"(\^\(\(dnp3\|iec104\).*?)"', text)}
        self.assertEqual(found, {f"^{START.pattern}$"})

    def test_every_document_takes_what_the_planner_says_of_later_packets(self):
        for text in "none", "7,?8", "closed", "reset", "closed,7,?8":
            self.assertTrue(LATER.fullmatch(text), text)
        for text in "", "closed,", "none,7", "closed,reset", "reset_after_loss":
            self.assertFalse(LATER.fullmatch(text), text)
        texts = (path.read_text() for path in SCHEMAS.glob("*.schema.json"))
        found = {json.loads(p) for text in texts for p in re.findall(r'"\^\(none\|.*?"', text)}
        self.assertEqual(found, {f"^({LATER.pattern})$"})

    def test_rejected_copies(self):
        """Each case: a checked-in golden output that validates, and copies that break
        one encoding rule each, which must not."""
        analysis = schema("analysis.v2.schema.json")
        report = json.loads(golden_stdout("snapshot/analyze/tests__fixtures__modbus_tcp-pcap.json"))
        self.assertEqual(analysis.errors(report), [])

        def broken(edit):
            value = copy.deepcopy(report)
            edit(value)
            return analysis.errors(value)

        # A 64-bit value as a number, a 16-bit value as a string, an extra member
        # of a closed object, an error with free text, an unknown status.
        self.assertTrue(broken(lambda v: v["packets"][0]["metadata"].update(frame=1)))
        self.assertTrue(broken(lambda v: v["packets"][0]["id"].update(record_offset=24)))
        self.assertTrue(broken(lambda v: v["packets"][0]["source"].update(port="502")))
        self.assertTrue(broken(lambda v: v["config"]["limits"].update(extra="1")))
        self.assertTrue(broken(lambda v: v.update(correlation_error={"code": "io"})))
        self.assertTrue(
            broken(
                lambda v: v.update(correlation_error={"code": "io", "field": "x", "detail": "y"})
            )
        )
        self.assertTrue(broken(lambda v: v["transaction_candidates"][0].update(status="paired")))

        event = schema("event.v2.schema.json")
        line_schema = event.root["$defs"]["line"]
        lines = [
            json.loads(line)
            for line in golden_stdout(
                "stream/analyze/tests__fixtures__modbus_tcp-pcap.json"
            ).splitlines()
        ]
        for line in lines:
            self.assertEqual(list(event.iter_errors(line, line_schema, "$")), [])
        packet = next(line for line in lines if line["event"]["kind"] == "packet.observed")

        def broken_event(edit):
            value = copy.deepcopy(packet)
            edit(value)
            return list(event.iter_errors(value, line_schema, "$"))

        self.assertEqual(broken_event(lambda v: v["event"]["data"].update(product_note=1)), [])
        self.assertTrue(broken_event(lambda v: v["event"]["data"].update(frame=1)))
        self.assertTrue(broken_event(lambda v: v["event"]["data"].update(captured_length="60")))
        self.assertTrue(broken_event(lambda v: v["event"]["data"].update(note=1)))
        self.assertTrue(broken_event(lambda v: v["event"]["data"]["timestamp"].update(unix_ns=0)))
        self.assertTrue(broken_event(lambda v: v["event"].update(sequence=1)))
        self.assertTrue(broken_event(lambda v: v["event"].update(kind="packet.seen")))
        self.assertTrue(broken_event(lambda v: v.update(event_sha256="00")))

        # Open protocol data still holds the integer rule: no integer wider than 32 bits.
        message = next(line for line in lines if line["event"]["kind"] == "protocol.message")
        wide = copy.deepcopy(message)
        wide["event"]["data"]["wide"] = 1 << 40
        self.assertTrue(list(event.iter_errors(wide, line_schema, "$")))

        packet_schema = schema("packet.v2.schema.json")
        value = json.loads(
            golden_stdout("snapshot/packet/tests__fixtures__ethernet_udp_le_us-pcap.json")
        )
        self.assertEqual(packet_schema.errors(value), [])
        value["length"] = 50
        self.assertTrue(packet_schema.errors(value))

    def test_v2_documents_written_before_iec104_still_validate(self):
        """IEC 104 joined analysis.v2 and event.v2 after documents were written
        under those ids, so its port list is optional; older members stay required."""
        analysis = schema("analysis.v2.schema.json")
        report = json.loads(golden_stdout("snapshot/analyze/tests__fixtures__modbus_tcp-pcap.json"))
        del report["config"]["iec104_ports"]
        self.assertEqual(analysis.errors(report), [])
        del report["config"]["modbus_ports"]
        self.assertTrue(analysis.errors(report))

        event = schema("event.v2.schema.json")
        line_schema = event.root["$defs"]["line"]
        start = next(
            line
            for line in map(
                json.loads,
                golden_stdout("stream/analyze/tests__fixtures__modbus_tcp-pcap.json").splitlines(),
            )
            if line["event"]["kind"] == "capture.start"
        )
        config = start["event"]["data"]["config"]
        del config["iec104_ports"]
        self.assertEqual(list(event.iter_errors(start, line_schema, "$")), [])
        del config["modbus_ports"]
        self.assertTrue(list(event.iter_errors(start, line_schema, "$")))


class GateOutputs(unittest.TestCase):
    def test_a_malformed_ndjson_line_is_reported_not_skipped(self):
        from scripts.check_schemas import documents

        self.assertEqual(documents('{"a":1}'), ([{"a": 1}], None))
        self.assertEqual(documents('{"a":1}\n{"b":2}\n'), ([{"a": 1}, {"b": 2}], None))
        # Text that is not JSON at all is not an output to validate.
        self.assertEqual(documents("usage: pcap-depth ...\n"), ([], None))
        # One broken line among NDJSON lines is a failure with its line number.
        self.assertEqual(documents('{"a":1}\nBROKEN JSON\n{"b":2}'), ([{"a": 1}, {"b": 2}], 2))

    def test_nested_ids_split_conditionals_per_id_and_keep_shared_siblings(self):
        from scripts.check_schemas import nested_ids

        a, b = "pcap-evidence.t.doc.v1", "pcap-evidence.t.doc.v2"
        shared, only_a, only_b = (f"pcap-evidence.t.{name}.v1" for name in "sxy")

        def pinned(name):
            return {"properties": {"inner": {"properties": {"schema": {"const": name}}}}}

        schema = {
            "properties": {"schema": {"enum": [a, b]}},
            "allOf": [
                True,
                {
                    "if": {"properties": {"schema": {"const": a}}},
                    "then": pinned(only_a),
                    "else": pinned(only_b),
                    **pinned(shared),
                },
                {"if": True, "then": True},
            ],
        }
        self.assertEqual(
            nested_ids({"doc.schema.json": schema}),
            {a: [shared, only_a], b: [shared, only_b]},
        )
        # Boolean root alternatives are read, not dereferenced.
        self.assertEqual(nested_ids({"doc.schema.json": {"oneOf": [True, pinned(shared)]}}), {})


if __name__ == "__main__":
    unittest.main()
