"""Inventory changes and false category claims must fail even after re-sealing."""

import unittest
from copy import deepcopy

from tools.desktop.investigation import closure
from tools.desktop.investigation.common import Problem, digest


def origin(member, frame):
    return dict(
        member=member,
        frame=str(frame),
        object=dict(store="local", key="rotated", version=str(member)),
        source_sha256=digest(member),
        record_offset=str(100 * frame),
        record_sha256=digest([member, frame]),
        data_offset=28,
    )


def packet(member, frame):
    return dict(
        origin=origin(member, frame),
        export_interface=0,
        logical_section=0,
        logical_interface=7,
        scope_sha256=digest("scope"),
    )


def span(name, member, frame):
    return dict(type="span", sha256=digest(name), **origin(member, frame))


def recipe(name, kind, *inputs, **params):
    return dict(
        type="derived",
        kind=kind,
        sha256=digest(name),
        inputs=[digest(i) for i in inputs],
        parameters=[dict(name=k, value=v) for k, v in params.items()],
    )


def field(name, role, value, **extra):
    return dict(name=name, role=role, value=value, reference=digest(name), **extra)


class CaseClosure(unittest.TestCase):
    def setUp(self):
        self.bundle = dict(
            protocol="modbus",
            flow="1",
            payload_bytes_omitted=True,
            packets=[dict(member=1, frame="2", hex=None), dict(member=2, frame="1", hex=None)],
            fields=[
                field("transaction_id", "request", 42),
                field("read_start_zero_based", "request", 8),
                field(
                    "register_u16", "response", 44, address=8, address_reference=digest("address")
                ),
            ],
            pairing=dict(
                status="paired",
                reason="matching_identifiers_not_causality",
                reference=digest("pair"),
            ),
            references=[
                span("request", 1, 2),
                span("response", 2, 1),
                recipe("transaction_id", "field", "request", direction="0"),
                recipe("read_start_zero_based", "field", "request"),
                recipe("register_u16", "field", "response"),
                recipe("pair", "pairing", "request", "response", generation="1"),
                recipe("address", "address", "read_start_zero_based", "pair"),
            ],
            observations=[],
            interpretations=[],
        )
        self.export = dict(
            sha256=digest("export"),
            packets=[packet(1, 1), packet(1, 2), packet(2, 1)],
            coverage="selected",
            pins=dict(
                receipts=[
                    dict(
                        member=m,
                        source_sha256=digest(m),
                        receipt_sha256=digest(["receipt", m]),
                        artifacts=[dict(name="range-index.bin", sha256=digest(["index", m]))],
                    )
                    for m in (1, 2)
                ]
            ),
            boundaries=[dict(reason="member_boundary", kind="informational")],
        )
        self.snapshot = dict(
            analysis=dict(
                executables={"pcap-bundle": digest("engine")}, profile_sha256=digest("profile")
            )
        )
        self.inventory = dict(
            mode="self_contained", records={(1, 1), (1, 2), (2, 1)}, indexes={1, 2}
        )

    def finding(self, **changes):
        return closure.build(self.bundle, self.export, self.snapshot, **(self.inventory | changes))

    def verify(self, finding, **changes):
        return closure.verify(
            finding, self.bundle, self.export, self.snapshot, **(self.inventory | changes)
        )

    def refused(self, finding, *categories, **changes):
        with self.assertRaises(Problem) as caught:
            self.verify(finding, **changes)
        self.assertEqual(caught.exception.code, "closure_claim_unsupported")
        self.assertEqual(caught.exception.details["categories"], sorted(categories))

    def test_complete_finding_needs_session_beyond_citations(self):
        finding = self.finding()
        self.assertEqual(finding["closure"], "reproducible_offline")
        deps = finding["dependencies"]
        self.assertEqual(
            set(deps),
            {"cited_records", "session_records", "scope_map", "pairing", "coverage", "analysis"},
        )
        self.assertEqual(deps["pairing"]["read_mapping"][0]["address"], 8)
        self.assertEqual(deps["pairing"]["correlation_key"]["components"][0]["value"], 42)
        self.assertEqual(deps["pairing"]["verdict"]["status"], "paired")
        self.assertEqual(deps["coverage"]["boundaries"][0]["kind"], "informational")
        self.assertEqual(self.verify(finding), finding)
        self.refused(finding, "session_records", records={(1, 2), (2, 1)})

    def test_response_loss_names_every_affected_dependency(self):
        partial = dict(records={(1, 1), (1, 2)})
        self.refused(self.finding(), "session_records", "pairing", "cited_records", **partial)
        request = self.finding(citations=[digest("request")])
        self.refused(request, "session_records", "pairing", **partial)
        # Removing the packet mapping from the export itself also changes scope_map.
        del self.export["packets"][-1]
        self.refused(request, "session_records", "pairing", "scope_map", **partial)

    def test_missing_index_limits_binding_even_with_all_records(self):
        external = self.finding(indexes={1})
        self.assertEqual(external["dependencies"]["cited_records"]["status"], "referenced")
        self.assertEqual(external["closure"], "reproducible_with_sources")
        self.assertEqual(self.verify(external, indexes={1}), external)
        external["closure"] = "reproducible_offline"
        self.refused(external, "cited_records", indexes={1})

    def test_references_only_lists_every_external_category(self):
        inventory = dict(mode="references_only", records=(), indexes=())
        external = self.finding(**inventory)
        self.assertEqual(external["closure"], "reproducible_with_sources")
        self.assertEqual(self.verify(external, **inventory), external)
        external["closure"] = "reproducible_offline"
        self.refused(external, "cited_records", "session_records", "pairing", **inventory)

    def test_explicit_slice_verifies_only_cited_records(self):
        citations = [digest("transaction_id")]
        self.assertEqual(closure.cited_records(self.bundle, citations), {(1, "2")})
        inventory = dict(mode="selected_records", records={(1, 2)}, indexes={1})
        finding = self.finding(citations=citations, **inventory)
        self.assertEqual(finding["closure"], "selected_records")
        for name, row in finding["dependencies"].items():
            self.assertEqual(row["status"], "included" if name == "cited_records" else "absent")
        self.assertEqual(self.verify(finding, **inventory), finding)
        self.refused(finding, "cited_records", **(inventory | dict(records=set())))
        finding["closure"] = "reproducible_with_sources"
        self.refused(
            finding, "session_records", "scope_map", "pairing", "coverage", "analysis", **inventory
        )

    def test_each_span_requires_original_object_and_record(self):
        finding = self.finding()
        for key in ("object", "record_offset", "record_sha256", "source_sha256", "data_offset"):
            with self.subTest(key=key):
                ref = self.bundle["references"][0]
                original = ref[key]
                ref[key] = digest("changed")
                self.refused(finding, "cited_records")
                ref[key] = original

    def test_category_metadata_checked_even_when_status_unchanged(self):
        finding = self.finding()
        for category in finding["dependencies"]:
            with self.subTest(category=category):
                changed = deepcopy(finding)
                changed["dependencies"][category] = {"status": "included"}
                self.refused(changed, category)
        self.export["packets"][0]["logical_interface"] = 8
        self.export["boundaries"][0]["kind"] = "pairing-limiting"
        self.snapshot["analysis"]["executables"]["pcap-bundle"] = digest("replacement")
        self.refused(finding, "scope_map", "coverage", "analysis")

    def test_duplicate_and_conflicting_observations_need_both_witnesses(self):
        self.bundle["references"].append(span("duplicate", 1, 1))
        for status in ("observed", "conflicting"):
            with self.subTest(status=status):
                self.bundle["observations"] = [
                    dict(status=status, witnesses=[digest("request"), digest("duplicate")])
                ]
                finding = self.finding()
                self.assertEqual(finding["dependencies"]["conflict"]["ranges"][0]["status"], status)
                self.refused(finding, "conflict", "session_records", records={(1, 2), (2, 1)})

    def test_map_uses_file_digest_and_selection_basis(self):
        mapped = recipe(
            "mapped", "interpretation", "register_u16", "address", map_file=digest("map-file")
        )
        mapped["model"] = dict(
            id="model",
            version="v2",
            sha256=digest("selected-version"),
            time_rule="first_request_packet:10",
        )
        self.bundle["references"].append(mapped)
        self.bundle["interpretations"] = [
            dict(
                reference=mapped["sha256"],
                matched_scope="point",
                request_unix_ns="10",
                response_unix_ns="20",
                response_version="v2",
            )
        ]
        finding = self.finding(maps={digest("map-file")})
        row = finding["dependencies"]["map"]["selections"][0]
        self.assertEqual(row["model"], mapped["model"])
        self.assertEqual(row["request_unix_ns"], "10")
        self.refused(finding, "map", maps={digest("selected-version")})

    def test_only_used_extensions_must_be_complete(self):
        extensions = {
            "annotations": [digest("revision")],
            "correlation": [digest("correlation"), digest("clock-model"), digest("profile")],
            "baseline": [digest("frozen-run"), digest("rules")],
        }
        members = {item for values in extensions.values() for item in values}
        finding = self.finding(extensions=extensions, members=members)
        self.assertEqual(self.verify(finding, members=members), finding)
        for category, items in extensions.items():
            for key in items:
                with self.subTest(category=category, key=key):
                    self.refused(finding, category, members=members - {key})
        del finding["dependencies"]["annotations"]
        self.refused(finding, "annotations", members=members)

    def test_payload_omission_flag_and_hex_agree(self):
        for mode in ("references_only", "selected_records"):
            with self.subTest(mode=mode):
                inventory = dict(
                    mode=mode, records=() if mode == "references_only" else {(1, 2), (2, 1)}
                )
                finding = self.finding(**inventory)
                self.bundle["packets"][0]["hex"] = "000000"
                self.refused(finding, "cited_records", **inventory)
                self.bundle["packets"][0]["hex"] = None
                self.bundle["payload_bytes_omitted"] = False
                self.refused(finding, "cited_records", **inventory)
                self.bundle["payload_bytes_omitted"] = True

    def test_read_mapping_requires_request_address_and_pair(self):
        finding = self.finding()
        recipe = self.bundle["references"][-1]
        recipe["inputs"] = [digest("pair"), digest("transaction_id")]
        self.refused(finding, "pairing")

    def test_direct_write_address_needs_no_pairing(self):
        self.bundle["fields"] = [
            field("function", "request", 6),
            field("starting_address_zero_based", "request", 9),
        ]
        self.bundle["references"] = [
            span("request", 1, 2),
            recipe("function", "field", "request", direction="0"),
            recipe("starting_address_zero_based", "field", "request"),
            recipe("pair", "pairing", "request", generation="1"),
        ]
        self.bundle["pairing"]["status"] = "unpaired"
        finding = self.finding()
        self.assertNotIn("pairing", finding["dependencies"])
        self.assertEqual(self.verify(finding), finding)

    def test_input_graph_cannot_hide_cycle_behind_valid_record(self):
        self.bundle["references"][2]["inputs"].append(digest("transaction_id"))
        with self.assertRaisesRegex(Problem, "closure_claim_unsupported"):
            closure.cited_records(self.bundle)

    def test_committed_gap_is_coverage_without_an_index_requirement(self):
        self.export["pins"]["receipts"].append(
            dict(member=3, source_sha256=None, receipt_sha256=digest("gap"), artifacts=[])
        )
        finding = self.finding()
        coverage = finding["dependencies"]["coverage"]
        self.assertEqual(coverage["gaps"], [dict(member=3, receipt_sha256=digest("gap"))])
        self.assertEqual(finding["closure"], "reproducible_offline")
        del self.export["pins"]["receipts"][-1]
        self.refused(finding, "coverage")
