"""Saved observations, evidence links and typed exports of one workspace."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import unittest

from tools.desktop.investigation import interop, interop_export
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.tests import ROOT
from tools.tests.captures import Plant, Site
from tools.tests.external import (
    answer,
    conn,
    documented,
    json_log,
    modbus,
    session,
    stable,
    validate,
)
from tools.tests.native import binary

FIELDS = ROOT / "tools/tests/fixtures/interop/fields.json"
SAMPLES = ROOT / "tools/tests/fixtures/schema_samples"


def sample(schema):
    return (SAMPLES / (schema.removeprefix("pcap-evidence.") + ".json")).read_bytes()


def three(prefix=""):
    """Three connections with one read each, ten milliseconds apart."""
    plant = Plant()
    for n in range(3):
        plant.at(n / 100).connect(prefix + str(n), port=41000 + n).read(prefix + str(n))
    return plant


class Observations(unittest.TestCase):
    """Import, list and reopen."""

    def setUp(self):
        self.site = Site(self, {("a.pcap", "tap"): three()})
        self.folder = self.site.workspace.repo.path / "observations"

    def save(self, raw, name="conn.log"):
        (self.site.sources / name).write_bytes(raw)

    def ingest(self, raw=None, **request):
        if raw is not None:
            self.save(raw)
        base = dict(snapshot=self.site.pin, path="conn.log", system="zeek", capture_point="tap")
        page = self.site.call("import-observations", base | request)
        validate(self, page)
        return page

    def rows(self, count, first=0):
        return [
            conn(f"C{n}", 41000 + n % 3, n % 3 * 10, "0.004", (3, 2))
            for n in range(first, first + count)
        ]

    def test_a_row_keeps_the_record_the_claim_and_a_link_to_the_session(self):
        page = self.ingest(json_log(self.rows(1)))
        self.assertEqual((page["records"], page["counts"]), (1, dict(matched=1)))
        (row,) = page["observations"]
        self.assertEqual(row["record"]["duration"], "0.004")
        self.assertIn("id.orig_h", row["used_fields"])
        self.assertNotIn("history", row["used_fields"])
        (candidate,) = row["candidates"]
        self.assertEqual((candidate["packets"], candidate["capture_point"]), (5, "tap"))
        link = candidate["link"]
        opened = self.site.call("resolve-evidence-link", dict(snapshot=self.site.pin, link=link))
        self.assertEqual(opened["session"]["initiator"]["port"], 41000)
        self.assertEqual(len(opened["export"]["packets"]), 5)

    def test_nothing_is_linked_until_the_capture_point_is_known(self):
        page = self.ingest(json_log(self.rows(1)), capture_point=None)
        (row,) = page["observations"]
        self.assertEqual(row["reason"], "capture_point_not_stated")
        self.assertEqual([c["link"] for c in row["candidates"]], [None])

    def test_an_input_without_a_name_can_be_the_capture_point(self):
        (self.site.sources / "plain.pcap").write_bytes(three("p").pcap())
        self.site.call("import", dict(path="plain.pcap"))
        self.site.pin = self.site.call("refresh", {})["snapshot"]
        points = [row["capture_point"] for row in self.site.call("status", {})["inputs"]]
        (unnamed,) = [point for point in points if isinstance(point, dict)]
        page = self.ingest(json_log(self.rows(1)), capture_point=unnamed)
        (row,) = page["observations"]
        self.assertEqual(row["status"], "matched")
        self.assertEqual(row["candidates"][0]["capture_point"], unnamed)

    def test_each_row_is_kept_with_its_position_whatever_is_wrong_with_it(self):
        rows = self.rows(3)
        rows[1]["duration"] = "soon"
        rows.append(["odd"])
        rows += [modbus("C0", 41000, 3, 1, "READ_COILS"), conn("C9", 41009, 5, "0.001")]
        page = self.ingest(json_log(rows) + b"{cut off")
        self.assertEqual(
            [(r["position"], r["status"], r["reason"]) for r in page["observations"]],
            [
                (1, "matched", None),
                (2, "not_comparable", "bad_time"),
                (3, "matched", None),
                (4, "not_comparable", "not_an_object"),
                (5, "matched", None),
                (6, "not_found", "endpoints_not_found"),
                (7, "not_comparable", "not_json"),
            ],
        )
        self.assertEqual(sum(page["counts"].values()), page["records"])

    def test_arkime_segments_of_one_session_are_shown_as_a_group(self):
        halves = [session("3@a", 41000, 0, 2, (2, 1)), session("3@b", 41000, 3, 4, (1, 1))]
        self.save(answer(*halves, dict(session("3@c", 41001, 10, 14, (3, 2)), node="far")))
        page = self.ingest(system="arkime", node="sensor")
        self.assertEqual(
            [(r["status"], r["group"], r["group_records"]) for r in page["observations"]],
            [("matched", 1, 2), ("matched", 1, 2), ("not_comparable", 3, 1)],
        )
        self.assertEqual(page["observations"][2]["reason"], "other_node")

    def test_a_file_which_is_no_export_is_refused_and_saves_nothing(self):
        self.save(b"<html>login</html>", "sessions.json")
        with self.assertRaises(Problem) as failure:
            self.ingest(system="arkime", path="sessions.json")
        self.assertEqual(
            (failure.exception.code, failure.exception.artifact), ("unreadable_export", "arkime")
        )
        for path in ("../conn.log", "https://invalid", "/etc/hostname", "absent.log"):
            with self.subTest(path=path), self.assertRaises(Problem):
                self.ingest(path=path)
        self.assertFalse(self.folder.exists())

    def test_saved_imports_are_listed_newest_first_and_reopened_by_page_and_status(self):
        rows = self.rows(450)
        rows[449] = conn("C9", 41009, 5, "0.001")
        first = self.ingest(json_log(rows[:1]))
        page = self.ingest(json_log(rows))
        for n, saved in enumerate((first, page)):
            os.utime(self.folder / f"{saved['sha256']}.ndjson", (n, n))
        saved = self.site.call("list-observations", {})["saved"]
        self.assertEqual([s["sha256"] for s in saved], [page["sha256"], first["sha256"]])
        self.assertEqual((saved[0]["records"], saved[0]["counts"]), (450, page["counts"]))

        def read(**request):
            result = self.site.call("read-observations", dict(sha256=page["sha256"], **request))
            validate(self, result)
            return result

        self.assertEqual(read(), {k: v for k, v in page.items() if k != "file"})
        self.assertEqual(len(page["observations"]), 200)
        positions, offset = [], 0
        while offset is not None:
            part = read(offset=offset)
            positions += [r["position"] for r in part["observations"]]
            offset = part["next_offset"]
        self.assertEqual(positions, list(range(1, 451)))
        (missing,) = read(status="not_found")["observations"]
        self.assertEqual(missing["position"], 450)
        path = self.folder / f"{page['sha256']}.ndjson"
        path.write_bytes(path.read_bytes().replace(b'"records":450', b'"records":451'))
        with self.assertRaisesRegex(Problem, "identity_mismatch"):
            read()

    def test_a_page_of_large_records_fits_in_one_response(self):
        rows = [dict(row, note="x" * 100_000) for row in self.rows(60)]
        page = self.ingest(json_log(rows))
        self.assertEqual(page["records"], 60)
        self.assertLess(len(page["observations"]), 60)
        self.assertEqual(page["next_offset"], len(page["observations"]))
        self.assertLess(len(canonical(page)), 5 << 20)

    def test_limits_are_inclusive_and_leave_nothing_behind(self):
        raw = json_log(self.rows(3))
        limits = dict(file_bytes=len(raw), records=3)
        for name, n in limits.items():
            with self.assertRaisesRegex(Problem, "interop_limit") as failure:
                self.ingest(raw, limits={name: n - 1})
            self.assertEqual(failure.exception.artifact, name)
        self.assertFalse(self.folder.exists())
        self.assertEqual(self.ingest(limits=limits), self.ingest())
        with self.assertRaisesRegex(Problem, "interop_limit") as failure:
            self.ingest(limits=dict(output_bytes=100))
        self.assertEqual(failure.exception.artifact, "output_bytes")
        (row,) = self.ingest(json_log(self.rows(1)), limits=dict(candidates=0))["observations"]
        self.assertEqual((row["session_count"], row["candidates"]), (1, []))


class Volume(unittest.TestCase):
    def test_the_documented_number_of_records_and_a_thousand_sessions_fit(self):
        plant = Plant()
        for n in range(1024):
            plant.connect(n, port=10000 + n).read(n)
        site = Site(self, {("a.pcap", "tap"): plant})
        # Every connection, and three times as many which were not captured.
        rows = [conn(f"C{n}", 10000 + n, 5 * n, "0.004", (3, 2)) for n in range(1024)]
        rows += [conn(f"X{n}", 20000 + n, 5, "0.004", (3, 2)) for n in range(3072)]
        (site.sources / "conn.log").write_bytes(json_log(rows))
        request = dict(snapshot=site.pin, path="conn.log", system="zeek", capture_point="tap")
        page = site.call("import-observations", request)
        self.assertEqual(page["counts"], dict(matched=1024, not_found=3072))
        receipt = site.call("evidence-export", dict(snapshot=site.pin, format="json"))
        read = dict(sha256=receipt["sha256"], format="json")
        rows = site.call("read-evidence-export", read)["rows"]
        self.assertEqual(sum(row["kind"] == "session" for row in rows), 1024)


class Evidence(unittest.TestCase):
    """Links and exports of the rotated capture which the guide uses."""

    def setUp(self):
        self.site = documented(self)
        self.call = self.site.call
        shutil.copyfile(ROOT / "tools/tests/fixtures/zeek/conn.log", self.site.sources / "conn.log")
        self.args = dict(
            snapshot=self.site.pin, path="conn.log", system="zeek", capture_point="local"
        )
        self.page = self.call("import-observations", self.args)
        (candidate,) = self.page["observations"][0]["candidates"]
        self.link, self.key = candidate["link"], candidate["input"]

    def resolve(self, link, **changes):
        return self.call("resolve-evidence-link", dict(snapshot=self.site.pin, link=link) | changes)

    def export(self, fmt="json", **request):
        request = dict(dict(snapshot=self.site.pin, format=fmt), **request)
        receipt = self.call("evidence-export", request)
        return self.call("read-evidence-export", dict(sha256=receipt["sha256"], format=fmt))

    def test_exports_and_links_survive_the_loss_of_the_search_catalog(self):
        target = {k: self.link[k] for k in ("snapshot", "input", "session")}
        self.call("run-job", dict(snapshot=self.site.pin, link=target))
        selection = dict(input=self.key, sessions=[self.link["session"]])
        before = self.export(**selection)
        validate(self, before)
        self.assertEqual({r["kind"] for r in before["rows"]}, set(interop_export.KINDS))
        self.assertEqual(canonical(before), canonical(self.export("ndjson", **selection)))
        # What another tool recorded never enters an export.
        self.assertNotIn(b"ShADd", canonical(before))
        row = next(r for r in before["rows"] if r["kind"] == "transaction")
        self.assertEqual(self.resolve(row["link"])["value"], row["record"])
        self.assertEqual(
            self.resolve(row["value_link"])["value"]["sha256"], row["record"]["value_reference"]
        )
        opened = self.resolve(self.link)
        self.assertEqual({p["origin"]["member"] for p in opened["export"]["packets"]}, {1, 2})
        catalogs = list(self.site.workspace.repo.path.glob("work/*/catalog"))
        self.assertTrue(catalogs)
        for path in catalogs:
            shutil.rmtree(path)
        self.assertEqual(self.resolve(self.link), opened)
        self.assertEqual(self.resolve(row["link"])["value"], row["record"])
        self.assertEqual(self.export(**selection), before)
        fields = ["id", "value", "operation", "ordinal"]
        flat = self.export("csv", **selection, kinds=["transaction"], fields=fields)
        self.assertEqual(flat["rows"][0]["value"], row["record"]["value"])
        with self.assertRaisesRegex(Problem, "nested_csv_field"):
            self.export("csv", **selection, kinds=["transaction"], fields=["scope"])

    def test_an_export_of_an_earlier_program_keeps_its_words(self):
        selection = dict(input=self.key, sessions=[self.link["session"]], kinds=["transaction"])
        target = {k: self.link[k] for k in ("snapshot", "input", "session")}
        self.call("run-job", dict(snapshot=self.site.pin, link=target))
        now = self.export(**selection)

        def saved(schema, fmt, change):
            header = {k: v for k, v in now.items() if k != "rows"}
            fields = ["schema", "id", "outcome"] if fmt == "csv" else None
            rows = [change(dict(row, record=dict(row["record"]))) for row in now["rows"]]
            rows = [{k: row["record"][k] for k in fields} for row in rows] if fields else rows
            header |= dict(schema=schema, rows_sha256=digest(rows))
            header["query"] = dict(header["query"], fields=fields)
            raw = interop_export.encode(header, rows, fmt)
            sha = hashlib.sha256(raw).hexdigest()
            folder = self.site.workspace.repo.path / "evidence-exports"
            (folder / f"{sha}.{fmt}").write_bytes(raw)
            return self.call("read-evidence-export", dict(sha256=sha, format=fmt)), rows

        def earlier(row):
            row["record"] |= dict(schema="pcap-evidence.transaction-row.v1", outcome="unanswered")
            del row["record"]["reply"], row["no_reply"]
            return row

        first = "pcap-evidence.evidence-export.v1"
        for fmt in interop_export.FORMATS:
            with self.subTest(format=fmt):
                read, rows = saved(first, fmt, earlier)
                self.assertEqual((read["schema"], read["rows"]), (first, rows))
        # The number of the export says which words its rows use, so no export has both.
        for schema, change in ((first, dict), (now["schema"], earlier)):
            with self.subTest(schema=schema), self.assertRaises(Problem) as refused:
                saved(schema, "json", change)
            self.assertEqual(refused.exception.artifact, "record")

    def test_a_link_opens_only_what_it_was_made_for(self):
        (self.site.sources / "b.pcap").write_bytes(three().pcap())
        self.call("import", dict(path="b.pcap", capture_point="second"))
        later = self.call("refresh", {})["snapshot"]
        with self.assertRaisesRegex(Problem, "snapshot_mismatch") as mismatch:
            self.resolve(self.link, snapshot=later)
        self.assertEqual(mismatch.exception.details, dict(expected=later, supplied=self.site.pin))
        with self.assertRaisesRegex(Problem, "snapshot_dependency_missing"):
            self.resolve(self.link, snapshot="b" * 64)
        for change in (
            dict(workspace="0" * 64),
            dict(record_sha256="0" * 64),
            dict(entry=dict(self.link["entry"], capture_point="second")),
            dict(basis="another tool said so"),
        ):
            forged = {k: v for k, v in (self.link | change).items() if k != "id"}
            with self.subTest(change=change), self.assertRaisesRegex(Problem, "identity_mismatch"):
                self.resolve(dict(forged, id=digest(forged)))
        for invalid in ("/tmp/other", "https://invalid", 1, self.link["session"]):
            with self.subTest(link=invalid), self.assertRaises(Problem):
                self.resolve(invalid)

    def test_export_row_limit_is_inclusive(self):
        count = self.export(kinds=["session"])["row_count"]
        same = self.export(kinds=["session"], limits=dict(rows=count))
        self.assertEqual(same["row_count"], count)
        with self.assertRaisesRegex(Problem, "interop_limit"):
            self.export(kinds=["session"], limits=dict(rows=count - 1))

    def test_chain_gap_is_visible_in_both_coverage_sources(self):
        target = self.site.sources / "boundary"
        target.mkdir()
        for name in ("1.pcap", "3.pcap", "chain.json"):
            shutil.copyfile(ROOT / "fixtures/rotated/boundary" / name, target / name)
        key = self.call("import", dict(path="boundary/chain.json", gaps=[2]))["input"]
        self.site.pin = self.call("refresh", {})["snapshot"]
        doc = self.export(input=key, kinds=["coverage", "quality"])
        (view,) = [r["record"] for r in doc["rows"] if r["kind"] == "quality"]
        self.assertIn("chain_gap", {r["reason"] for r in view["rows"]})
        details = [r["record"] for r in doc["rows"] if r["kind"] == "coverage"]
        self.assertTrue(details)
        self.assertTrue(all(r["gaps"][0]["member"] == 2 for r in details))

    def test_a_named_case_must_come_from_the_same_snapshot(self):
        link = {k: self.link[k] for k in ("snapshot", "input", "session")}
        request = dict(include_raw_bytes=True, selections=[dict(link=link)])
        case = self.call("case-export", dict(request, snapshot=self.site.pin))
        refs = [case["manifest_sha256"]]
        doc = self.export(input=self.key, kinds=["session"], cases=refs)
        self.assertEqual(doc["case_references"], refs)
        (self.site.sources / "b.pcap").write_bytes(three().pcap())
        self.call("import", dict(path="b.pcap", capture_point="second"))
        later = self.call("refresh", {})["snapshot"]
        with self.assertRaisesRegex(Problem, "snapshot_mismatch"):
            self.export(snapshot=later, cases=refs)

    def test_the_command_line_gives_the_same_results(self):
        def call(operation, **request):
            command = [sys.executable, "-B", "-m", "tools.desktop.workspace"]
            command += ["--workspace", self.site.root / "workspace"]
            command += ["--capture-root", self.site.sources, "--bin-dir", binary().parent]
            command += ["--disk-bytes", str(512 << 20), operation, canonical(request).decode()]
            return json.loads(subprocess.check_output(command, cwd=ROOT, timeout=60))

        self.assertEqual(call("import-observations", **self.args), self.page)
        (saved,) = call("list-observations")["saved"]
        reopened = call("read-observations", sha256=saved["sha256"])
        self.assertEqual(reopened["observations"], self.page["observations"])
        selector = dict(input=self.key, sessions=[self.link["session"]])
        found = call(
            "search-transactions", snapshot=self.site.pin, mode="complete", selector=selector
        )
        receipt = call("evidence-export", snapshot=self.site.pin, format="ndjson", **selector)
        raw = (self.site.root / "workspace" / receipt["file"]).read_bytes()
        limits = interop.Limits({}, self.site.workspace.native.flag)
        rows = interop_export.decode(raw, "ndjson", limits)["rows"]
        self.assertEqual([r["record"] for r in rows if r["kind"] == "transaction"], found["rows"])

    def test_loss_table_covers_each_native_field(self):
        policy = json.loads(FIELDS.read_bytes())
        self.assertFalse(policy["third_party_equivalence"])
        for kind, names in interop_export.KINDS.items():
            for name in names:
                spec = (
                    ROOT / "docs/schemas" / (name.removeprefix("pcap-evidence.") + ".schema.json")
                )
                fields = set(json.loads(spec.read_bytes())["properties"])
                rules = policy["records"][name]
                self.assertEqual(
                    fields & interop_export.CSV_FIELDS[kind], set(rules["csv_scalar_if_selected"])
                )
                self.assertEqual(
                    fields - interop_export.CSV_FIELDS[kind], set(rules["csv_omitted"])
                )

    def test_reader_stops_before_decoding_excess_rows(self):
        for fmt in ("ndjson", "csv"):
            header = dict(schema=interop_export.SCHEMA, query=dict(fields=["id"]))
            raw = interop_export.encode(header, [dict(id=1)], fmt) + b"invalid\n"
            limits = interop.Limits(dict(limits=dict(rows=1)), self.site.workspace.native.flag)
            with self.subTest(fmt=fmt), self.assertRaisesRegex(Problem, "interop_limit") as err:
                interop_export.decode(raw, fmt, limits)
            self.assertEqual(err.exception.artifact, "rows")

    def test_v1_reader_refuses_closure_claim(self):
        doc = self.export(kinds=["session"])
        doc["case_dependency_closure"] = True
        with self.assertRaises(Problem):
            interop_export.decode(
                canonical(doc), "json", interop.Limits({}, self.site.workspace.native.flag)
            )

    def test_pinned_samples_are_real_output(self):
        selection = dict(input=self.key, sessions=[self.link["session"]], kinds=["session"])
        for document in (self.page, self.link, self.export(**selection)):
            with self.subTest(schema=document["schema"]):
                validate(self, document)
                self.assertEqual(stable(document) + b"\n", sample(document["schema"]))


if __name__ == "__main__":
    unittest.main()
