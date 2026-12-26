"""Save cases from what the desktop shows: long connections, unnamed captures, damaged files."""

import os
import struct
import unittest
from unittest.mock import patch

from tools.desktop.investigation import (
    archive,
    case_operations,
    case_reader,
    casefile,
    retention,
)
from tools.desktop.investigation.common import MIB, Problem
from tools.tests.captures import Plant, Site, open_all, register, register_map


def polls(count):
    plant = Plant().connect("a")
    for n in range(count):
        plant.read("a", 100, n % 5000)
    return plant


class SavedCases(unittest.TestCase):
    def refused(self, code, operation, *args, **kwargs):
        with self.assertRaises(Problem) as caught:
            operation(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def selection(self, site, index=-1):
        (row,) = site.call("query", dict(snapshot=site.pin))["sessions"]
        bundles = site.call("open", dict(snapshot=site.pin, link=row["link"]))["bundles"]
        return dict(link=row["link"], bundle_sha256=bundles[index]["bundle_sha256"])

    def save(self, site, selection, **more):
        request = dict(snapshot=site.pin, selections=[selection], include_raw_bytes=True)
        return site.call("case-export", request | more)

    def package(self, site, saved):
        return site.workspace.repo.path / "cases" / (saved["manifest_sha256"] + ".zip")

    def test_a_capture_without_a_point_keeps_the_interpretation_that_was_shown(self):
        model = register_map(register("setpoint", 100))
        model["maps"][0]["scope"]["capture_point"] = "local"
        for point in (None, "local"):
            with self.subTest(point=point):
                site = Site(self, {("polls.pcap", point): polls(2)}, model=model)
                selection = self.selection(site)
                saved = self.save(site, selection)
                files = archive.decode(self.package(site, saved).read_bytes())
                (bundle,) = [raw for name, raw in files.items() if name.endswith("/bundle.json")]
                self.assertIn(selection["bundle_sha256"].encode(), bundle)
                self.assertIn(b"setpoint", bundle)
                self.assertEqual(saved["closures"], ["reproducible_offline"])
                checked = site.call(
                    "case-verify", {k: saved[k] for k in ("manifest_sha256", "pin")}
                )
                self.assertEqual(checked["findings"][0]["reproduction"], "reproduced")
                self.assertEqual(checked["workspace"]["outcome"], "available")

    def test_a_long_connection_keeps_its_records_in_one_member(self):
        for count, members in ((20, 0), (400, 1)):
            with self.subTest(count=count):
                site = Site(self, {("polls.pcap", "tap"): polls(count)})
                saved = self.save(site, self.selection(site))
                raw = self.package(site, saved).read_bytes()
                files = archive.decode(raw)
                name = "findings/0/" + casefile.RECORDS
                self.assertEqual(sum(member == name for member in files), members)
                (finding,) = case_reader.verify(
                    raw, saved["manifest_sha256"], call=site.workspace.native, root=site.root
                )["findings"]
                self.assertEqual(finding["reproduction"], "reproduced")
                self.assertEqual(len(finding["coordinates"]), 3 + 2 * count)
                for row in finding["coordinates"]:
                    held, _, inner = row["member_path"].partition(casefile.RECORDS + "/")
                    inside = archive.decode(files[name], archive.MAX_NESTED) if inner else files
                    self.assertIn(inner or held, inside)
                    if inner:
                        break  # Each look into the member reads all of it.
        # What is inside is checked like the other members.
        inside = archive.decode(files[name], archive.MAX_NESTED)
        first = next(iter(inside))
        record = bytearray(inside[first])
        record[-1] ^= 1
        _, manifest, members = casefile.unpack(raw)
        for changed, code in (
            ({first: bytes(record)}, "invalid_records"),
            ({"7/1": b"x"}, "case_mismatch"),
            ({"1": b"x"}, "case_mismatch"),
        ):
            edited = archive.encode(inside | changed, archive.MAX_NESTED)
            _, forged = casefile.encode(manifest, members | {name: edited})
            self.refused(code, case_reader.verify, forged)
        both = members | {"findings/0/records/" + first: inside[first]}
        self.refused("case_mismatch", case_reader.verify, casefile.encode(manifest, both)[1])

    def test_an_index_that_does_not_fit_leaves_the_rest_of_the_case(self):
        site = Site(self, {("polls.pcap", "tap"): polls(300)})
        selection = self.selection(site)
        whole = self.save(site, selection)
        size = len(self.package(site, whole).read_bytes())
        with (
            patch("tools.desktop.investigation.case_writer._MARGIN", 20000),
            patch.object(archive, "MAX_PACKAGE", size - 1 + casefile.MAX_NOTE),
        ):
            saved = self.save(site, selection)
        self.assertEqual(saved["closures"], ["reproducible_with_sources"])
        (finding,) = site.call("case-verify", dict(manifest_sha256=saved["manifest_sha256"]))[
            "findings"
        ]
        self.assertEqual(finding["records"], "record_verified")
        self.assertEqual(finding["reproduction"], "reproduction_unavailable")
        (row, _) = site.call("case-list", {})["cases"]
        self.assertEqual(row["findings"][0]["closure"], "reproducible_with_sources")

    def test_the_same_transaction_from_a_session_and_from_a_search_is_one_case(self):
        site = Site(self, {("polls.pcap", "tap"): polls(3)})
        shown = self.selection(site)
        hit = max(site.search()["rows"], key=lambda row: int(row["transaction"]))
        searched = dict(
            link=shown["link"], bundle_sha256=hit["bundle_sha256"], analysis_key=hit["analysis_key"]
        )
        first = self.save(site, shown)
        self.assertEqual(self.save(site, searched), first)
        self.assertEqual(self.save(site, shown), first)
        self.assertEqual(len(retention.active(site.workspace.repo.path)), 1)
        # A pin that was released is not in force any more.
        site.call("release", dict(pin=first["pin"]))
        again = self.save(site, searched)
        self.assertNotEqual(again["pin"], first["pin"])
        self.assertEqual(again["manifest_sha256"], first["manifest_sha256"])

    def test_a_search_result_that_was_removed_is_made_again(self):
        site = Site(self, {("polls.pcap", "tap"): polls(3)})
        link = self.selection(site)["link"]
        hit = open_all(site.call, site.search())["rows"][0]
        key = hit["analysis_key"]
        self.assertEqual(site.call("evict-job", dict(key=key))["outcome"], "evicted")
        site.workspace.replays.jobs.forget(key)
        selection = dict(link=link, bundle_sha256=hit["bundle_sha256"], analysis_key=key)
        saved = self.save(site, selection)
        self.assertEqual(saved["closures"], ["reproducible_offline"])
        other = dict(link, session="0" * 64)
        self.refused("snapshot_mismatch", self.save, site, dict(selection, link=other))

    def test_a_small_workspace_has_room_for_a_case_from_a_search(self):
        site = Site(
            self, {("polls.pcap", "tap"): polls(3)}, max_bytes=case_operations.PEAK + 64 * MIB
        )
        link = self.selection(site)["link"]
        hit = site.search()["rows"][0]
        selection = {k: hit[k] for k in ("bundle_sha256", "analysis_key")} | dict(link=link)
        self.assertEqual(self.save(site, selection)["closures"], ["reproducible_offline"])

    def test_no_damaged_case_hides_the_others(self):
        site = Site(self, {("polls.pcap", "tap"): polls(2)})
        good = self.save(site, self.selection(site))
        path = self.package(site, good)
        raw = path.read_bytes()
        (start,) = struct.unpack_from("<I", raw, len(raw) - 6)  # of the directory

        def changed(at, value):
            edited = bytearray(raw)
            edited[at : at + len(value)] = value
            return bytes(edited)

        entry = raw.index(b"PK\x01\x02", start)
        while raw[entry + 46 : entry + 59] != b"manifest.json":
            entry = raw.index(b"PK\x01\x02", entry + 4)
        other = self.save(site, self.selection(site, 0))["manifest_sha256"]
        for damaged in (
            changed(entry + 10, b"\x63\x00"),  # an unknown compression
            changed(entry + 10, b"\x08\x00"),  # not the compression that it has
            changed(entry + 8, b"\x01\x00"),  # encrypted
            changed(entry + 42, b"\xff\xff\xff\x7f"),  # behind the end of the file
            changed(entry + 24, b"\xff\xff\xff\x7f"),  # a size above the limit
            raw[: len(raw) // 2],
            b"",
        ):
            path.write_bytes(damaged)
            rows = {r["manifest_sha256"]: r for r in site.call("case-list", {})["cases"]}
            self.assertIn("damaged", rows[good["manifest_sha256"]])
            self.assertNotIn("damaged", rows[other])
        path.write_bytes(raw)
        (path.parent / ("e" * 64 + ".zip")).write_bytes(raw)  # not the digest that it has
        (path.parent / ("f" * 64 + ".zip")).mkdir()
        rows = {r["manifest_sha256"]: "damaged" in r for r in site.call("case-list", {})["cases"]}
        for name in "ef":
            self.assertTrue(rows.pop(64 * name))
        self.assertEqual(rows, {good["manifest_sha256"]: False, other: False})

    def test_a_case_that_could_not_be_listed_is_not_taken_in(self):
        site = Site(self, {("polls.pcap", "tap"): polls(2)})
        saved = self.save(site, self.selection(site), note="Kept")
        _, manifest, files = casefile.unpack(self.package(site, saved).read_bytes())
        (claim,) = manifest["findings"]
        link = claim["link"]
        latin = b"caf\xe9"
        long = b"x" * (casefile.MAX_NOTE + 1)
        later = dict(first="1", last="9", later="?")
        for change, note in (
            (dict(note_sha256=casefile.checksum(latin)), latin),
            (dict(note_sha256=casefile.checksum(long)), long),
            (dict(findings=[dict(claim, link=dict(link, more="x"))]), None),
            (dict(findings=[dict(claim, link=dict(link, part=dict(first="1")))]), None),
            (dict(findings=[dict(claim, link=dict(link, part=later))]), None),
            (dict(findings=[dict(claim, link=dict(link, session="x"))]), None),
            (dict(findings=[dict(claim, more="x" * 100000)]), None),
            (dict(findings=[{}]), None),
            (dict(previous="x"), None),
        ):
            with self.subTest(change=list(change), note=note and note[:5]):
                edited = files if note is None else files | {"note.txt": note}
                _, forged = casefile.encode(manifest | change, edited)
                (site.sources / "forged.zip").write_bytes(forged)
                with self.assertRaises(Problem):
                    site.call("case-import", dict(path="forged.zip"))
        self.assertEqual(site.call("case-list", {})["total"], 1)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_an_import_waits_for_no_pipe(self):
        site = Site(self, {("polls.pcap", "tap"): polls(2)})
        os.mkfifo(site.sources / "pipe.zip")
        (site.sources / "folder.zip").mkdir()
        for name in ("pipe.zip", "folder.zip", "absent.zip"):
            self.refused("case_missing", site.call, "case-import", dict(path=name))
        self.refused("case_missing", site.call, "case-verify", dict(manifest_sha256="0" * 64))
        link = self.selection(site)
        os.mkfifo(site.sources / "map.json")
        mapped = dict(link, register_map="map.json")
        self.refused("file_missing", self.save, site, mapped)


if __name__ == "__main__":
    unittest.main()
