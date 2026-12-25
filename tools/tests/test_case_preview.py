"""What a person sees before a case is saved is what the case then has, and no more."""

import json
import struct
import unittest

from scripts import fixture_builder as build
from scripts import make_fixtures as pcapng
from tools.desktop import backup
from tools.desktop.investigation import (
    archive,
    case_reader,
    casefile,
    recorder_notes,
    retention,
    topology,
)
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.desktop.storage import census
from tools.desktop.workspace import Workspace
from tools.tests.captures import Plant, Site, register, register_map
from tools.tests.native import binary
from tools.tests.test_parts import small

OTHER = "192.0.2.8"


def plant(**options):
    """Five polls of one device, and beside them the writes to another one."""
    found = Plant().connect("a", **options).connect("b", client="192.0.2.9", server=OTHER)
    for n in range(5):
        found.read("a", 100, 4000 + n).write("b", 7, 5000 + n)
    return found


# What a recorder and a person can write into a file, by the kind that a preview gives.
NOTES = dict(
    hardware=b"Rack 4 of the ACME plant",
    system=b"Linux on scada-relay-7",
    application=b"Dumpcap 4.2",
    interface=b"line4",
    description=b"Mirror of the boiler switch",
    filter=b"not host 198.51.100.77",
)


def noted(found):
    """The same packets in a PCAPNG file with everything that can stand beside them."""

    def options(*rows):
        return b"".join(pcapng.opt(code, value) for code, value in (*rows, (0, b"")))

    def interface(name, *rows):
        body = struct.pack("<HHI", 1, 0, 65535)
        return pcapng.block(1, body + options((2, name), (9, b"\x09"), *rows))

    raw = pcapng.block(
        0x0A0D0D0A,
        bytes.fromhex("4d3c2b1a01000000")
        + b"\xff" * 8
        + options(
            (1, b"Call Kim about this"),
            *((n, NOTES[k]) for n, k in ((2, "hardware"), (3, "system"), (4, "application"))),
        ),
    )
    raw += interface(
        NOTES["interface"],
        (3, NOTES["description"]),
        (4, bytes([198, 51, 100, 9, 255, 255, 255, 0])),
        (6, bytes.fromhex("02005e100001")),
        (11, b"\0" + NOTES["filter"]),
    )
    raw += interface(b"spare", (11, b"\1" + bytes(8)), (2988, b"\0\0\0\1secret"))
    for n, (time, packet, size) in enumerate(found.records):
        head = struct.pack("<IIIII", 0, time >> 32, time & 0xFFFFFFFF, len(packet), size)
        comment = [(1, b"Look here")] if n % 2 else []
        padded = packet + bytes(-len(packet) % 4)
        raw += pcapng.block(6, head + padded + options((2, bytes(4)), *comment))
    return raw


class Saved(unittest.TestCase):
    def site(self, capture=None, **options):
        site = Site(self, {("plant.pcap", "tap"): capture or plant()}, **options)
        ends = site.call("endpoints", dict(snapshot=site.pin))["endpoints"]
        site.ends = {e["address"]: e["endpoint"] for e in ends}
        return site

    def name(self, site, labels=(), assets=()):
        """Name devices by address. An asset has a time as well."""
        plain = dict(roles=["plc"], aliases=[])
        site.pin = site.call(
            "annotate",
            dict(
                snapshot=site.pin,
                labels=[dict(plain, name=f"Name of {a}", endpoint=site.ends[a]) for a in labels],
                assets=[
                    dict(
                        plain,
                        name=f"Asset {n}",
                        id=digest(["asset", n]),
                        endpoints=[site.ends[a] for a in addresses],
                        valid_from_ns=start,
                        valid_until_ns=end,
                    )
                    for n, (addresses, start, end) in enumerate(assets)
                ],
            ),
        )["snapshot"]

    def request(self, site, index=2, server="192.0.2.2", **more):
        found = dict(snapshot=site.pin, where=dict(responder_ip=server))
        (row,) = site.call("search-sessions", found)["rows"]
        bundles = site.call("open", dict(snapshot=site.pin, link=row["link"]))["bundles"]
        chosen = dict(link=row["link"], bundle_sha256=bundles[index]["bundle_sha256"])
        return dict(snapshot=site.pin, selections=[chosen]) | more

    def save(self, site, request, **more):
        return site.call("case-export", dict(request, include_raw_bytes=True) | more)

    def package(self, site, saved):
        path = site.workspace.repo.path / "cases" / (saved["manifest_sha256"] + ".zip")
        return path.read_bytes()

    def verified(self, site, raw):
        (row,) = case_reader.verify(raw, call=site.workspace.native, root=site.root)["findings"]
        return row

    def refused(self, code, operation, *args, **options):
        with self.assertRaises(Problem) as caught:
            operation(*args, **options)
        self.assertEqual(caught.exception.code, code, caught.exception.as_dict())
        return caught.exception


class Preview(Saved):
    def test_a_preview_counts_what_the_case_then_has_and_saves_nothing(self):
        model = register_map(register("setpoint", 100))
        site = self.site(model=model)
        self.name(site, labels=site.ends)
        request = self.request(site)
        site.call("case-preview", request)  # The first one makes the folders of the workspace.
        before = {p: p.read_bytes() for p in census(site.workspace.repo.path).files}
        seen = site.call("case-preview", request)
        self.assertEqual(
            {p: p.read_bytes() for p in census(site.workspace.repo.path).files}, before
        )
        self.assertEqual(retention.active(site.workspace.repo.path), [])

        (found,) = seen["findings"]
        # One transaction is chosen, and the complete case has the whole connection.
        self.assertEqual(found["transactions"], dict(selected=1, others=4))
        self.assertEqual(found["packets"], dict(content=13, listed=13, session=13))
        self.assertEqual((seen["sessions"], seen["other_captures"]), (1, []))
        self.assertEqual(found["recorder"], dict(interfaces=0, notes=[], more=0))
        self.assertEqual(found["register_maps"], 1)
        (index,) = found["indexes"]
        # The index also lists the packets of the other connection.
        self.assertEqual(
            (index["file"], index["included"], index["packets"]), ("plant.pcap", True, 26)
        )
        labels = found["annotations"]["labels"]
        self.assertEqual(labels, dict(saved=2, unrelated=0, left_out=2))
        self.assertEqual(found["closure"], "reproducible_offline")
        self.assertEqual(seen["folder"], "investigation/cases")

        saved = self.save(site, request, note="x" * 100, contents_sha256=seen["contents_sha256"])
        self.assertTrue(saved["file"].startswith(seen["folder"] + "/"))
        del seen["snapshot"]
        self.assertEqual(dict(saved["contents"], bytes=None), dict(seen, bytes=None))
        raw = self.package(site, saved)
        self.assertEqual(saved["contents"]["bytes"], len(raw))
        files = archive.decode(raw)
        records = [n for n in files if "/records/" in n and "metadata" not in n]
        self.assertEqual(len(records), 13)
        self.assertEqual(len(files["findings/0/indexes/0"]), index["bytes"])
        analysis = json.loads(files["findings/0/replay.json"])["analysis"]
        self.assertEqual(len(analysis["transaction_candidates"]), 5)

    def test_each_choice_has_no_more_than_it_says(self):
        site = self.site()
        self.name(site, labels=site.ends)
        # The third poll read 4002, and the polls beside it 4001 and 4003.
        chosen, beside = bytes.fromhex("0fa2"), [bytes.fromhex("0fa1"), bytes.fromhex("0fa3")]
        for mode, content, others, closure in (
            ("self_contained", 13, 4, "reproducible_offline"),
            ("selected_records", 2, 0, "selected_records"),
            ("references_only", 0, 0, "reproducible_with_sources"),
        ):
            with self.subTest(mode=mode):
                request = self.request(site, mode=mode)
                seen = site.call("case-preview", request)
                (found,) = seen["findings"]
                self.assertEqual(found["packets"], dict(content=content, listed=13, session=13))
                self.assertEqual(found["transactions"]["others"], others)
                self.assertEqual(found["closure"], closure)
                saved = self.save(site, request, contents_sha256=seen["contents_sha256"])
                files = archive.decode(self.package(site, saved))
                held = b"".join(raw for n, raw in files.items() if "/records/" in n)
                self.assertEqual(chosen in held, content > 0)
                self.assertEqual([value in held for value in beside], [others > 0] * 2)
                if mode != "self_contained":
                    self.assertEqual(found["annotations"]["labels"]["left_out"], 4)
                    self.assertNotIn(b"Name of", b"".join(files.values()))
                    self.refused(
                        "invalid_request",
                        site.call,
                        "case-preview",
                        dict(request, annotations="all"),
                    )
                row = self.verified(site, self.package(site, saved))
                self.assertEqual(row["derived"], "recomputed" if content else "consistent")
                self.assertEqual(row["reproduction"] == "reproduced", mode == "self_contained")

    def test_what_the_recorder_wrote_is_shown_before_it_is_saved(self):
        site = self.site(noted(plant()))
        expected = [
            ("comment", "Call Kim about this"),
            *((kind, NOTES[kind].decode()) for kind in ("hardware", "system", "application")),
            ("interface", "line4"),
            ("description", NOTES["description"].decode()),
            ("address", "198.51.100.9"),
            ("address", "02:00:5e:10:00:01"),
            ("filter", NOTES["filter"].decode()),
            ("interface", "spare"),
            ("filter", None),
            ("other", None),
            ("comment", "Look here"),
        ]
        for mode in casefile.MODES:
            with self.subTest(mode=mode):
                request = self.request(site, mode=mode)
                recorder = site.call("case-preview", request)["findings"][0]["recorder"]
                raw = self.package(site, self.save(site, request))
                held = b"".join(archive.decode(raw).values())
                notes = [(row["kind"], row["text"]) for row in recorder["notes"]]
                if mode == "references_only":
                    self.assertEqual((recorder["interfaces"], notes), (0, []))
                    self.assertFalse([text for text in NOTES.values() if text in held])
                else:
                    self.assertEqual((recorder["interfaces"], notes), (2, expected))
                    self.assertEqual([text for text in NOTES.values() if text not in held], [])

    def test_only_a_few_notes_are_shown_and_the_rest_is_counted(self):
        block = pcapng.epb(0, 0, b"abc")
        raw = {(0, "metadata-0"): pcapng.shb()}
        for n in range(recorder_notes.SHOWN + 7):
            body = block[8:-8] + pcapng.opt(1, b"%d " % n + b"x" * 500) + pcapng.opt(0, b"")
            raw[0, str(n + 1)] = pcapng.block(6, body)
        found = recorder_notes.listed(raw)
        self.assertEqual((len(found["notes"]), found["more"]), (recorder_notes.SHOWN, 7))
        self.assertEqual({len(row["text"]) for row in found["notes"]}, {201})

    def test_other_captures_are_named_before_they_are_given_away(self):
        captures = {("plant.pcap", "tap"): plant()}
        for n, (file, point) in enumerate((("ACME-site-7.pcap", None), ("x.pcap", "yard")), 50):
            other = Plant().connect("c", client=f"198.51.100.{n}", server="198.51.100.2")
            captures[file, point] = other.read("c", 1, 2)
        site = Site(self, captures)
        request = self.request(site, mode="references_only")
        seen = site.call("case-preview", request)
        named = sorted(seen["other_captures"], key=canonical)
        self.assertEqual(named, [dict(file="ACME-site-7.pcap"), dict(point="yard")])
        held = b"".join(archive.decode(self.package(site, self.save(site, request))).values())
        self.assertIn(b"ACME-site-7.pcap", held)
        self.assertNotIn(b"198.51.100.", held)

    def test_a_packet_with_two_transactions_brings_the_other_one_along(self):
        capture = Plant().connect("a").read("a", 100, 1)
        both = [build.modbus_adu(bytes.fromhex(f"03{n:04x}0001"), 50 + n, 1) for n in (1, 2)]
        capture.send("a", 0, b"".join(both))
        for n in (1, 2):
            capture.send("a", 1, build.modbus_adu(bytes.fromhex(f"0302000{n}"), 50 + n, 1))
        site = self.site(capture.connect("b", server=OTHER))
        request = self.request(site, index=1, mode="selected_records")
        (found,) = site.call("case-preview", request)["findings"]
        self.assertEqual(found["packets"]["content"], 2)
        self.assertEqual(found["transactions"], dict(selected=1, others=1))

    def test_a_part_of_a_long_connection_says_so(self):
        capture = Plant().connect("a")
        for n in range(60):
            capture.read("a", 100, 1000 + n)
        site = Site(self, {("long.pcap", "tap"): capture})
        with small():
            (row,) = site.search(where=dict(value=1055))["rows"]
        opened = site.call(
            "open-job",
            dict(snapshot=site.pin, key=row["analysis_key"], bundle_sha256=row["bundle_sha256"]),
        )
        selection = dict(
            link=opened["link"],
            bundle_sha256=row["bundle_sha256"],
            analysis_key=row["analysis_key"],
        )
        seen = site.call("case-preview", dict(snapshot=site.pin, selections=[selection]))
        packets = seen["findings"][0]["packets"]
        self.assertEqual(packets["session"], 123)
        self.assertLess(packets["content"], 123)

    def test_other_contents_than_those_shown_are_not_saved(self):
        site = self.site()
        request = self.request(site)
        shown = site.call("case-preview", dict(request, mode="references_only"))["contents_sha256"]
        self.refused("case_changed", self.save, site, request, contents_sha256=shown)
        self.assertEqual(site.call("case-list", {})["total"], 0)
        self.assertEqual(retention.active(site.workspace.repo.path), [])
        # Without having seen them, the content of packets needs a confirmation.
        self.refused("raw_bytes_acknowledgement", site.call, "case-export", request)


class Names(Saved):
    def attached(self, files):
        return [json.loads(raw) for name, raw in files.items() if "/attachments/" in name]

    def test_names_of_other_devices_stay_here_unless_they_are_wanted(self):
        site = self.site()
        always = ("0", "2000000000000000000")
        self.name(
            site,
            labels=("192.0.2.1", OTHER),
            assets=(
                (("192.0.2.2", OTHER), *always),
                ((OTHER,), *always),
                # The device had this name in another year.
                (("192.0.2.2",), "0", "1600000000000000000"),
            ),
        )
        whole = site.call("annotations", dict(snapshot=site.pin))["annotations"]
        for choice, labels, assets, unrelated in (
            ("related", ["Name of 192.0.2.1"], ["Asset 0"], 0),
            ("none", [], [], 0),
            (
                "all",
                ["Name of 192.0.2.1", f"Name of {OTHER}"],
                ["Asset 0", "Asset 1", "Asset 2"],
                1,
            ),
        ):
            with self.subTest(choice=choice):
                request = self.request(site, annotations=choice)
                (found,) = site.call("case-preview", request)["findings"]
                counts = found["annotations"]
                self.assertEqual(
                    counts["labels"],
                    dict(saved=len(labels), unrelated=unrelated, left_out=2 - len(labels)),
                )
                self.assertEqual(counts["assets"]["saved"], len(assets))
                self.assertEqual(counts["assets"]["unrelated"], 2 * unrelated)
                raw = self.package(site, self.save(site, request))
                (doc,) = self.attached(archive.decode(raw))
                self.assertEqual([row["name"] for row in doc["labels"]], labels)
                self.assertEqual([row["name"] for row in doc["assets"]], assets)
                self.assertEqual(doc["revision"], whole["revision"])
                if choice != "all":
                    self.assertEqual(doc["revision_sha256"], digest(whole))
                self.assertEqual(self.verified(site, raw)["reproduction"], "reproduced")
        # The default is the first of them.
        plain = self.save(site, self.request(site))
        named = self.save(site, self.request(site, annotations="related"))
        self.assertEqual(plain["manifest_sha256"], named["manifest_sha256"])
        self.refused(
            "invalid_request", site.call, "case-preview", self.request(site, annotations="some")
        )

    def test_a_revision_without_other_names_is_saved_whole(self):
        site = self.site()
        self.name(site, labels=("192.0.2.1", "192.0.2.2"))
        whole = site.call("annotations", dict(snapshot=site.pin))["annotations"]
        raw = self.package(site, self.save(site, self.request(site)))
        self.assertEqual(self.attached(archive.decode(raw)), [whole])

    def test_the_reader_binds_the_names_to_their_revision(self):
        site = self.site()
        self.name(site, labels=site.ends)
        raw = self.package(site, self.save(site, self.request(site)))
        _, manifest, files = casefile.unpack(raw)
        ((name, stored),) = [(n, v) for n, v in files.items() if "/attachments/" in n]
        doc = json.loads(stored)
        (first, second) = doc["labels"]

        def forged(**changed):
            """A consistent case with another document in the place of this one."""
            other = canonical(doc | changed)
            sha = casefile.checksum(other)
            claim = json.loads(json.dumps(manifest["findings"][0]))
            claim["extensions"]["annotations"] = [sha]
            claim["dependencies"]["annotations"]["digests"] = [sha]
            kept = {n: v for n, v in files.items() if n != name}
            return casefile.encode(
                dict(manifest, findings=[claim]),
                kept | {f"findings/0/attachments/{sha}": other},
            )[1]

        stranger = dict(first, endpoint=site.ends[OTHER])
        for changed, code in (
            (dict(revision_sha256="0" * 64), "case_mismatch"),
            (dict(revision="7"), "case_mismatch"),
            (dict(labels=[stranger]), "invalid_annotations"),
            (dict(labels=[first, first]), "invalid_annotations"),
            (dict(left_out=dict(labels=-1, assets=0)), "invalid_annotations"),
            (dict(schema=topology.SCHEMA), "invalid_annotations"),
        ):
            with self.subTest(changed=changed):
                self.refused(code, case_reader.verify, forged(**changed))
        # The documented limit: nobody can see that a name is not the one in that revision.
        case_reader.verify(forged(labels=[dict(first, name="Another name"), second]))


class Certainty(Saved):
    def test_an_unverified_reply_is_visible_wherever_the_case_is(self):
        for handshake, association, reason in (
            (True, "verified", "matching_identifiers_not_causality"),
            (False, "candidate", "candidate_unverified_boundary"),
        ):
            with self.subTest(handshake=handshake):
                site = self.site(plant(handshake=handshake))
                request = self.request(site)
                expected = dict(
                    association=association, pairing_status="paired", pairing_reason=reason
                )
                for mode in casefile.MODES:
                    chosen = dict(request, mode=mode)
                    (seen,) = site.call("case-preview", chosen)["findings"]
                    self.assertEqual(seen["pairing"], expected)
                    saved = self.save(site, chosen)
                    self.assertEqual(
                        self.verified(site, self.package(site, saved))["pairing"], expected
                    )
                    row = site.call("case-list", {})["cases"][0]
                    self.assertEqual(row["findings"][0]["pairing"], expected)

    def test_the_certainty_has_to_be_that_of_the_evidence(self):
        site = self.site(plant(handshake=False))
        for mode in casefile.MODES:
            saved = self.save(site, self.request(site, mode=mode))
            _, manifest, files = casefile.unpack(self.package(site, saved))
            (claim,) = manifest["findings"]
            for pairing in (
                dict(claim["pairing"], pairing_reason="matching_identifiers_not_causality"),
                dict(claim["pairing"], pairing_status="ambiguous"),
                dict(claim["pairing"], association="certain"),
                dict(claim["pairing"], association="verified"),
                dict(pairing_status="paired"),
                None,
            ):
                changed = dict(manifest, findings=[dict(claim, pairing=pairing)])
                self.refused(
                    "case_mismatch", case_reader.verify, casefile.encode(changed, files)[1]
                )

    def test_a_case_from_before_says_that_it_has_to_be_saved_again(self):
        site = self.site()
        saved = self.save(site, self.request(site))
        _, manifest, files = casefile.unpack(self.package(site, saved))
        (claim,) = manifest["findings"]
        del claim["pairing"]
        identity, raw = casefile.encode(manifest, files)
        self.assertEqual(
            self.refused("case_older_format", case_reader.verify, raw).action, "save_case_again"
        )
        (site.workspace.repo.path / "cases" / (identity + ".zip")).write_bytes(raw)
        rows = {r["manifest_sha256"]: r for r in site.call("case-list", {})["cases"]}
        self.assertTrue(rows[identity]["older"])
        self.assertNotIn("damaged", rows[identity])
        self.assertNotIn("older", rows[saved["manifest_sha256"]])

        # It is no damage. A backup has it, and so has what is made from the backup.
        source, folder = site.workspace.repo.path.parent, site.root / "backups"
        folder.mkdir()
        for destination in (folder / "one", folder / "two"):
            backup.transfer(source, destination, binary().parent)
            copy = Workspace(destination, destination, binary().parent)
            found = copy.call("verify-workspace", {})
            self.assertEqual((found["intact"], found["older_cases"]), (True, 1))
            source = destination
        # But it is still checked as far as this version can.
        path = source / "investigation/cases" / (identity + ".zip")
        path.write_bytes(raw.replace(b"192.0.2.2", b"192.0.2.3"))
        found = copy.call("verify-workspace", {})
        self.assertEqual((found["intact"], found["older_cases"]), (False, 0))
        self.assertEqual([row["item"] for row in found["items"]], [f"cases/{identity}.zip"])


if __name__ == "__main__":
    unittest.main()
