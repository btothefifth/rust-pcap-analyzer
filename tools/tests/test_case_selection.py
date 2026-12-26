"""Which session a case may be made of: any one that is in the snapshot, and no other."""

import unittest

from tools.desktop.investigation import archive, basis, case_reader, case_writer, casefile
from tools.desktop.investigation.common import Problem, digest
from tools.tests.captures import Plant, Site
from tools.tests.test_parts import small
from tools.tests.test_rotation_store import Rotation

MANY = 120


def crowd(count=MANY):
    """Many short connections. Each reads a value of its own from one server."""
    found = Plant()
    for n in range(count):
        found.connect(n, client=f"192.0.2.{10 + n % 4}").read(n, 100, 1000 + n).close(n)
    return found


class Cases(unittest.TestCase):
    def refused(self, artifact, site, selection, code="case_selection", **more):
        with self.assertRaises(Problem) as caught:
            self.save(site, selection, **more)
        self.assertEqual((caught.exception.code, caught.exception.artifact), (code, artifact))
        return caught.exception

    def save(self, site, selection, **more):
        request = dict(snapshot=site.pin, selections=[selection], include_raw_bytes=True)
        return site.call("case-export", request | more)

    def selection(self, site, link):
        bundles = site.call("open", dict(snapshot=site.pin, link=link))["bundles"]
        return dict(link=link, bundle_sha256=bundles[0]["bundle_sha256"])

    def claim(self, site, saved):
        """What the stored case says of its finding, once it was checked again."""
        raw = (site.workspace.repo.path / "cases" / f"{saved['manifest_sha256']}.zip").read_bytes()
        (checked,) = case_reader.verify(raw, call=site.workspace.native, root=site.root)["findings"]
        self.assertEqual(checked["reproduction"], "reproduced")
        return casefile.unpack(raw)[1]["findings"][0]


class AnySession(Cases):
    def setUp(self):
        self.site = Site(self, {("crowd.pcap", "tap"): crowd()})

    def pages(self, operation, name, **request):
        rows, cursor = [], {}
        while True:
            request |= dict(snapshot=self.site.pin)
            page = self.site.call(operation, request | cursor)
            rows += page[name]
            if page["next_cursor"] is None:
                return rows
            cursor = dict(cursor=page["next_cursor"])

    def test_a_session_after_the_first_hundred_becomes_a_case(self):
        rows = self.pages("query", "sessions")
        self.assertEqual(len(rows), MANY)
        for row in (rows[100], rows[-1], rows[0]):
            claim = self.claim(
                self.site, self.save(self.site, self.selection(self.site, row["link"]))
            )
            self.assertEqual(claim["link"], row["link"])
            # Nobody said how they came to it, and the case does not make that up.
            self.assertIsNone(claim["query"])
            self.assertIsNone(claim["query_sha256"])

    def test_the_search_of_a_person_is_kept_and_decides_nothing(self):
        listed = self.pages("query", "sessions", transport="tcp", limit=60)[-1]
        found = self.pages(
            "search-sessions",
            "rows",
            where=dict(responder_port=502),
            sort=dict(field="first_ns", direction="desc"),
        )[-1]
        pin = self.site.pin
        for link, query in (
            (listed["link"], dict(snapshot=pin, transport="tcp", limit=60)),
            (
                found["link"],
                dict(operation="search-sessions", snapshot=pin, where=dict(responder_port=502)),
            ),
            # Whether the search shows the session is not asked.
            (listed["link"], dict(snapshot=pin, transport="udp")),
        ):
            selection = self.selection(self.site, link)
            claim = self.claim(self.site, self.save(self.site, dict(selection, query=query)))
            self.assertEqual(claim["query"], query)
            self.assertEqual(claim["query_sha256"], digest(query))

    def test_a_row_of_a_register_search_becomes_a_case(self):
        where = dict(value=1000 + MANY - 1)
        (row,) = self.site.search(where=where)["rows"]
        self.assertIn(
            row["session"], [r["identity"] for r in self.pages("query", "sessions")[100:]]
        )
        query = dict(operation="search-transactions", snapshot=self.site.pin, where=where)
        selection = dict(
            link=dict(snapshot=self.site.pin, input=self.input(), session=row["session"]),
            bundle_sha256=row["bundle_sha256"],
            analysis_key=row["analysis_key"],
            query=query,
        )
        claim = self.claim(self.site, self.save(self.site, selection))
        self.assertEqual((claim["link"], claim["query"]), (selection["link"], query))

    def input(self):
        ((key, _),) = self.site.workspace.repo.load()["inputs"].items()
        return key

    def test_what_is_not_in_the_snapshot_is_refused(self):
        first = self.pages("query", "sessions")[0]["link"]
        selection = self.selection(self.site, first)

        def wrong(**changed):
            return dict(selection, link=first | changed)

        self.refused("session", self.site, wrong(session="0" * 64))
        self.refused("link", self.site, wrong(snapshot="0" * 64), "snapshot_mismatch")
        self.refused("input", self.site, wrong(input="0" * 64), "snapshot_mismatch")
        for part, artifact, code in (
            (dict(first="1", last="9"), "part", "case_selection"),
            (dict(first="90", last="99"), "part", "case_selection"),
            (dict(first="2", last="1"), "replay-job", "invalid_replay_job"),
            (dict(first="1; id", last="2"), "replay-job", "invalid_replay_job"),
        ):
            self.refused(artifact, self.site, wrong(part=part), code)
        # A session of another input is not in this one, although the snapshot has it.
        (self.site.sources / "other.pcap").write_bytes(Plant().connect("z").read("z").pcap())
        self.site.call("import", dict(path="other.pcap"))
        self.site.pin = self.site.call("refresh", {})["snapshot"]
        rows = self.pages("query", "sessions")
        links = {row["link"]["input"]: row["link"] for row in rows}
        self.assertEqual(len(links), 2)
        one, other = links.values()
        for link, session in ((one, other["session"]), (other, one["session"])):
            crossed = dict(selection, link=dict(link, session=session))
            self.refused("session", self.site, crossed)

    def test_a_search_that_is_none_is_refused(self):
        link = self.pages("query", "sessions")[0]["link"]
        selection, pin = self.selection(self.site, link), self.site.pin
        for query, artifact, code in (
            (dict(snapshot="0" * 64), "query", "snapshot_mismatch"),
            (dict(snapshot=pin, input="0" * 64), "query", "case_selection"),
            (
                dict(operation="search-transactions", snapshot=pin, selector=dict(input="0" * 64)),
                "query",
                "case_selection",
            ),
            (dict(snapshot=pin, text="anything"), "query", "invalid_request"),
            (dict(snapshot=pin, operation="import"), "query", "invalid_request"),
            (
                dict(snapshot=pin, transport="tcp" * case_writer.QUERY_LIMIT),
                "query",
                "invalid_request",
            ),
            (dict(snapshot=pin, transport="any"), "transport", "invalid_request"),
        ):
            with self.subTest(query=str(query)[:80]):
                self.refused(artifact, self.site, dict(selection, query=query), code)


class PartOfASession(Cases):
    def test_a_part_of_a_long_session_after_the_first_hundred(self):
        plant = crowd()
        plant.connect("long", client="192.0.2.200")
        for n in range(60):
            plant.read("long", 100, 5000 + n)
        site = Site(self, {("crowd.pcap", "tap"): plant})
        with small():
            (row,) = site.search(where=dict(value=5055))["rows"]
        opened = site.call(
            "open-job",
            dict(snapshot=site.pin, key=row["analysis_key"], bundle_sha256=row["bundle_sha256"]),
        )
        link = opened["link"]
        self.assertGreater(int(link["part"]["first"]), 1)
        selection = dict(
            link=link, bundle_sha256=row["bundle_sha256"], analysis_key=row["analysis_key"]
        )
        self.assertEqual(self.claim(site, self.save(site, selection))["link"], link)
        held = basis.packets(
            site.workspace.repo.open_snapshot(site.workspace.repo.load(), site.pin)[1][
                link["input"]
            ],
            link["session"],
        )
        self.assertEqual(held, 3 + 2 * 60)
        beyond = dict(first=link["part"]["first"], last=str(held + 1))
        problem = self.refused(
            "part",
            site,
            dict(link=dict(link, part=beyond), bundle_sha256=row["bundle_sha256"]),
        )
        self.assertEqual(problem.details, dict(packets=str(held)))


class OfARotation(Cases, Rotation):
    count = 3

    def refused(self, *args, **options):
        return Cases.refused(self, *args, **options)

    def setUp(self):
        super().setUp()
        plant, self.raw = Plant(), []
        for file in range(self.count):
            for n in range(60):
                name = file, n
                plant.connect(name, client=f"192.0.2.{10 + n % 4}").read(name, 100, n).close(name)
            self.raw.append(plant.pcap())
            plant.records = []

    def test_a_session_is_looked_up_in_the_files_of_its_snapshot(self):
        self.supply(1, 2, 3)
        early = self.add(2)
        old = {r["identity"] for r in self.sessions(early)}
        late = self.add(3)
        rows = self.sessions(late)
        self.assertEqual((len(old), len(rows)), (120, 180))
        selection = self.selection(self.site, rows[-1]["link"])
        self.assertEqual(
            self.claim(self.site, self.save(self.site, selection))["link"], rows[-1]["link"]
        )
        # The earlier version of the rotation did not have it yet.
        self.site.pin = early
        new = next(r["link"] for r in rows if r["identity"] not in old)
        self.refused("session", self.site, dict(selection, link=dict(new, snapshot=early)))
        kept = next(dict(r["link"], snapshot=early) for r in rows if r["identity"] in old)
        self.save(self.site, self.selection(self.site, kept))

    def sessions(self, pin):
        rows, cursor = [], {}
        while cursor is not None:
            page = self.site.call("query", dict(snapshot=pin, **cursor))
            rows += page["sessions"]
            following = page["next_cursor"]
            cursor = dict(cursor=following) if following else None
        return rows


class Recorded(Cases):
    def test_the_reader_checks_the_digest_of_a_recorded_search(self):
        site = Site(self, {("one.pcap", "tap"): crowd(1)})
        (row,) = site.call("query", dict(snapshot=site.pin))["sessions"]
        selection = self.selection(site, row["link"])
        saved = self.save(site, dict(selection, query=dict(snapshot=site.pin)))
        path = site.workspace.repo.path / "cases" / (saved["manifest_sha256"] + ".zip")
        self.assertLess(len(path.read_bytes()), archive.MAX_PACKAGE)
        _, manifest, files = casefile.unpack(path.read_bytes())
        (claim,) = manifest["findings"]
        other = dict(snapshot="0" * 64)
        for changed in (
            dict(query=None),
            dict(query_sha256=None),
            dict(query=dict(snapshot=site.pin, transport="tcp")),
            dict(query=other, query_sha256=digest(other)),
        ):
            with self.subTest(changed=changed), self.assertRaises(Problem) as caught:
                forged = casefile.encode(dict(manifest, findings=[claim | changed]), files)[1]
                case_reader.verify(forged)
            self.assertEqual(caught.exception.code, "case_mismatch")


if __name__ == "__main__":
    unittest.main()
