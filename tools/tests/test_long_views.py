"""The quality view, the topology and the process timeline of connections that are too long for
one replay say the same as for one that is not."""

import json
import random
import struct
import unittest
from collections import Counter
from ipaddress import ip_address
from unittest.mock import patch

from scripts.fixture_builder import ethernet, ipv4, modbus_adu
from tools.desktop.investigation import (
    case_reader,
    casefile,
    job_key,
    quality,
    quality_evidence,
    semantic_search,
    timeline_service,
)
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import (
    ACK,
    CLIENT,
    RST,
    SECOND,
    SERVER,
    START,
    Plant,
    Site,
    open_all,
    register,
    register_map,
)
from tools.tests.test_parts import late, small

LOST = (10, 33, 34)


def plant(polls=60, bulk=False):
    """One long connection with some lost packets, and a short one."""
    built = Plant().connect("a").connect("b", client="192.0.2.9")
    if bulk:
        built.connect("bulk", client="192.0.2.10", service=443)
    for n in range(polls):
        built.at(1 + n).read("a", 100, 1000 + n, lost=[n % 2] if n in LOST else [])
        if bulk:
            built.send("bulk", 1, b"\xee" * 200)
    return built.read("b", 7, 7).close("a").close("b")


def schema(name, version=1):
    return Validator(read(ROOT / f"docs/schemas/{name}.v{version}.schema.json"))


def damaged(seed, quiet=0):
    """A connection with bursts of lost packets, which may have begun before the capture. In the
    middle of it the two sides can only tell each other so many times that they are there."""
    rng = random.Random(seed)
    built, burst = Plant().connect("a"), 0
    for n in range(120):
        if n == 60:
            for side in range(quiet):
                built.send("a", side % 2, flags=ACK)
        if rng.random() < 0.06:
            burst = rng.choice([1, 1, 2, 5, 25, 45])
        lost = rng.choice([[0], [1], [0, 1]]) if burst else []
        burst = max(0, burst - 1)
        built.at(1 + n).read("a", 100, 1000 + n, lost=lost, tid=rng.choice([None, 0]))
    built.close("a")
    if rng.random() < 0.5:
        del built.records[:5]
    if rng.random() < 0.3:
        del built.records[-4:]
    return built


class Findings(unittest.TestCase):
    def test_each_observation_is_told_once_whatever_the_parts(self):
        def about(row):
            packets = tuple(map(tuple, row["packets"]))
            return row["metric"], row["reason"], row.get("direction"), packets, row.get("length")

        for seed in range(4):
            site = Site(self, {("x.pcap", "local"): damaged(seed)})
            workspace = site.workspace
            snapshot, inputs = workspace.repo.open_snapshot(workspace.repo.load(), site.pin)
            ((_, data),) = inputs.items()
            ((session, _),) = semantic_search.sessions(data).items()

            def observed(part=None, data=data, session=session, snapshot=snapshot, ws=workspace):
                job = job_key.envelope(snapshot, data, session, part=part)
                self.assertEqual(ws.replays.jobs.run(job)["state"], "complete")
                return Counter(map(about, quality_evidence.observe(ws.replays.opened(job)[1])))

            site.search()
            # The view tells lost bytes, because they can lie between two parts.
            whole = Counter({row: n for row, n in observed().items() if row[0] != "stream.gap"})
            self.assertGreater(len(whole), 3)
            for size in (40, 70):
                with self.subTest(seed=seed, size=size), small(size):
                    site.search()
                    found = Counter()
                    for part in workspace.parts.plan(data, [session])[0]:
                        found += observed(part.inputs())
                    self.assertEqual(set(found.values()), {1})
                    # A part can match requests that are ambiguous in the whole connection.
                    self.assertLessEqual({row[0] for row in found - whole}, {"inferred_loss"})
                    # A request at the very end may have lost its response in the next part.
                    self.assertLessEqual((whole - found).total(), 1)

    def test_a_packet_that_was_left_out_is_told_once(self):
        # Some packets could belong to two connections, for example late ones of a connection whose
        # ports are used again, and part of an IP packet can come without its ports.
        # They are in no connection, and the parts of a long one name them.
        reused, broken = Plant().connect("a"), Plant().connect("a")
        ends = [ip_address(name).packed for name in (CLIENT, SERVER)]
        for n in range(60):
            reused.at(1 + n).read("a", 100, n)
            broken.at(1 + n).read("a", 100, n)
            if n % 7 == 3:
                broken.frame(ethernet(ipv4(bytes(16), 6, *ends, fragment=2)))
        reused.send("a", 1, flags=RST)
        late = reused.records[103:107]
        reused.connect("again", port=42000, sequence=(1500, 5500)).read("again", 100, 7)
        reused.records.extend((reused.now, *packet[1:]) for packet in late)
        # A fragment can have a message of its connection, so it is a loss.
        for reason, built, count, outcomes in (
            ("ambiguous_excluded", reused, 8, dict(answered=61)),
            ("fragment_unassigned", broken, 8, dict(answered=4, candidate=56)),
        ):
            site = Site(self, {("x.pcap", "local"): built})
            ws = site.workspace
            snapshot, inputs = ws.repo.open_snapshot(ws.repo.load(), site.pin)
            ((_, data),) = inputs.items()
            told = []
            for size in (10_000, 40, 30):
                with self.subTest(reason, size=size), small(size):
                    found = site.search(page_size=200)
                    self.assertEqual(found["counts"]["evaluated"], found["counts"]["candidates"])
                    self.assertEqual(Counter(row["outcome"] for row in found["rows"]), outcomes)
                    left = Counter(
                        (link["session"], link["frame"])
                        for row in quality.build(ws, snapshot, data)["rows"]
                        if row["reason"] == reason
                        for link in row["links"]
                        if "session" in link
                    )
                    self.assertEqual(sorted(left.values()), [1] * count)
                    told.append(left)
            self.assertEqual(told, told[:1] * 3)

    def test_the_first_part_that_shows_a_place_tells_it(self):
        rng = random.Random(5)
        for _ in range(60):
            places = [(member, frame) for member in range(3) for frame in range(40)]
            left = set(rng.sample(places, 30))
            shown = [at for at in places if at not in left and at[1]]
            cuts = sorted({0, len(shown), *rng.sample(range(1, len(shown)), 3)})
            told, before = Counter(), 0
            for start, end in zip(cuts, cuts[1:], strict=False):
                # Each shows some more packets on both sides.
                first = max(0, start - rng.randrange(12))
                last = max(before, min(len(shown), end + rng.randrange(12)))
                part = dict(
                    first=str(start + 1),
                    continues=last < len(shown),
                    previous_last_frame=str(max(0, before - first)),
                )
                packets = [dict(origin=dict(member=m, frame=str(n))) for m, n in shown[first:last]]
                share = quality_evidence._Share(dict(part=part, packets=packets))
                for at in left | {(member, 0) for member in range(3)}:
                    if (first == 0 or at > shown[first]) and (
                        last == len(shown) or at <= shown[last - 1]
                    ):
                        told[at] += share.holds("ambiguous_excluded", [(at[0], str(at[1]))])
                before = last
            self.assertEqual(set(told.values()), {1})


class Views(unittest.TestCase):
    def site(self, built=None, packets=40):
        limit = small(packets)
        limit.start()
        self.addCleanup(limit.stop)
        self.request = {}
        site = Site(
            self,
            {("x.pcap", "local"): built or plant()},
            model=register_map(register("setpoint", 100)),
        )
        self.request = dict(snapshot=site.pin)
        return site

    def quality(self, site):
        """The view, and what replays say in it."""
        rows, cursor = [], {}
        while cursor is not None:
            found = site.call("quality", dict(self.request, **cursor))
            self.assertEqual(schema("quality-view").errors(found), [])
            rows += found["rows"]
            cursor = found["next_cursor"] and dict(cursor=found["next_cursor"])
        metrics = ("stream.gap", "stream.conflict", "coverage.boundary", "extent", "inferred_loss")
        return found, [row for row in rows if row["metric"] in metrics]

    def test_the_quality_view_has_what_searches_decoded(self):
        def losses(rows):
            return Counter(
                (row["metric"], row["reason"], row["bin_start_ns"], str(row["count"]))
                for row in rows
            )

        whole = self.site(packets=10_000)
        whole.search()
        view, expected = self.quality(whole)
        self.assertEqual((view["replay"]["replayed"], view["replay"]["partly_replayed"]), (2, 0))
        site = self.site()
        view, rows = self.quality(site)
        self.assertEqual((view["replay"]["replayed"], view["replay"]["not_replayed"]), (0, 2))
        # Only the parts of a short time are decoded.
        window = dict(time_ns=[str(START + 30 * SECOND), str(START + 36 * SECOND)])
        site.search(selector=window)
        view, rows = self.quality(site)
        self.assertEqual(view["replay"]["partly_replayed"], 1)
        self.assertIn("partly_replayed", {row["reason"] for row in rows})
        self.assertIn("missing_capture_bytes", {row["reason"] for row in rows})
        site.search()
        view, rows = self.quality(site)
        self.assertEqual((view["replay"]["replayed"], view["replay"]["partly_replayed"]), (2, 0))
        self.assertEqual(losses(rows), losses(expected))
        manifests = view["replay"]["manifests"]
        self.assertGreater(sum("part" in item for item in manifests), 3)
        self.assertEqual(len({item["session"] for item in manifests}), 2)

    def test_lost_bytes_are_the_same_whatever_the_parts(self):
        def packets(row):
            return {(link.get("member"), link.get("frame")) for link in row["links"]}

        for seed, quiet in (*((seed, 0) for seed in range(6)), (0, 200), (3, 200)):
            told = []
            for size in (10_000, 40, 70):
                with small(size):
                    site = Site(self, {("x.pcap", "local"): damaged(seed, quiet)})
                    self.request = dict(snapshot=site.pin)
                    site.search()
                    _, rows = self.quality(site)
                    gaps = [row for row in rows if row["metric"] == "stream.gap"]
                    timeline = site.call("timeline", self.request)
                for link in (link for row in gaps for link in row["links"]):
                    self.assertIn("analysis_key", link)
                told.append(
                    (
                        sorted(
                            [row["bin_start_ns"], row["direction"], row["length"], packets(row)]
                            for row in gaps
                        ),
                        sorted(
                            [str(row["time"]["unix_ns"]), row["reason"]]
                            for row in timeline["rows"]
                            if row["kind"] == "undecoded"
                        ),
                        sorted(
                            [str(band["from_ns"]), str(band["to_ns"])]
                            for band in timeline["bands"]
                            if band["reason"] == "missing_capture_bytes"
                        ),
                    )
                )
            with self.subTest(seed=seed, quiet=quiet):
                self.assertGreater(len(told[0][0]), 0)
                self.assertEqual(told[1], told[0])
                self.assertEqual(told[2], told[0])

    def test_a_late_reply_to_a_write_confirms_it_once(self):
        for by, distant in ((25, set()), (60, {13, 41})):
            told = []
            for size in (10_000, 33):
                with small(size):
                    site = Site(self, {("x.pcap", "local"): late(by)})
                    self.request = dict(snapshot=site.pin)
                    site.search()
                    timeline = site.call("timeline", self.request)
                self.assertEqual(schema("process-timeline").errors(timeline), [])
                rows = {row["id"]: row for row in timeline["rows"]}
                told.append(
                    {
                        rows[item["write"]]["address"]: [
                            (event["status"], rows[event["row"]]["reason"])
                            for event in item["events"]
                        ]
                        for item in timeline["history"]
                    }
                )
            whole, parts = told
            self.assertEqual(len(whole), 30)
            self.assertEqual({len(events) for events in whole.values()}, {2})
            # A part that shows only the reply does not know which words were written.
            unconfirmed = [("requested", None), ("unconfirmed", "response_in_a_later_part")]
            with self.subTest(by=by):
                self.assertEqual(parts, whole | dict.fromkeys(distant, unconfirmed))

    def test_it_does_not_say_that_a_write_has_no_reply_if_nobody_can_know(self):
        """Two writes in two parts have one number, and get their replies in a later part. A
        third gets none."""
        writes = [modbus_adu(struct.pack(">BHH", 6, 900 + n, n), 7 + n // 2) for n in range(3)]
        built = Plant().connect("a")
        for n in range(150):
            built.at(1 + n)
            if n in (10, 50, 90):
                built.send("a", 0, writes[n // 40])
            if n == 130:
                for write in writes[:2]:
                    built.send("a", 1, write)
            built.read("a", n, n, tid=100 + n)
        with small(33):
            site = Site(self, {("x.pcap", "local"): built.close("a")})
            timeline = site.call("timeline", dict(snapshot=site.pin))
        reasons = {
            row["address"]: row["reason"]
            for row in timeline["rows"]
            if row["kind"] == "write_unconfirmed"
        }
        unknown, ended = "response_may_be_missing", "no_response_before_the_connection_ended"
        self.assertEqual(reasons, {900: unknown, 901: unknown, 902: ended})

    def test_one_session_with_too_much_to_say_costs_no_other(self):
        site = self.site()
        site.search()
        with patch("tools.desktop.investigation.quality_replay._PARTS", 2000):
            view, rows = self.quality(site)
        self.assertEqual({row["reason"] for row in rows}, {"too_many_findings"})
        self.assertEqual(len(view["replay"]["manifests"]), 1)

    def test_the_topology_knows_the_protocol(self):
        site = self.site()

        def edges():
            graph = site.call("topology", dict(self.request))
            return Counter((edge["protocol"], edge["initiator_basis"]) for edge in graph["edges"])

        self.assertEqual({protocol for protocol, _ in edges()}, {"undecided"})
        site.search()
        self.assertEqual({protocol for protocol, _ in edges()}, {"modbus"})

    def test_the_topology_stays_the_same_when_results_make_room(self):
        site = self.site(plant().connect("c", client="192.0.2.11").read("c", 5, 5))
        found = Counter(row["session"] for row in site.search(page_size=200)["rows"])

        def graph(**request):
            return site.call("topology", dict(self.request, **request))

        def look():
            """Every edge, after a look at the transactions of the session behind it."""
            bases = {}
            for edge in graph()["edges"]:
                (session,) = graph(edge=edge["link"])["sessions"]
                rows, offset = [], 0
                while offset is not None:
                    page = graph(
                        edge=edge["link"], link=session["link"], page_size=25, offset=offset
                    )
                    self.assertLessEqual(len(page["rows"]), 25)
                    rows += page["rows"]
                    offset = page["next_offset"]
                self.assertEqual(len({row["id"] for row in rows}), len(rows))
                self.assertEqual({row["session"] for row in rows}, {session["link"]["session"]})
                self.assertEqual(len(rows), found[session["link"]["session"]])
                link = dict(session["link"], **{k: rows[-1][k] for k in ["part"] if k in rows[-1]})
                pins = {name: rows[-1][name] for name in ("analysis_key", "bundle_sha256")}
                pins.update(references=[rows[-1]["value_reference"]], bases=["source_records"])
                checked = site.call("evidence", dict(self.request, link=link, **pins))
                self.assertEqual({r["outcome"] for r in checked["results"]}, {"verified"})
                bases[edge["initiator_basis"], session["parts"] > 0] = edge["link"]
            return bases

        before = look()
        self.assertGreater(max(found.values()), 50)
        self.assertEqual(
            before.keys(),
            {
                ("first_observed_sender", True),
                # One of these also ends in the capture.
                ("opening_syn", False),
            },
        )
        jobs = site.workspace.replays.jobs
        for folder in list(jobs.results.iterdir()):
            jobs.forget(folder.name)
        # As after a restart of the program.
        site.workspace._graph_view = None
        site.workspace.replays.opening_proofs.clear()
        self.assertEqual(look(), before)

    def test_parts_that_no_search_of_this_snapshot_decoded(self):
        site = self.site()
        site.call("timeline", dict(self.request))
        site.workspace.parts.known.clear()
        view, _ = self.quality(site)
        self.assertEqual((view["replay"]["replayed"], view["replay"]["partly_replayed"]), (2, 0))
        graph = site.call("topology", dict(self.request))
        self.assertEqual({edge["protocol"] for edge in graph["edges"]}, {"modbus"})

    def test_a_timeline_has_all_of_it(self):
        def content(report):
            return [
                [row["kind"], row["time"], row["raw_words"], row["address"], row["reason"]]
                for row in report["rows"]
            ]

        whole = self.site(packets=10_000).call("timeline", dict(self.request))
        self.assertEqual(len(whole["jobs"]), 2)
        site = self.site()
        report = site.call("timeline", dict(self.request))
        self.assertEqual(schema("process-timeline").errors(report), [])
        self.assertGreater(len(report["jobs"]), 4)
        self.assertCountEqual(content(report), content(whole))
        self.assertEqual(len(report["series"]), len(whole["series"]))
        # The page opens the replay of a point.
        parts = 0
        for row in (
            report["rows"][1],
            report["rows"][-1],
            report["rows"][len(report["rows"]) // 2],
        ):
            place = {key: row[key] for key in ("session", "part") if key in row}
            opened = site.call("open-job", dict(self.request, key=row["analysis_key"], **place))
            self.assertIn(row["bundle_sha256"], [b["bundle_sha256"] for b in opened["bundles"]])
            parts += "part" in row
        self.assertGreater(parts, 1)
        self.assertEqual(report["omitted"], [])

    def test_a_short_time_of_it_becomes_a_case(self):
        site = self.site(plant(150))
        window = [str(START + 30 * SECOND), str(START + 36 * SECOND)]
        request = dict(self.request, selector=dict(time_ns=window))
        # What a timeline says about the quality depends on what is decoded, so all is.
        whole = site.call("timeline", dict(self.request))
        report = site.call("timeline", request)
        self.assertGreater(len(report["rows"]), 3)
        self.assertLess(len(report["jobs"]), len(whole["jobs"]) / 2)
        receipt = site.call("timeline-case", request)
        raw = (site.workspace.budget.root / receipt["file"]).read_bytes()
        checked = case_reader.verify(
            raw, receipt["manifest_sha256"], call=site.workspace.native, root=site.root
        )
        del report["edges"]
        self.assertEqual(canonical(checked["timeline"]), canonical(report))
        self.assertEqual({f["reproduction"] for f in checked["findings"]}, {"reproduced"})

    def test_one_transaction_of_it_becomes_a_case(self):
        site = self.site()
        found = site.search(page_size=200, order="latest")
        row = next(row for row in found["rows"] if row["address"] == 100)
        key, sha = row["analysis_key"], row["bundle_sha256"]
        opened = site.call("open-job", dict(self.request, key=key, bundle_sha256=sha))
        self.assertGreater(int(opened["link"]["part"]["first"]), 40)
        item = dict(link=opened["link"], analysis_key=key, bundle_sha256=sha)
        case = dict(self.request, selections=[item], include_raw_bytes=True)
        receipt = site.call("case-export", case)
        raw = (site.workspace.budget.root / receipt["file"]).read_bytes()
        _, manifest, files = casefile.unpack(raw, receipt["manifest_sha256"])
        bundle = next(json.loads(files[name]) for name in files if name.endswith("bundle.json"))
        values = [f["value"] for f in bundle["fields"] if f["name"] == "register_u16"]
        self.assertEqual(values, [row["value"]])
        self.assertEqual(manifest["findings"][0]["link"], opened["link"])
        # The numbers of its transactions start again in each part.
        whole = {k: v for k, v in opened["link"].items() if k != "part"}
        with self.assertRaises(Problem):
            site.call("case-export", dict(case, selections=[dict(item, link=whole)]))

    def test_a_check_says_that_the_start_of_a_part_is_declared(self):
        """What the packets before the part showed is not in the case."""
        polls = Plant().connect("a")
        for n in range(100):
            polls.at(1 + n).read("a", 100, n)
        site = self.site(polls.close("a"))
        rows = site.search(page_size=200)["rows"]
        for row, declared in ((rows[0], False), (rows[-1], True)):
            place = dict(key=row["analysis_key"], bundle_sha256=row["bundle_sha256"])
            link = site.call("open-job", dict(self.request, **place))["link"]
            self.assertEqual("start" in link["part"], declared)
            item = dict(
                link=link, analysis_key=row["analysis_key"], bundle_sha256=row["bundle_sha256"]
            )
            receipt = site.call(
                "case-export", dict(self.request, selections=[item], include_raw_bytes=True)
            )
            raw = (site.workspace.budget.root / receipt["file"]).read_bytes()
            (checked,) = case_reader.verify(raw, receipt["manifest_sha256"])["findings"]
            self.assertEqual(checked["pairing"]["association"], "verified")
            self.assertIs(checked["declared_start"], declared)

    def test_a_long_transfer_is_named_and_left_out(self):
        site = self.site(plant(bulk=True))
        report = site.call("timeline", dict(self.request))
        self.assertEqual([row["reason"] for row in report["omitted"]], ["no_modbus_sign"])
        self.assertEqual(schema("process-timeline").errors(report), [])
        # All others are read. One reply is lost, and two have lost their request.
        kinds = Counter(row["kind"] for row in report["rows"] if row["kind"] != "change_observed")
        self.assertEqual(kinds["value_reported"] + kinds["value_candidate"], 58)
        self.assertEqual(kinds["raw_value"], 2)

    def test_more_parts_than_a_timeline_takes(self):
        site = self.site()
        with (
            patch.object(timeline_service, "MAX_REPLAYS", 3),
            self.assertRaises(Problem) as caught,
        ):
            site.call("timeline", dict(self.request))
        self.assertEqual(caught.exception.code, "timeline_limit")
        self.assertEqual(caught.exception.details["field"], "replays")


class Exports(unittest.TestCase):
    """An evidence export has what searches decoded of a long connection, with links to it."""

    site = Views.site

    def export(self, site, **query):
        receipt = site.call("evidence-export", dict(self.request, **query))
        found = site.call("read-evidence-export", dict(sha256=receipt["sha256"], format="json"))
        self.assertEqual(schema("evidence-export", 2).errors(found), [])
        for row in found["rows"]:
            for name in ("link", "value_link"):
                if token := row.get(name):
                    self.assertEqual(schema("evidence-link").errors(token), [])
        return found

    def same(self, site, found, **query):
        """The export has the rows and the coverage of a search that decodes nothing."""

        def kind(name):
            return [row["record"] for row in found["rows"] if row["kind"] == name]

        rows, cursor = [], {}
        while cursor is not None:
            page = site.search("available", page_size=200, **query, **cursor)
            rows += page["rows"]
            cursor = page["next_cursor"] and dict(cursor=page["next_cursor"])
        for got, expected in ((kind("transaction"), rows), (kind("coverage"), page["sessions"])):
            self.assertCountEqual(map(canonical, got), map(canonical, expected))
        return len(rows)

    def test_it_has_what_a_search_finds(self):
        site = self.site()
        self.assertEqual(self.same(site, self.export(site)), 0)
        site.search()
        found = self.export(site, kinds=["transaction", "coverage"])
        self.assertGreater(self.same(site, found), 50)
        # Three polls of the long connection lost packets.
        self.assertEqual(
            found["decoding"],
            dict(complete=1, incomplete=1, partial=0, pending=0, pending_modbus=0),
        )
        parts = {canonical(row["link"].get("part")) for row in found["rows"] if "value_link" in row}
        self.assertGreater(len(parts), 3)

    def test_a_connection_of_which_some_parts_are_decoded(self):
        site = self.site()
        window = [str(START + 30 * SECOND), str(START + 36 * SECOND)]
        site.search(selector=dict(time_ns=window))
        found = self.export(site)
        self.assertGreater(self.same(site, found), 3)
        self.assertEqual(
            found["decoding"],
            dict(complete=1, incomplete=0, partial=1, pending=0, pending_modbus=0),
        )
        # Nothing is missing from that time.
        short = self.export(site, time_ns=window)
        self.assertEqual(
            short["decoding"],
            dict(complete=1, incomplete=1, partial=0, pending=0, pending_modbus=0),
        )
        coverage = [row["record"] for row in short["rows"] if row["kind"] == "coverage"]
        self.assertLess(len(coverage), 5)

        def times(found):
            rows = [row["record"] for row in found["rows"] if row["kind"] == "transaction"]
            return sorted(int(row["request_time_ns"] or row["response_time_ns"]) for row in rows)

        site.search()
        start, end = map(int, window)
        expected = [time for time in times(self.export(site)) if start <= time < end]
        self.assertEqual(times(short), expected)
        self.assertEqual(sum(row["matched"] for row in coverage), len(expected))
        self.assertGreater(len(expected), 3)
        early = [str(START - SECOND), str(START)]
        self.assertEqual(self.export(site, time_ns=early, kinds=["session"])["rows"], [])

    def test_a_long_transfer_says_why_it_has_no_transactions(self):
        site = self.site(plant(bulk=True))
        site.search()
        found = self.export(site)
        self.same(site, found)
        coverage = [row["record"] for row in found["rows"] if row["kind"] == "coverage"]
        self.assertEqual({row["reason"] for row in coverage}, {None, "no_modbus_sign"})
        self.assertEqual(found["decoding"]["pending"], 1)
        self.assertEqual(found["decoding"]["pending_modbus"], 0)

    def test_links_open_whatever_happened_to_the_results(self):
        site = self.site()
        site.search()
        before = self.export(site)
        jobs = site.workspace.replays.jobs
        for folder in list(jobs.results.iterdir()):
            jobs.forget(folder.name)
        # As after decoding in advance: the rows are there, and nothing says who made them.
        self.assertEqual(self.export(site), before)
        rows = [row for row in before["rows"] if row["kind"] == "transaction"]
        long = [row for row in rows if "part" in row["link"]]
        for row in (long[0], long[-1], rows[-1]):
            for name in ("link", "value_link"):
                opened = site.call("resolve-evidence-link", dict(self.request, link=row[name]))
                self.assertEqual(opened["analysis_key"], row["record"]["analysis_key"])
            self.assertEqual(opened["value"]["sha256"], row["record"]["value_reference"])
        # The other parts are not opened by it.
        link = long[0]["link"]
        for part in (long[-1]["link"]["part"], None, dict(first="1", last="99999"), "1-40"):
            token = {k: v for k, v in link.items() if k not in ("id", "part")}
            if part is not None:
                token["part"] = part
            token["id"] = digest(token)
            with self.subTest(part=part), self.assertRaises(Problem):
                site.call("resolve-evidence-link", dict(self.request, link=token))

    def test_results_say_the_same_as_the_index_of_the_search(self):
        site = self.site()
        kinds = ["transaction", "coverage"]
        open_all(site.call, site.search())
        before = self.export(site, kinds=kinds)
        catalog = site.workspace.repo.path / "search.v1"
        catalog.write_bytes(catalog.read_bytes()[: 1 << 14])
        with self.assertRaises(Problem) as problem:
            self.export(site, kinds=kinds)
        self.assertEqual(problem.exception.code, "invalid_projection")
        catalog.unlink()
        self.assertEqual(self.export(site, kinds=kinds), before)


if __name__ == "__main__":
    unittest.main()
