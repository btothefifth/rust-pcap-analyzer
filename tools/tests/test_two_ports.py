"""One line whose two directions come in on two ports of a recorder, or in two recordings.

Each test knows what was said on the line. The replies carry the number of their request, so a
wrong pair shows."""

import contextlib
import hashlib
import json
import random
import struct
import unittest

from scripts import make_fixtures as pcapng
from tools.desktop.investigation import baseline_inputs, recorder, semantic_search, unassigned
from tools.desktop.investigation.common import Problem, canonical, read
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import (
    RST,
    SECOND,
    Plant,
    Site,
    classic,
    halves,
    later,
    marked,
    open_all,
    ports,
)

RESULT = Validator(read(ROOT / "docs/schemas/search-result.v4.schema.json"))
POLLS = 20
SEED = 20261227


def talk(polls=POLLS, *, first=100, seed=SEED, client="192.0.2.1", port=42000, **options):
    """One connection with so many polls. The value of each is ten times its address."""
    chance = random.Random(seed)
    sequence = [chance.randrange(1 << 32) for _ in range(2)]
    plant = Plant(**options).connect("a", client=client, port=port, sequence=sequence)
    for n in range(first, first + polls):
        plant.read("a", n, 10 * n)
    return plant.close("a").records


def line(*sides, vlans=(), tolerance=10):
    return dict(sides=list(sides), vlans=list(vlans), tolerance_seconds=tolerance)


def cut(records, count):
    """The same packets in so many files."""
    size = -(-len(records) // count)
    return [records[n * size : (n + 1) * size] for n in range(count)]


def unnamed():
    """An interface that a recorder calls east, once more."""
    return pcapng.block(1, struct.pack("<HHI", 1, 0, 65535) + pcapng.opt(2, b"east") + bytes(4))


class TwoPorts(unittest.TestCase):
    def folder(self, files, said=None, *, pattern="t_{n}.pcapng", count=None, **changed):
        """A workspace that followed a recorder with these files to the end."""
        site = Site(self, {})
        (site.sources / "tap").mkdir()
        described = dict(
            schema=recorder.LINE_SCHEMA if said else recorder.SCHEMA,
            capture_point="tap",
            recording="run-1",
            files=pattern,
            sealed="renamed",
            **({"line": said} if said else {}),
        )
        (site.sources / "tap/recorder.json").write_bytes(canonical(described | changed))
        for name, raw in files.items():
            (site.sources / "tap" / name).write_bytes(raw)
        for _ in range(20):
            self.report = site.workspace.follow(dict(path="tap/recorder.json"))
            if not self.report["more"]:
                break
        self.assertIsNone(self.report["error"])
        self.assertIsNone(self.report["stopped_by"])
        self.assertEqual(self.report["files"], len(files) if count is None else count)
        site.pin = self.report["snapshot"]
        return site

    def said(self, *files, line=None, **options):
        """What a search finds in these files of a recorder: address, value, what became of it,
        and whether the pair is certain. No certain pair may be wrong, whatever was declared."""
        names = {f"t_{n}.pcapng": raw for n, raw in enumerate(files, 1)}
        return self.found(self.folder(names, line, **options))

    def found(self, site):
        self.search = site.search()
        self.assertEqual(list(RESULT.errors(self.search)), [])
        rows = [
            (row["address"], row["value"], row["outcome"], row["association"])
            for row in self.search["rows"]
        ]
        self.certain = [(a, v) for a, v, _, sure in rows if sure == "verified"]
        self.assertEqual([pair for pair in self.certain if pair[1] != 10 * pair[0]], [])
        return sorted(rows, key=str)

    def saved(self, site):
        """Save the evidence of the only connection as a case. What this returns checks it."""
        [row] = site.call("query", dict(snapshot=site.pin))["sessions"]
        opened = site.call("open", dict(snapshot=site.pin, link=row["link"]))["bundles"]
        chosen = dict(link=row["link"], bundle_sha256=opened[0]["bundle_sha256"])
        request = dict(snapshot=site.pin, selections=[chosen], include_raw_bytes=True)
        case = site.call("case-export", request)
        self.assertEqual(case["closures"], ["reproducible_offline"])

        def check():
            named = {k: case[k] for k in ("manifest_sha256", "pin")}
            return site.call("case-verify", named)

        return check


class Joined(TwoPorts):
    """With a declaration the two halves say the same as one port that heard all."""

    @classmethod
    def setUpClass(cls):
        cls.whole = talk()
        cls.out, cls.back = halves(cls.whole)

    def all_pairs(self, rows, polls=POLLS):
        self.assertEqual([row[0] for row in rows], list(range(100, 100 + polls)))
        self.assertEqual(len(self.certain), polls)

    def test_one_port_has_every_pair_and_two_have_none_without_a_word(self):
        self.all_pairs(self.said(ports(both=self.whole)))
        self.said(ports(east=self.out, west=self.back))
        self.assertEqual(self.certain, [])
        self.all_pairs(self.said(ports(east=self.out, west=self.back), line=line("east", "west")))
        # Which side is the first one makes no difference.
        self.all_pairs(self.said(ports(east=self.out, west=self.back), line=line("west", "east")))

    def test_each_packet_keeps_its_interface_file_and_time(self):
        """The evidence of the pairs says where each packet is, and what it says is there."""
        east, west = marked(self.out, 10), later(self.back, 0.05)
        said = line("east", "west", vlans=[[[10], []]])
        parts = [cut(one, 2) for one in (east, west)]
        in_turns = {
            f"{name}_{n}.pcap": classic(half[n])
            for name, half in zip(("east", "west"), parts, strict=True)
            for n in (0, 1)
        }
        together = {"t_1.pcapng": ports(east=east, west=west)}
        for files, pattern in ((together, "t_{n}.pcapng"), (in_turns, "{east|west}_{n}.pcap")):
            site = self.folder(files, said, pattern=pattern)
            open_all(site.call, site.search())
            # The case has both halves, and whoever has only the case makes the same pairs again.
            checked = self.saved(site)()
            self.assertEqual(checked["findings"][0]["reproduction"], "reproduced")
            self.assertEqual(checked["workspace"]["outcome"], "available")
            [path] = site.root.glob("workspace/**/export/manifest.json")
            manifest = json.loads(path.read_bytes())
            self.assertEqual(manifest["lines"], [dict(id=2, tolerance_ns=str(10 * SECOND))])
            known = {hashlib.sha256(raw).hexdigest(): (name, raw) for name, raw in files.items()}
            seen = [[], []]
            for packet in manifest["packets"]:
                origin = packet["origin"]
                name, raw = known[origin["source_sha256"]]
                side = origin["interface"] if files is together else int(name.startswith("west"))
                # The connection has the network of the first side, and that is what east says.
                self.assertEqual(packet["line"], dict(side=side + 1, vlans=[10] if side else None))
                begin = int(origin["record_offset"])
                size = struct.unpack_from("<I", raw, begin + (20 if files is together else 8))[0]
                begin += origin["data_offset"]
                seen[side].append(raw[begin : begin + size])
            for half, found in zip((east, west), seen, strict=True):
                self.assertEqual(sorted(found), sorted(raw for _, raw, _ in half))

    def test_clocks_apart(self):
        for seconds in (0.05, -0.05, 5, -5):
            for a, b in (
                (self.out, later(self.back, seconds)),
                (later(self.out, seconds), self.back),
            ):
                with self.subTest(seconds=seconds):
                    self.all_pairs(self.said(ports(east=a, west=b), line=line("east", "west")))

    def test_clocks_further_apart_than_declared(self):
        early = ports(east=self.out, west=later(self.back, -5))
        self.said(early, line=line("east", "west", tolerance=1))
        self.assertEqual(self.certain, [])

    def test_vlan_marks_on_one_side(self):
        for vlans, a, b in (
            ([[[], [20]]], self.out, marked(self.back, 20)),
            ([[[20], []]], marked(self.out, 20), self.back),
            ([[[10], [20, 30]]], marked(self.out, 10), marked(self.back, 20, 30)),
        ):
            with self.subTest(vlans=vlans):
                self.all_pairs(
                    self.said(ports(east=a, west=b), line=line("east", "west", vlans=vlans))
                )
                self.said(ports(east=a, west=b), line=line("east", "west"))
                self.assertEqual(self.certain, [])
        same = ports(east=marked(self.out, 20), west=marked(self.back, 20))
        self.all_pairs(self.said(same, line=line("east", "west")))

    def test_a_mark_of_another_network_stays_apart(self):
        """The untagged packets of the second side are not those of the first."""
        other = halves(talk(first=300, seed=1))
        a = self.out + marked(other[0], 20)
        b = marked(self.back, 20) + other[1]
        self.said(ports(east=a, west=b), line=line("east", "west", vlans=[[[], [20]]]))
        self.assertEqual(len(self.certain), POLLS)
        self.assertLess(max(self.certain)[0], 300)

    def test_ports_change_places_when_the_recorder_starts_again(self):
        out, back = (cut(half, 2) for half in (self.out, self.back))
        files = ports(east=out[0], west=back[0]), ports(west=back[1], east=out[1])
        self.all_pairs(self.said(*files, line=line("east", "west")))

    def test_two_recordings(self):
        for seconds in (0, 5, -5):
            for count in (1, 3):
                files = {}
                for name, half in (("east", self.out), ("west", later(self.back, seconds))):
                    for n, records in enumerate(cut(half, count), 7):
                        files[f"{name}_{n}.pcap"] = classic(records)
                with self.subTest(seconds=seconds, files=count):
                    said = line("east", "west")
                    site = self.folder(files, said, pattern="{east|west}_{n}.pcap")
                    self.all_pairs(self.found(site))
                    self.assertEqual(self.report["searchable_through"], f"{6 + count} west")

    def test_two_recordings_with_long_files(self):
        """Every connection has ended before the other half of its file comes."""
        records = []
        for n in range(5):
            records += later(talk(4, first=100 + 4 * n, seed=n), 600 * n)
        files = {}
        for name, half in zip(("east", "west"), halves(records), strict=True):
            files[f"{name}_1.pcap"] = classic(half)
        said = line("east", "west", tolerance=3600)
        site = self.folder(files, said, pattern="{east|west}_{n}.pcap")
        self.all_pairs(self.found(site))

    def test_lost_packets_say_the_same_as_on_one_port(self):
        chance = random.Random(SEED)
        for round_ in range(12):
            lost = set(chance.sample(range(3, len(self.whole)), 1 + round_ % 4))
            left = [r for n, r in enumerate(self.whole) if n not in lost]
            with self.subTest(lost=lost):
                whole = self.said(ports(both=left))
                out, back = halves(left)
                rows = self.said(ports(east=out, west=back), line=line("east", "west"))
                self.assertEqual(rows, whole)


class Wrong(TwoPorts):
    """No declaration may make a pair certain that nobody saw."""

    def test_two_unrelated_lines(self):
        for seed in (SEED, 1):
            one, two = talk(), talk(first=300, seed=seed)
            raw = ports(east=one, west=two)
            with self.subTest(seed=seed):
                self.said(raw)
                self.assertEqual(len(self.certain), 2 * POLLS)
                self.said(raw, line=line("east", "west"))
                self.assertEqual(self.certain, [])

    def test_parts_of_two_unrelated_lines(self):
        """Even the sequence numbers fit in the first case. Nobody could tell that."""
        one, two = talk(), talk(first=300, seed=1)
        raw = ports(east=halves(one)[0], west=halves(two)[1])
        self.said(raw, line=line("east", "west"))
        self.assertEqual(self.certain, [])

    def test_the_same_direction_twice(self):
        for whole in (True, False):
            records = talk() if whole else halves(talk())[0]
            with self.subTest(whole=whole):
                raw = ports(east=records, west=later(records, 0.0001))
                self.said(raw, line=line("east", "west"))
                self.assertEqual(self.certain, [])

    def test_equal_addresses_on_two_lines_without_a_word(self):
        out, back = halves(talk())
        others = halves(talk(first=300, seed=1))
        raw = ports(a=out, b=back, c=others[0], d=others[1])
        self.said(raw)
        self.assertEqual(self.certain, [])
        self.said(raw, line=line("a", "b"))
        self.assertEqual(sorted(self.certain), [(n, 10 * n) for n in range(100, 100 + POLLS)])
        self.said(raw, line=line("a", "d"))
        self.assertEqual(self.certain, [])


class Described(TwoPorts):
    """What a description of a recorder may say, and what becomes of it."""

    def test_an_unclear_description_is_refused(self):
        site = Site(self, {})
        good = dict(
            schema=recorder.LINE_SCHEMA,
            capture_point="tap",
            recording="run-1",
            files="t_{n}.pcapng",
            sealed="renamed",
            line=line("east", "west", vlans=[[[], [20]]]),
        )

        def load(document):
            (site.sources / "recorder.json").write_bytes(canonical(document))
            return recorder.load(site.sources, "recorder.json")

        self.assertEqual(load(good).line.tolerance_ns, 10 * SECOND)
        turns = dict(good, files="{east|west}_{n}.pcap")
        self.assertEqual(load(turns).names.sides, ("east", "west"))
        other = good["line"]
        for field, changed in (
            # Two numbers that both say what an interface is cannot both be a side.
            ("line_sides", dict(good, line=dict(other, sides=["east", "east"]))),
            ("line_sides", dict(good, line=dict(other, sides=["east"]))),
            ("line_sides", dict(good, line=dict(other, sides=[True, "west"]))),
            ("line_sides", dict(turns, line=dict(other, sides=["west", "east"]))),
            ("line_vlans", dict(good, line=dict(other, vlans=[[[20], [20]]]))),
            ("line_vlans", dict(good, line=dict(other, vlans=[[[], [20]], [[7], [20]]]))),
            ("line_vlans", dict(good, line=dict(other, vlans=[[[], [4096]]]))),
            ("line_tolerance_seconds", dict(good, line=dict(other, tolerance_seconds=0))),
            ("line_tolerance_seconds", dict(good, line=dict(other, tolerance_seconds=3601))),
            ("line", dict(good, line=dict(other, clock="ntp"))),
            ("recorder", {k: v for k, v in good.items() if k != "line"}),
            ("recorder", dict(good, schema=recorder.SCHEMA)),
            ("files", dict(turns, files="{a|a}_{n}.pcap")),
            ("files", dict(turns, files="{east|west}{n}.pcap")),
            ("files", dict(turns, files="{east|west}_*.pcap")),
            ("files_per_input", dict(turns, files_per_input=3)),
        ):
            with self.subTest(field=field, changed=changed):
                with self.assertRaises(Problem) as caught:
                    load(changed)
                self.assertEqual(caught.exception.artifact, field)
        plain = {k: v for k, v in turns.items() if k != "line"} | dict(schema=recorder.SCHEMA)
        with self.assertRaises(Problem) as caught:
            load(plain)
        self.assertEqual(caught.exception.artifact, "files")

    def report_of(self, files, said, pattern="t_{n}.pcapng", **changed):
        """What a report says of a recorder that cannot go on to the end."""
        with contextlib.suppress(AssertionError):
            self.folder(files, said, pattern=pattern, **changed)
        return self.report

    def test_a_side_that_is_not_there_is_not_guessed(self):
        out, back = halves(talk(3))
        for raw, sides in (
            (ports(east=out, west=back), ("east", "north")),
            (ports(east=out, west=back), (0, 2)),
            # Which of the two would it be?
            (pcapng.shb() + unnamed() * 2, ("east", "west")),
        ):
            with self.subTest(sides=sides):
                report = self.report_of({"t_1.pcapng": raw}, line(*sides))
                self.assertEqual(report["error"]["error"], "line_side_unclear")
                self.assertEqual(report["files"], 0)
        files = {"east_1.pcap": classic(out), "west_1.pcap": classic([], 101)}
        said = line("east", "west")
        report = self.report_of(files, said, "{east|west}_{n}.pcap")
        self.assertEqual(report["error"]["error"], "line_link_types")

    def test_another_declaration_is_another_input_and_the_old_one_stays(self):
        out, back = halves(talk())
        site = self.folder(
            {"t_1.pcapng": ports(east=out, west=marked(back, 20))},
            line("east", "west", vlans=[[[], [20]]]),
        )
        path = site.sources / "tap/recorder.json"
        document = json.loads(path.read_bytes())
        old, before, case = site.pin, self.found(site), self.saved(site)
        self.assertEqual(len(self.certain), POLLS)
        document["line"]["vlans"] = []
        path.write_bytes(canonical(document))
        with self.assertRaises(Problem) as caught:
            site.workspace.follow(dict(path="tap/recorder.json"))
        self.assertEqual(caught.exception.code, "recorder_changed")
        document["recording"] = "run-2"
        path.write_bytes(canonical(document))
        while site.workspace.follow(dict(path="tap/recorder.json"))["more"]:
            pass
        after = site.call("refresh", {})["snapshot"]
        self.assertNotEqual(after, old)
        # Whoever names the old snapshot has the old answer, and the new one has both inputs.
        self.assertEqual(self.found(site), before)
        self.assertEqual(case()["findings"][0]["reproduction"], "reproduced")
        site.pin = after
        self.assertEqual(len(self.found(site)), len(before) + POLLS)
        self.assertEqual(len(self.certain), POLLS)

    def test_a_recording_waits_for_its_other_side(self):
        whole = talk()
        out, back = (cut(half, 3) for half in halves(whole))
        files = {}
        for n in range(3):
            files |= {f"east_{n}.pcap": classic(out[n]), f"west_{n}.pcap": classic(back[n])}
        late = {name: files.pop(name) for name in ("west_0.pcap", "east_1.pcap")}
        said = line("east", "west")
        pattern = "{east|west}_{n}.pcap"
        report = self.report_of({"east_0.pcap": files["east_0.pcap"]}, said, pattern)
        self.assertEqual(report["stopped_by"]["reason"], "other_side_missing")
        self.assertEqual((report["stopped_by"]["place"], report["files"]), ("0 east", 0))
        # The recorder goes on after a gap, and a file that comes late fills it.
        site = self.folder(
            files | {"west_0.pcap": late["west_0.pcap"]},
            said,
            pattern=pattern,
            missing_after=1,
            count=5,
        )
        self.found(site)
        self.assertLess(len(self.certain), POLLS)
        (site.sources / "tap/east_1.pcap").write_bytes(late["east_1.pcap"])
        for _ in range(20):
            report = site.workspace.follow(dict(path="tap/recorder.json"))
            if not report["more"]:
                break
        self.assertIsNone(report["error"])
        site.pin = report["snapshot"]
        self.assertEqual([row[0] for row in self.found(site)], list(range(100, 100 + POLLS)))
        self.assertEqual(len(self.certain), POLLS)

    def test_the_last_file_of_each_side_is_still_written(self):
        files = {}
        for name, half in zip(("east", "west"), halves(talk()), strict=True):
            for n, records in enumerate(cut(half, 2)):
                files[f"{name}_{n}.pcap"] = classic(records)
        options = dict(pattern="{east|west}_{n}.pcap", sealed="next_file", count=2)
        site = self.folder(files, line("east", "west"), **options)
        self.assertEqual(self.report["being_written"], "east_1.pcap, west_1.pcap")
        self.found(site)
        self.assertGreater(len(self.certain), 5)


class Devices(TwoPorts):
    """A device is its address in its place, and a line is one place."""

    def test_the_map_has_each_device_of_a_line_once(self):
        out, back = halves(talk())
        others = halves(talk(first=300, seed=1))
        raw = ports(a=out, b=back, c=others[0], d=others[1])
        for said, wanted in (
            (None, {0, 1, 2, 3}),
            (line("a", "b"), {2, 3, 4}),
        ):
            site = self.folder({"t_1.pcapng": raw}, said)
            nodes = site.call("topology", dict(snapshot=site.pin))["nodes"]
            places = [(node["scope"]["interface"], node["address"]) for node in nodes]
            both = ("192.0.2.1", "192.0.2.2")
            self.assertEqual(sorted(places), sorted((n, one) for n in wanted for one in both))

    def test_a_lost_packet_is_of_the_line_like_its_connection(self):
        """The packets of an ended connection have none, and make its time uncertain."""
        vlans = [[[], [20]]]
        plant = Plant().connect("a").read("a", 100, 1)
        plant.send("a", 0, flags=RST)
        out, back = halves(plant.read("a", 100, 2).records)
        for mark, joined in ((20, True), (7, True), (None, False), ("other", False)):
            # The first side does not know network 20, so nobody says what it is there.
            east = marked(out, 20) if mark == "other" else out if mark != 7 else marked(out, 7)
            west = marked(back, mark) if type(mark) is int else back
            site = self.folder(
                {"t_1.pcapng": ports(east=east, west=west)}, line("east", "west", vlans=vlans)
            )
            repo = site.workspace.repo
            [data] = repo.open_snapshot(repo.load(), site.pin)[1].values()
            known = {baseline_inputs._place(r)[0] for r in semantic_search.sessions(data).values()}
            path = data["directory"] / data["runs"]["1"] / "unassigned-frames.ndjson"
            rows = {int(r["frame"]): r for r in map(json.loads, path.read_text().splitlines())}
            found = unassigned.packets(data, 1, rows, lambda: None)
            with self.subTest(mark=mark):
                # Without the reset on its own port the other half goes on.
                self.assertEqual(len(rows), 2 if joined else 1)
                scopes = {packet.scope for packet in found.values()}
                self.assertLessEqual(scopes, known)
                self.assertEqual({'"interface":2' in scope for scope in scopes}, {mark != "other"})


class Signs(TwoPorts):
    """What a search says about ports without a declaration. It joins nothing."""

    def hints(self, *files, **options):
        self.said(*files, **options)
        return self.search.get("two_ports")

    def test_the_proposed_declaration_joins_them(self):
        out, back = halves(talk())
        for a, b in ((out, back), (out, later(back, 5)), (marked(out, 20), later(back, -5))):
            raw = ports(east=a, west=b)
            [found] = self.hints(raw)["lines"]
            self.assertEqual(self.certain, [])
            self.assertEqual([port["name"] for port in found["ports"]], ["east", "west"])
            self.assertEqual((found["connections"], found["only_candidate"]), (1, True))
            self.assertEqual(found["declaration"]["schema"], recorder.LINE_SCHEMA)
            self.assertIsNone(self.hints(raw, line=found["declaration"]["line"]))
            self.assertEqual(len(self.certain), POLLS)

    def test_equal_addresses_on_two_lines_have_no_only_candidate(self):
        lines = halves(talk()), halves(talk(first=300, seed=1))
        found = self.hints(ports(a=lines[0][0], b=lines[0][1], c=lines[1][0], d=lines[1][1]))
        self.assertEqual({row["only_candidate"] for row in found["lines"]}, {False})
        self.assertEqual(len(found["lines"]), 4)

    def test_whole_connections_and_lost_directions_are_no_line(self):
        whole = talk()
        self.assertIsNone(self.hints(ports(both=whole)))
        self.assertIsNone(self.hints(ports(a=whole, b=talk(first=300, seed=1, port=42001))))
        [port] = self.hints(ports(east=halves(whole)[0], west=[]))["one_way"]
        self.assertEqual((port["name"], port["one_direction"]), ("east", 1))

    def test_two_captures(self):
        site = Site(self, {(f"{n}.pcap", "tap"): classic(h) for n, h in enumerate(halves(talk()))})
        self.found(site)
        [found] = self.search["two_ports"]["lines"]
        self.assertEqual(len({port["input"] for port in found["ports"]}), 2)
        self.assertEqual(found["declaration"]["files"], "{first|second}_{n}.pcapng")

    def test_the_same_traffic_with_and_without_a_mark(self):
        whole = talk()
        both = sorted(whole + later(marked(whole, 20), 0.0001), key=lambda record: record[0])
        [found] = self.hints(ports(both=both))["twice"]
        self.assertEqual((found["vlans"], found["connections"]), ([[], [20]], 1))
        # Both stay, and each says the same.
        self.assertEqual(len(self.certain), 2 * POLLS)
        other = later(marked(talk(first=300, seed=1), 20), 3600)
        self.assertIsNone(self.hints(ports(both=whole + other)))


if __name__ == "__main__":
    unittest.main()
