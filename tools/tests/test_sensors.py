"""Compare one conversation at separate sensors through the native pipeline."""

import copy
import hashlib
import json
import os
import random
import re
import struct
import subprocess
import unittest
from ipaddress import ip_address
from unittest.mock import patch

from scripts import fixture_builder as build
from scripts.make_rotated_fixtures import sized
from tools.desktop.investigation import archive, case_reader, casefile, retention, sensors
from tools.desktop.investigation import sensor_groups as groups
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import CLIENT, RST, SERVER, START, Plant, Site
from tools.tests.native import binary

MS = 1_000_000
PACKET_BASES = ("transport_segment", "ip_packet_exact")
COVERED = "not_observed_in_covered_interval"
PARTLY = "interval_partly_covered"
UNKNOWN = "interval_not_covered"
SAMPLES = ROOT / "tools/tests/fixtures/schema_samples"


def clock(point, *intervals, reference="A"):
    """Intervals of (start, end, offset, uncertainty). One long interval by default."""
    rows = intervals or [(0, 2 * START, 0, 2)]
    names = ("start_ns", "end_ns", "offset_ns", "uncertainty_ns")
    return dict(
        schema=groups.CLOCK,
        capture_point=point,
        reference=reference,
        intervals=[
            dict(zip(names, map(str, row), strict=True), basis="operator statement") for row in rows
        ],
    )


def polls(*values, lost=(), plant=None):
    """One connection which polls a register. `lost` names (poll, side) not recorded."""
    plant = plant or Plant()
    plant.connect("poll")
    for i, value in enumerate(values):
        plant.read("poll", 100, value, lost=[side for poll, side in lost if poll == i])
    return plant


def later(plant, nanoseconds):
    plant.records = [(at + nanoseconds, *rest) for at, *rest in plant.records]
    return plant


def rewrite(plant, frame, change):
    """Replace one frame. `change` gets its bytes and returns the frames to record instead."""
    at, raw, _ = plant.records[frame - 1]
    plant.records[frame - 1 : frame] = [(at, new, size) for new, size in change(raw)]
    return plant


def datagram(plant, payload, client=CLIENT, port=1200):
    source, target = ip_address(client).packed, ip_address(SERVER).packed
    udp = build.udp(payload, source, target, port, 1201)
    plant.frame(build.ethernet(build.ipv4(udp, 17, source, target)))


def pcapng(plant, *, untimed=(), drops=None):
    """The records as PCAPNG, some without a time, and the drops the sensor counted."""
    out = build.pcapng_section_header()
    out += build.pcapng_block(
        1, struct.pack("<HHI", 1, 0, 0) + build.pcapng_option(9, b"\x09") + bytes(4)
    )
    for i, (at, raw, size) in enumerate(plant.records, 1):
        if i in untimed:
            out += build.pcapng_block(3, struct.pack("<I", size) + build.pad32(raw))
        else:
            head = struct.pack("<IIIII", 0, at >> 32, at & 0xFFFFFFFF, len(raw), size)
            out += build.pcapng_block(6, head + build.pad32(raw))
    if drops is not None:
        options = build.pcapng_option(5, struct.pack("<Q", drops)) + bytes(4)
        out += build.pcapng_block(5, struct.pack("<III", 0, 0, 0) + options)
    return out


class Sensors(unittest.TestCase):
    def site(self, **captures):
        """One capture for each named point: a Plant, or the bytes of a file."""
        self.captures = Site(self, {(f"{k}.pcap", k): v for k, v in captures.items()})
        self.pin = self.captures.pin
        self.call = self.captures.call
        self.repo = self.captures.workspace.repo
        self.points()

    def points(self):
        rows = self.call("status", {})["inputs"]
        self.inputs = {row["capture_point"]: row["input"] for row in rows}

    def chain(self, name, parts):
        """Import rotated files as one chain. None stands for a file which is missing."""
        folder = self.captures.sources / name
        folder.mkdir()
        epoch = digest(name)
        header = b"pcap-evidence.capture-chain.header.v1\0" + sized(name.encode())
        header += bytes.fromhex(epoch) + struct.pack("<IIIB", 1, 0, 1, 0)
        doc = dict(
            schema="pcap-evidence.capture-chain.v1",
            header=dict(
                capture_point=name,
                epoch=epoch,
                interfaces=[dict(id=0, link_type=1, name=None)],
                sha256=hashlib.sha256(header).hexdigest(),
            ),
            members=[],
        )
        for n, part in enumerate(parts, 1):
            raw = part.pcap() if part else b"missing"
            if part:
                (folder / f"{n}.pcap").write_bytes(raw)
            expected = hashlib.sha256(raw).digest()
            member = b"pcap-evidence.capture-chain.member.v1\0" + struct.pack("<I", n)
            member += sized(b"local") + sized(name.encode()) + sized(str(n).encode())
            member += b"\1" + expected + struct.pack("<IIII", 1, 0, 0, 0)
            doc["members"].append(
                dict(
                    sequence=n,
                    object=dict(store="local", key=name, version=str(n)),
                    expected_sha256=expected.hex(),
                    sha256=hashlib.sha256(member).hexdigest(),
                    mappings=[dict(section=0, interface=0, logical=0)],
                )
            )
        (folder / "chain.json").write_bytes(canonical(doc))
        gaps = [n for n, part in enumerate(parts, 1) if part is None]
        self.call("import", dict(path=f"{name}/chain.json", gaps=gaps))
        self.pin = self.call("refresh", {})["snapshot"]
        self.points()

    def request(self, basis="transport_segment", *, clocks=None, **profile):
        points = sorted(self.inputs)
        fields = dict(
            schema=groups.PROFILE,
            inputs=[self.inputs[p] for p in points],
            reference="A",
            basis=basis,
            window_ns="1000",
            candidates=16,
            scope_equivalences=[],
        )
        clocks = [clock(p) for p in points] if clocks is None else clocks
        return dict(snapshot=self.pin, profile=fields | profile, clocks=clocks)

    def compare(self, *args, **options):
        """The result, with the groups of every page together."""
        result = self.call("correlate-sensors", self.request(*args, **options))
        rows = result["groups"]
        for n in range(2, len(result["pages"]) + 1):
            page = self.call("sensor-correlation", dict(version=result["version"], page=n))
            rows += page["groups"]
            for point, found in page["sessions"].items():
                result["sessions"].setdefault(point, {}).update(found)
        self.assertEqual(sum(result["statuses"].values()), len(rows))
        return result

    def absent(self, result, point="B"):
        return [g for g in result["groups"] if g["missing_at"] == point]

    def only_absent(self, result, point="B"):
        (group,) = self.absent(result, point)
        return group["status"], group["visibility"], group["visibility_reasons"]

    def check_schema(self, doc):
        name = doc["schema"].removeprefix("pcap-evidence.")
        schema = json.loads((ROOT / "docs/schemas" / f"{name}.schema.json").read_bytes())
        self.assertEqual(Validator(schema).errors(doc), [])

    def refused(self, code, artifact, *args, **options):
        with self.assertRaises(Problem) as failure:
            self.compare(*args, **options)
        self.assertEqual((failure.exception.code, failure.exception.artifact), (code, artifact))

    def files(self):
        return {
            path.relative_to(self.repo.path): path.read_bytes()
            for path in self.repo.path.rglob("*")
            if path.is_file()
        }

    # What the sensors recorded

    def test_one_conversation_recorded_twice_agrees_on_every_basis(self):
        self.site(A=polls(7, 8), B=polls(7, 8))
        before = self.files()
        for basis, count in dict(
            session=1, ip_packet_exact=7, transport_segment=7, modbus_message=4
        ).items():
            result = self.compare(basis)
            self.assertEqual(result["statuses"], {"candidate": count}, basis)
            self.check_schema(result)
            self.assertEqual(self.compare(basis)["version"], result["version"])
            for group in result["groups"]:
                a, b = group["members"]
                self.assertEqual((a["capture_point"], b["capture_point"]), ("A", "B"))
                self.assertEqual(a["packets"][0]["timestamp_ns"], b["packets"][0]["timestamp_ns"])
                self.assertEqual(group["order"], "order_unknown")
        # A comparison writes its own result and nothing into what the sensors recorded.
        changed = {k for k, v in self.files().items() if before.get(k) != v}
        self.assertEqual({path.parts[0] for path in changed}, {"correlations"})

    def test_messages_with_different_bytes_are_never_a_candidate(self):
        cases = dict(
            diagnostic=("08000012ab", "08000012ab", "08000012ff"),
            file_record=(
                "1407060001000200 02".replace(" ", ""),
                "14060506aabbccdd",
                "14060506aabbccde",
            ),
            identification=("2b0d0001", "2b0d0001", "2b0d0002"),
            user_defined=("4101", "410201", "410202"),
            register=("0300640001", "03020007", "03020008"),
            exception=("0300640001", "03020007", "8302"),
        )
        for name, (request, *responses) in cases.items():
            plants = [Plant().connect("c").exchange("c", request, r) for r in responses]
            self.site(A=plants[0], B=plants[1])
            for basis in ("modbus_message", "transport_segment"):
                with self.subTest(name, basis=basis):
                    result = self.compare(basis)
                    if (name, basis) == ("exception", "transport_segment"):
                        # The lengths differ, so the packets have different keys.
                        self.assertEqual(self.only_absent(result)[1], PARTLY)
                    else:
                        self.assertEqual(result["statuses"].pop("contradictory"), 1)
                    self.assertEqual(
                        result["statuses"].keys() - {"partial_visibility"}, {"candidate"}
                    )

    def test_a_lost_message_is_named_and_its_neighbours_still_agree(self):
        for side, role in enumerate(("request", "response")):
            self.site(A=polls(7, 8, 9), B=polls(7, 8, 9, lost=[(1, side)]))
            result = self.compare("modbus_message")
            self.assertEqual(result["statuses"], {"candidate": 5, "partial_visibility": 1})
            self.assertEqual(self.only_absent(result), ("partial_visibility", COVERED, []))
            (member,) = self.absent(result)[0]["members"]
            self.assertEqual((member["role"], member["pairing"]["status"]), (role, "candidate"))
            self.assertEqual(self.only_absent(self.compare())[:2], ("partial_visibility", COVERED))

    def test_replaying_a_session_does_not_change_the_answer(self):
        self.site(A=polls(7, 8), B=polls(7, 8, lost=[(1, 1)]))
        request = self.request("modbus_message")
        first = self.call("correlate-sensors", request)
        for point, sessions in self.compare("modbus_message")["sessions"].items():
            (session,) = sessions
            link = dict(input=self.inputs[point], session=session, snapshot=self.pin)
            self.call("run-job", dict(snapshot=self.pin, link=link))
        self.assertEqual(self.call("correlate-sensors", request), first)

    def test_a_sensor_which_holds_something_else_is_not_said_to_have_seen_nothing(self):
        def poll():
            return polls(7, 8, 9)

        def conflicting(plant):
            """The response of poll 1, then the same place in the stream with other bytes."""
            adu = build.modbus_adu(bytes.fromhex("03020063"), 1, 1)
            plant = polls(7)
            plant.now -= 999_900
            plant.send("poll", 1, adu, repeat=True)
            plant.now += 999_900 - MS
            return plant.read("poll", 100, 8).read("poll", 100, 9)

        def halves(lost):
            plant = polls(7)
            plant.exchange("poll", "0300640001", None)
            adu = build.modbus_adu(bytes.fromhex("03020008"), 2, 1)
            plant.send("poll", 1, adu[:6])
            plant.send("poll", 1, adu[6:], lost=lost)
            return plant.read("poll", 100, 9)

        def fragments(raw):
            ip = raw[14:]
            first = build.ipv4(ip[20:44], 6, ip[12:16], ip[16:20], fragment=0x2000)
            second = build.ipv4(ip[44:], 6, ip[12:16], ip[16:20], fragment=3)
            return [(build.ethernet(part), 14 + len(part)) for part in (first, second)]

        def one_fragment(raw):
            return fragments(raw)[:1]

        def cut(raw):
            return [(raw[:60], len(raw))]

        def tunnel(plant, cut=0):
            """Every frame inside VXLAN, and one of them cut inside its inner packet."""
            source, target = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])
            for frame in range(1, len(plant.records) + 1):

                def wrap(raw, size=95 if frame == cut else 999):
                    udp = build.udp(
                        b"\x08" + bytes(5) + b"\x2a\0" + raw, source, target, 5555, 4789
                    )
                    new = build.ethernet(build.ipv4(udp, 17, source, target))
                    return [(new[:size], len(new))]

                rewrite(plant, frame, wrap)
            return plant

        message, segment = ("modbus_message",), PACKET_BASES
        cases = dict(
            conflicting_copy=(poll(), conflicting(poll()), message, "uncompared_packets"),
            half_a_message=(halves(False), halves(True), message, "uncompared_packets"),
            cut_request=(poll(), rewrite(poll(), 6, cut), message + segment, "uncompared_packets"),
            fragments=(poll(), rewrite(poll(), 7, fragments), segment, "uncompared_packets"),
            lost_fragment=(
                poll(),
                rewrite(poll(), 7, one_fragment),
                message + segment,
                "uncompared_packets",
            ),
            cut_in_a_tunnel=(tunnel(poll()), tunnel(poll(), 7), message, "uncompared_packets"),
            dropped=(
                poll().pcap(),
                pcapng(polls(7, 8, 9, lost=[(1, 1)]), drops=3),
                message + segment,
                "drops_reported",
            ),
        )
        for name, (a, b, bases, reason) in cases.items():
            self.site(A=a, B=b)
            for basis in bases:
                with self.subTest(name, basis=basis):
                    status, visibility, reasons = self.only_absent(self.compare(basis))
                    self.assertEqual((status, visibility), ("partial_visibility", PARTLY))
                    self.assertEqual(reasons, [reason])

    def test_a_different_cut_of_the_same_stream_is_named(self):
        """Receive offload joins two segments. Each sensor holds the bytes of the other."""

        def stream(*sizes):
            plant = Plant().connect("c", service=8080)
            plant.now = START + 20 * MS
            for size in sizes:
                plant.send("c", 0, bytes(size))
            plant.now = START + 40 * MS
            return plant.close("c")

        self.site(A=stream(100, 100), B=stream(200))
        result = self.compare(window_ns=str(5 * MS))
        self.assertEqual(result["statuses"], {"candidate": 6, "partial_visibility": 3})
        for group in result["groups"][:3]:
            self.assertEqual(group["visibility"], PARTLY)
            self.assertEqual(group["visibility_reasons"], ["other_copy_recorded"])

    def test_datagrams_match_by_content_and_not_by_length(self):
        def capture(*payloads):
            plant = Plant()
            for payload in (b"start", None, None, *payloads, None, b"stop"):
                if payload:
                    datagram(plant, payload)
                else:
                    plant.now += MS
            return plant

        wide = dict(window_ns=str(2 * MS))
        self.site(A=capture(b"aaaa", None, b"cccc"), B=capture(None, b"bbbb", b"cccc"))
        for basis in PACKET_BASES:
            result = self.compare(basis, **wide)
            self.assertEqual(result["statuses"], {"candidate": 3, "partial_visibility": 2})
            for group in result["groups"][:2]:
                self.assertEqual(group["visibility_reasons"], ["other_copy_recorded"])
        # Without the unrelated datagram nearby, the loss is an ordinary one.
        self.assertEqual(
            {g["visibility"] for g in self.compare(window_ns="1000")["groups"][:2]}, {COVERED}
        )

    def test_a_connection_never_seen_says_what_is_known_of_the_time(self):
        def two(second=True, end=5):
            plant = polls(7)
            plant.at(1)
            if second:
                plant.connect("other", port=43001).read("other", 100, 5)
            if end:
                plant.at(end).connect("last", port=43002).read("last", 100, 6)
            return plant

        cases = dict(
            covered=(two(), two(second=False), COVERED, []),
            ended=(two(), two(second=False, end=None), UNKNOWN, ["outside_capture"]),
        )
        for name, (a, b, visibility, reasons) in cases.items():
            self.site(A=a, B=b)
            for basis in groups.BASES:
                with self.subTest(name, basis=basis):
                    rows = [
                        g
                        for g in self.absent(self.compare(basis))
                        if START + 10**9 <= int(g["members"][0]["normalized"]["start_ns"]) + 2
                        and int(g["members"][0]["normalized"]["end_ns"]) < START + 2 * 10**9
                    ]
                    self.assertTrue(rows)
                    for group in rows:
                        self.assertEqual(group["status"], "no_candidate")
                        self.assertEqual(group["visibility"], visibility)
                        self.assertEqual(group["visibility_reasons"], reasons)

    def test_a_missing_file_of_a_chain_covers_nothing(self):
        def capture(*seconds):
            plant = Plant()
            for second in seconds:
                name = str(second)
                plant.at(second).connect(name, port=43000 + second)
                plant.read(name, 100, 5, tid=second)
            return plant

        self.site(A=capture(0, 1, 2))
        self.chain("B", [capture(0), None, capture(2)])
        for basis in groups.BASES:
            result = self.compare(basis)
            rows = self.absent(result)
            self.assertTrue(rows)
            for group in rows:
                self.assertEqual(group["status"], "no_candidate")
                self.assertEqual(group["visibility"], UNKNOWN)
            self.assertEqual(result["statuses"]["candidate"], 2 * len(rows))
        self.assertEqual(len(result["inputs"]["B"]["coverage"]), 2)

    def test_one_packet_without_a_time_does_not_hide_the_session(self):
        plant = polls(7, 8, 9, lost=[(1, 1)])
        self.site(A=polls(7, 8, 9), B=pcapng(plant, untimed=[4]))
        result = self.compare()
        self.assertEqual(result["statuses"]["time_unresolved"], 1)
        (group,) = [g for g in self.absent(result) if g["key"]["payload_bytes"] == 11]
        self.assertEqual((group["status"], group["visibility"]), ("partial_visibility", COVERED))
        # Native replay refuses such a session, which must not end the comparison.
        messages = self.compare("modbus_message")
        (skipped,) = messages["inputs"]["B"]["unreplayed_sessions"]
        self.assertEqual(skipped["reason"], "invalid_timestamp")
        self.assertEqual(messages["groups"][0]["visibility_reasons"], ["session_not_replayed"])
        # The one without a time still meets its counterpart.
        (unresolved,) = [g for g in result["groups"] if g["status"] == "time_unresolved"]
        self.assertEqual(unresolved["counts"], {"A": 1, "B": 1})
        self.assertIsNone(unresolved["members"][1]["normalized"])

    def test_a_packet_without_a_session_limits_the_conversations_it_could_belong_to(self):
        """The port is used again with numbers that the first connection had passed. A lost a read,
        so it cannot tell to which use the next one belongs. B saw no new handshake."""

        def reused(lost):
            plant = polls(7)
            start = [900_000, 700_000]
            plant.connections["poll"]["sequence"] = [n + 100_000 for n in start]
            plant.read("poll", 100, 8)
            plant.send("poll", 0, flags=RST, lost=lost)
            plant.at(1).connections["poll"]["sequence"] = start
            for side, flags in ((0, 2), (1, 18), (0, 16)):
                plant.send("poll", side, flags=flags, lost=lost)
            plant.read("poll", 100, 9, lost=() if lost else (0, 1))
            plant.read("poll", 100, 10)
            return plant.at(2).connect("end").read("end", 100, 1)

        self.site(A=reused(False), B=reused(True))
        result = self.compare("modbus_message")
        self.assertEqual(result["statuses"], {"candidate": 6, "partial_visibility": 4})
        self.assertGreater(result["inputs"]["A"]["excluded"]["ambiguous_tcp_generation"], 0)
        for group in self.absent(result, "A"):
            lost = group["key"]["transaction_id"] == 3
            self.assertEqual(group["visibility"], COVERED if lost else PARTLY)
            reasons = [] if lost else ["uncompared_packets"]
            self.assertEqual(group["visibility_reasons"], reasons)

    def test_noise_without_ip_does_not_limit_an_absence(self):
        plant = polls(7, 8, 9, lost=[(1, 1)])
        at, *_ = plant.records[6]
        arp = build.ethernet(bytes.fromhex("0001080006040001") + bytes(38), 0x0806)
        plant.records.insert(6, (at - MS, arp, len(arp)))
        self.site(A=polls(7, 8, 9), B=plant)
        result = self.compare()
        self.assertEqual(self.only_absent(result), ("partial_visibility", COVERED, []))
        self.assertEqual(sum(result["inputs"]["B"]["excluded"].values()), 1)

    # Clocks

    def test_uncertainty_and_window_decide_a_match_to_the_nanosecond(self):
        """B runs 100 ns ahead. Together the two uncertainties are 5 ns and the window is 3."""

        def result(shift):
            self.site(A=polls(7), B=later(polls(7), 100 + shift))
            clocks = [clock("A", (0, 2 * START, 0, 2)), clock("B", (0, 2 * START, -100, 3))]
            return self.compare(clocks=clocks, window_ns="3")

        for shift, order in (
            (0, "order_unknown"),
            (5, "order_unknown"),
            (8, dict(before="A", after="B")),
        ):
            rows = result(shift)["groups"]
            self.assertEqual({g["status"] for g in rows}, {"candidate"}, shift)
            self.assertEqual([g["order"] for g in rows], [order] * len(rows), shift)
        self.assertEqual({g["order"]["before"] for g in result(-8)["groups"]}, {"B"})
        for shift in (9, -9):
            self.assertNotIn("candidate", result(shift)["statuses"], shift)

    def test_time_outside_a_clock_model_is_unknown_and_not_covered(self):
        end = START + 4 * MS
        self.site(A=polls(7, 8, 9), B=polls(7, 8, 9, lost=[(1, 1)]))
        clocks = [clock("A"), clock("B", (0, end, 0, 2))]
        result = self.compare(clocks=clocks)
        self.assertEqual(
            result["statuses"], {"candidate": 4, "clock_unknown": 4, "partial_visibility": 1}
        )
        self.assertEqual(self.only_absent(result)[1:], (UNKNOWN, ["outside_capture"]))
        joined = [clock("A"), clock("B", (0, end, 0, 2), (end, 2 * START, 0, 2))]
        self.assertEqual(self.only_absent(self.compare(clocks=joined))[1:], (COVERED, []))

    def test_without_a_clock_no_reference_time_is_shown_at_any_count(self):
        plant = Plant()
        for _ in range(5):
            datagram(plant, b"same")
        self.site(A=plant, B=copy.deepcopy(plant))
        for clocks in ([], [clock("A")], [clock("B")]):
            for basis in groups.BASES:
                for candidates in (1, 16):
                    result = self.compare(basis, clocks=clocks, candidates=candidates)
                    self.assertEqual(result["statuses"].keys() - {"clock_unknown"}, set())
                    self.assertNotIn('"normalized":{', canonical(result).decode())
        self.refused("invalid_request", "reference_offset", clocks=[clock("A", (0, 9, 1, 0))])
        overlap = clock("A", (0, 10, 0, 0), (9, 20, 0, 0))
        self.refused("invalid_request", "validity", clocks=[overlap])

    def test_a_clock_is_valid_from_its_start_up_to_its_end(self):
        model = groups.Clock(clock("A", (0, 100, 5, 1), (100, 200, 7, 2), (300, 400, 0, 0)))
        self.assertEqual(model.place(99, 99), (103, 105, [0]))
        self.assertEqual(model.place(100, 100), (105, 109, [1]))
        self.assertEqual(model.place(90, 110), (94, 119, [0, 1]))
        for first, last in ((-1, 5), (199, 200), (199, 300), (400, 400)):
            self.assertIsNone(model.place(first, last), (first, last))
        self.assertEqual(list(model.recorded(50, 350)), [(56, 204), (300, 350)])
        self.assertEqual(list(model.recorded(50, 150)), [(56, 155)])

    # Matching

    def test_counts_are_true_beyond_the_members_shown(self):
        def capture(copies):
            plant = polls(7)
            plant.records += [plant.records[4]] * copies
            plant.records.sort(key=lambda row: row[0])
            return plant

        self.site(A=capture(4), B=capture(0))
        for shown in (1, 2, 16):
            result = self.compare(candidates=shown)
            self.assertEqual(result["statuses"], {"candidate": 4, "ambiguous": 1})
            group = result["groups"][0]
            self.assertEqual(group["counts"], {"A": 5, "B": 1})
            self.assertEqual(len(group["members"]), min(5, shown) + 1)
            self.assertEqual(group["more"], shown < 5)

    def test_a_missing_first_copy_of_a_retransmitted_segment_is_named(self):
        def capture(lost):
            plant = polls(7)
            adu = build.modbus_adu(bytes.fromhex("0300640001"), 2, 1)
            plant.send("poll", 0, adu, lost=lost)
            plant.now += 200 * MS
            plant.send("poll", 0, adu, repeat=True)
            return plant.at(1).read("poll", 100, 9)

        self.site(A=capture(False), B=capture(True))
        result = self.compare()
        self.assertEqual(result["statuses"], {"candidate": 8, "partial_visibility": 1})
        self.assertEqual(self.only_absent(result), ("partial_visibility", COVERED, []))

    def test_clusters_join_only_what_could_match(self):
        """Compare the sweep with every pair, on small random histories."""
        chance = random.Random(27)
        for _ in range(400):
            window = chance.randrange(4)
            sides = [
                [
                    groups.Observation(
                        "s", ("c", 0, ()), i, [(side, i)], (bounds, [0], None if bounds else "x")
                    )
                    for i in range(chance.randrange(5))
                    for start in [chance.randrange(20)]
                    for bounds in [
                        (start, start + chance.randrange(4)) if chance.random() < 0.9 else None
                    ]
                ]
                for side in range(2)
            ]
            expected = [{row.packets[0]} for side in sides for row in side]
            for a in sides[0]:
                for b in sides[1]:
                    if (
                        a.bounds is None
                        or b.bounds is None
                        or max(a.bounds[0], b.bounds[0]) - min(a.bounds[1], b.bounds[1]) <= window
                    ):
                        joined = [c for c in expected if {a.packets[0], b.packets[0]} & c]
                        expected = [c for c in expected if c not in joined] + [set().union(*joined)]
            actual = groups._clusters(*sides, window)
            found = [{row.packets[0] for side in cluster for row in side} for cluster in actual]
            self.assertCountEqual(found, expected)
            for cluster in groups._clusters(*sides, window):
                for side, rows in enumerate(cluster):
                    self.assertTrue(all(row.packets[0][0] == side for row in rows))

    def test_every_pair_of_sensors_is_compared(self):
        self.site(A=polls(7, 8, 9), B=polls(7, 8, 9), C=polls(7, 8, 9, lost=[(1, 1)]))
        result = self.compare("modbus_message")
        pairs = [tuple(g["counts"]) for g in result["groups"] if g["status"] == "candidate"]
        self.assertEqual(
            {p: pairs.count(p) for p in pairs}, {("A", "B"): 6, ("A", "C"): 5, ("B", "C"): 5}
        )
        self.assertEqual(
            [tuple(g["counts"]) for g in self.absent(result, "C")], [("A", "C"), ("B", "C")]
        )

    def test_the_order_of_inputs_does_not_change_the_result(self):
        self.site(A=polls(7), B=polls(7))
        backwards = [self.inputs["B"], self.inputs["A"]]
        self.assertEqual(self.compare(inputs=backwards), self.compare())

    def test_ipv6_and_an_extension_header(self):
        def capture():
            plant = Plant().connect("six", "2001:db8::1", "2001:db8::2")
            return plant.read("six", 100, 7).read("six", 100, 8)

        def hop_by_hop(raw):
            size = int.from_bytes(raw[18:20], "big") + 8
            head = raw[14:18] + struct.pack(">HB", size, 0) + raw[21:54]
            new = raw[:14] + head + bytes([6, 0, 1, 4, 0, 0, 0, 0]) + raw[54:]
            return [(new, len(new))]

        self.site(A=capture(), B=rewrite(capture(), 5, hop_by_hop))
        self.assertEqual(self.compare("modbus_message")["statuses"], {"candidate": 4})
        for basis in PACKET_BASES:
            result = self.compare(basis)
            self.assertEqual(result["statuses"], {"candidate": 6, "partial_visibility": 1})
            self.assertEqual(self.only_absent(result)[1:], (PARTLY, ["uncompared_packets"]))

    def test_a_router_changes_the_packet_and_not_the_segment(self):
        def hop(raw):
            ip = bytearray(raw[14:34])
            ip[8] -= 1
            ip[10:12] = bytes(2)
            ip[10:12] = struct.pack(">H", build.internet_checksum(bytes(ip)))
            return [(raw[:14] + bytes(ip) + raw[34:], len(raw))]

        plant = polls(7)
        for frame in range(1, 6):
            rewrite(plant, frame, hop)
        self.site(A=polls(7), B=plant)
        self.assertEqual(self.compare()["statuses"], {"candidate": 5})
        self.assertEqual(self.compare("ip_packet_exact")["statuses"], {"contradictory": 5})

    def test_rewritten_sequence_numbers_match_by_message_only(self):
        """The second sensor sits behind a device which moved the numbers close to their end."""

        def capture(sequence):
            plant = Plant().connect("c", handshake=False)
            plant.connections["c"]["sequence"] = sequence
            return plant.read("c", 100, 7).read("c", 100, 8).read("c", 100, 9)

        self.site(A=capture([1000, 5000]), B=capture([2**32 - 18, 2**32 - 5]))
        result = self.compare("modbus_message")
        self.assertEqual(result["statuses"], {"candidate": 6})
        self.assertEqual([row["excluded"] for row in result["inputs"].values()], [{}, {}])
        for group in self.compare()["groups"]:
            self.assertEqual(group["status"], "partial_visibility")
            self.assertEqual(group["visibility"], PARTLY)
            self.assertEqual(group["visibility_reasons"][-1], "nothing_matched_in_conversation")

    def test_another_vlan_matches_only_when_it_is_declared_the_same(self):
        self.site(A=polls(7), B=polls(7, plant=Plant(vlans=(10,))))
        result = self.compare("modbus_message")
        self.assertEqual(result["statuses"], {"no_candidate": 4})
        for group in result["groups"]:
            self.assertEqual(group["visibility_reasons"][-1], "endpoints_in_other_scope")
        ((a,), (b,)) = (result["inputs"][p]["scopes"] for p in "AB")
        self.assertEqual((a["scope"]["vlans"], b["scope"]["vlans"], b["sessions"]), ([], [10], 1))
        same = [dict(A=a["scope"], B=b["scope"])]
        for basis in groups.BASES:
            statuses = self.compare(basis, scope_equivalences=same)["statuses"]
            self.assertEqual(statuses.keys(), {"candidate"})
        self.refused("invalid_request", "duplicate_scope", scope_equivalences=same * 2)

    # Volume

    def test_a_selection_compares_one_conversation_and_one_time(self):
        def capture(**options):
            plant = polls(7, 8, 9, **options)
            return plant.connect("other").read("other", 100, 1).read("other", 100, 2)

        self.site(A=capture(), B=capture(lost=[(1, 1)]))
        ends = [f"{SERVER}:502", f"{CLIENT}:42000"]
        one = self.compare("modbus_message", selection=dict(tuple=ends))
        self.assertEqual(one["statuses"], {"candidate": 5, "partial_visibility": 1})
        second = [str(START + 5 * MS), str(START + 6 * MS + 3)]
        both = self.compare("modbus_message", selection=dict(tuple=ends, time_ns=second))
        self.assertEqual(both["statuses"], {"candidate": 1, "partial_visibility": 1})
        self.assertEqual(self.only_absent(both), ("partial_visibility", COVERED, []))
        timed = self.compare(selection=dict(time_ns=second))
        self.assertEqual(timed["statuses"], {"candidate": 1, "partial_visibility": 1})
        self.check_schema(timed)
        # B is 500 ns later. Its half of the match lies outside the selected time.
        self.site(A=capture(), B=later(capture(), 500))
        edge = START + 5 * MS
        near = self.compare(selection=dict(time_ns=[str(edge - 2), str(edge + 3)]))
        self.assertEqual(near["statuses"], {"candidate": 1})
        nothing = self.compare(selection=dict(tuple=[f"{SERVER}:1", f"{CLIENT}:2"]))
        self.assertEqual((nothing["statuses"], nothing["pages"], nothing["groups"]), ({}, [], []))
        self.check_schema(nothing)
        for bad in (dict(port=502), dict(tuple=["x", "y"]), dict(time_ns=["2", "1"])):
            with self.assertRaises(Problem):
                self.compare(selection=bad)

    def test_a_message_which_crosses_the_selected_time_is_counted(self):
        def capture(lost=False):
            plant = polls(7)
            adu = build.modbus_adu(bytes.fromhex("0300640001"), 2, 1)
            plant.send("poll", 0, adu[:6])
            plant.now += 10**9
            plant.send("poll", 0, adu[6:], lost=lost)
            return plant.at(2).read("poll", 100, 9)

        self.site(A=capture(), B=capture(lost=True))
        half = START + 5 * MS
        result = self.compare(
            "modbus_message", selection=dict(time_ns=[str(half - MS), str(half + MS)])
        )
        self.assertEqual(result["inputs"]["A"]["excluded"], {"message_beyond_selected_time": 1})
        self.assertEqual(result["inputs"]["B"]["excluded"], {"payload_without_modbus_message": 1})

    def test_a_session_too_large_to_replay_is_named_and_the_rest_compared(self):
        def capture(**options):
            plant = polls(*range(40), **options)
            return plant.connect("small").read("small", 100, 1)

        self.site(A=capture(), B=capture(lost=[(3, 1)]))
        with patch.object(sensors.sensor_observations.drilldown, "MAX_REPLAY", 200_000):
            result = self.compare("modbus_message")
        self.assertEqual(result["statuses"], {"candidate": 2})
        for row in result["inputs"].values():
            (skipped,) = row["unreplayed_sessions"]
            self.assertEqual(skipped["reason"], "limit_exceeded")
        self.check_schema(result)

    def test_a_session_replayed_at_one_sensor_only_leaves_the_other_unknown(self):
        self.site(A=polls(*range(40)), B=polls(*range(40), plant=Plant()))
        real = sensors.sensor_observations._replay

        def replay(workspace, snapshot, data, session):
            if data["entry"]["capture_point"] == "B":
                raise Problem("limit_exceeded", "report", "reduce_input")
            return real(workspace, snapshot, data, session)

        with patch.object(sensors.sensor_observations, "_replay", replay):
            result = self.compare("modbus_message")
        self.assertEqual(result["statuses"], {"partial_visibility": 80})
        for group in result["groups"]:
            self.assertIn("session_not_replayed", group["visibility_reasons"])
            self.assertNotEqual(group["visibility"], COVERED)

    def test_groups_are_saved_in_pages_with_what_needs_attention_first(self):
        self.site(A=polls(*range(6)), B=polls(*range(6), lost=[(1, 1), (4, 0)]))
        with patch.object(sensors, "PAGE_GROUPS", 4):
            result = self.compare("modbus_message")
        self.assertEqual(
            [(p["status"], p["groups"]) for p in result["pages"]],
            [("partial_visibility", 2), ("candidate", 4), ("candidate", 4), ("candidate", 2)],
        )
        self.assertEqual(len({g["id"] for g in result["groups"]}), 12)
        version = result["version"]
        for page in (0, 5, "1", True):
            with self.assertRaisesRegex(Problem, "invalid_request"):
                self.call("sensor-correlation", dict(version=version, page=page))
        path = self.repo.path / "correlations" / version / "pages"
        head, tail = path.read_bytes().rsplit(b'"status":"candidate"', 1)
        path.write_bytes(head + b'"status":"ambiguous"' + tail)
        self.call("sensor-correlation", dict(version=version))
        with self.assertRaisesRegex(Problem, "identity_mismatch"):
            self.call("sensor-correlation", dict(version=version, page=4))

    def test_a_limit_stops_the_comparison_and_saves_nothing(self):
        self.site(A=polls(7), B=polls(7))
        for owner, name, field, n in (
            (groups, "MAX_OBSERVATIONS", "observations", 10),
            (sensors, "MAX_OUTPUT", "output_bytes", self.compare()["pages"][0]["bytes"]),
            (groups, "MAX_TIME_MS", "time_ms", 120_000),
        ):
            self.call("delete-sensor-correlation", dict(version=self.compare()["version"]))
            with patch.object(owner, name, -1 if name == "MAX_TIME_MS" else n - 1):
                self.refused("correlation_limit", field)
            self.assertEqual(self.call("sensor-correlations", {})["total"], 0)
            with patch.object(owner, name, n):
                self.compare()

    # Saved comparisons

    def test_saved_comparisons_are_listed_reopened_and_deleted(self):
        self.site(A=polls(7), B=polls(7))
        first, second = self.compare(), self.compare("session")
        names = [first["version"], second["version"]]
        rows = self.call("sensor-correlations", dict(snapshot=self.pin))
        self.assertCountEqual([row["version"] for row in rows["correlations"]], names)
        row = next(r for r in rows["correlations"] if r["version"] == first["version"])
        self.assertEqual((row["capture_points"], row["statuses"]), (["A", "B"], {"candidate": 5}))
        self.assertEqual(self.call("sensor-correlation", dict(version=first["version"])), first)
        other = self.call("sensor-correlations", dict(snapshot="0" * 64))
        self.assertEqual((other["correlations"], other["other_snapshots"]), ([], 2))
        gone = self.call("delete-sensor-correlation", dict(version=first["version"]))
        self.assertEqual(gone["outcome"], "deleted")
        self.assertEqual(self.call("sensor-correlations", {})["total"], 1)

    def test_a_case_keeps_the_cited_comparison(self):
        self.site(
            A=polls(7, 8, 9).connect("other").read("other", 100, 1).read("other", 100, 2),
            B=polls(7, 8, 9, lost=[(1, 1)]),
        )
        result = self.compare("modbus_message")
        number = [page["status"] for page in result["pages"]].index("candidate") + 1
        page = self.call("sensor-correlation", dict(version=result["version"], page=number))
        group = page["groups"][0]
        member = group["members"][0]
        cited = member["flow"], member["transaction"]
        correlation = dict(version=result["version"], page=number, group=group["id"])

        def bundle(session, exchange):
            link = dict(input=self.inputs["A"], session=session, snapshot=self.pin)
            (found,) = (
                row["bundle_sha256"]
                for row in self.call("open", dict(snapshot=self.pin, link=link))["bundles"]
                if (row["flow"], row["transaction"]) == exchange
            )
            return dict(link=link, bundle_sha256=found)

        def export(choice, **change):
            choice = dict(choice, correlation=correlation | change)
            request = dict(snapshot=self.pin, selections=[choice], include_raw_bytes=True)
            return self.call("case-export", request)

        right = bundle(member["session"], cited)
        other = next(k for k in result["sessions"]["A"] if k != member["session"])
        for choice, change in (
            (bundle(member["session"], (cited[0], "1")), {}),
            (bundle(other, cited), {}),
            (right, dict(page=1)),
            (right, dict(group="0" * 64)),
        ):
            with self.assertRaisesRegex(Problem, "invalid_request"):
                export(choice, **change)
        case = export(right)
        # The comparison names the two sessions of A and the one of B, not only that of the case.
        cites = case["contents"]["findings"][0]["cites"]["correlation"]
        self.assertEqual(cites["other_sessions"], 2)
        raw = (self.repo.path.parent / case["file"]).read_bytes()
        kinds = {r["kind"] for r in retention.record(self.repo.path, case["pin"])["dependencies"]}
        self.assertLessEqual({"correlation_result", "correlation_profile", "clock_model"}, kinds)
        version = dict(version=result["version"])
        kept = self.call("delete-sensor-correlation", version)
        self.assertEqual(kept["outcome"], "retained_pinned_by_case")
        self.assertEqual(self.call("sensor-correlation", version)["version"], result["version"])
        checked = self.call(
            "case-verify", dict(pin=case["pin"], manifest_sha256=case["manifest_sha256"])
        )
        self.assertEqual(checked["workspace"]["outcome"], "available")
        with patch.object(sensors, "verify_citation", wraps=sensors.verify_citation) as spy:
            case_reader.verify(raw)
        files, claim, snapshot = spy.call_args.args
        claim["extensions"]["correlation"].remove(digest(clock("B")))
        with self.assertRaisesRegex(Problem, "closure_claim_unsupported"):
            sensors.verify_citation(files, claim, snapshot)
        sha = digest(clock("B"))
        _, manifest, files = casefile.unpack(raw)
        broken = archive.decode(raw)
        del files["findings/0/attachments/" + sha], broken["findings/0/attachments/" + sha]
        for package in (archive.encode(broken), casefile.encode(manifest, files)[1]):
            with self.assertRaisesRegex(Problem, "closure_claim_unsupported") as failure:
                case_reader.verify(package)
        self.assertEqual(failure.exception.details["categories"], ["correlation"])

    def test_cancelling_or_a_changed_source_saves_nothing(self):
        self.site(A=polls(7), B=polls(7))
        real = sensors.seal

        def cancel(path, result):
            real(path, result)
            self.assertTrue(self.call("cancel", {})["requested"])

        with patch.object(sensors, "seal", cancel):
            self.refused("import_cancelled", "operation")
        path = next(self.repo.path.glob("work/*/sources/0.pcap"))
        data = path.read_bytes()
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with self.assertRaises(Problem) as failure:
            self.compare()
        self.assertEqual(failure.exception.code, "input_damaged")
        self.assertEqual(self.call("sensor-correlations", {})["total"], 0)

    def test_every_status_with_its_explanation(self):
        def capture(here):
            """`here` is the sensor A. B changes, loses and mistimes some of the packets."""
            plant = polls(7)
            plant.read("poll", 100, 8 if here else 9)
            plant.read("poll", 100, 10, lost=() if here else (1,))
            plant.read("poll", 100, 11)
            for at, *rest in plant.records[-2:]:
                plant.records.append((at + 2 * MS, *rest))
            plant.now += 2 * MS
            plant.read("poll", 100, 12)
            if here:
                plant.connect("other", port=43000).read("other", 100, 1)
            plant.now = START + 30 * MS
            plant.read("poll", 100, 13)
            return plant

        # Frame 14 at B is the response to the fifth register read.
        self.site(A=capture(True), B=pcapng(capture(False), untimed=[14]))
        result = self.compare(
            clocks=[clock("A"), clock("B", (0, START + 20 * MS, 0, 2))],
            window_ns=str(3 * MS),
        )
        rows = [
            (g["status"], *g["counts"].values(), g["visibility"], g["visibility_reasons"])
            for g in result["groups"]
        ]
        self.assertEqual(
            rows,
            [
                ("contradictory", 1, 1, None, []),
                ("partial_visibility", 1, 0, COVERED, []),
                *[("no_candidate", 1, 0, COVERED, [])] * 2,
                *[("no_candidate", 1, 0, PARTLY, ["outside_capture"])] * 3,
                *[("ambiguous", 2, 2, None, [])] * 2,
                ("time_unresolved", 1, 1, None, []),
                *[("clock_unknown", 1, 1, None, [])] * 2,
                *[("candidate", 1, 1, None, [])] * 8,
            ],
        )
        # Digests name the build. Number them, so that the saved sample shows only the shape.
        numbers = {}
        page = canonical(self.call("sensor-correlation", dict(version=result["version"])))
        page = re.sub(
            rb"[0-9a-f]{64}", lambda m: b"%064x" % numbers.setdefault(m[0], len(numbers) + 1), page
        )
        self.assertEqual((SAMPLES / "sensor-correlation.v1.json").read_bytes(), page)
        for name in ("clock-model", "correlation-profile", "sensor-correlation"):
            self.check_schema(json.loads((SAMPLES / f"{name}.v1.json").read_bytes()))

    @unittest.skipIf(os.name == "nt", "the guide uses Bash")
    def test_the_commands_of_the_guide_run_and_print_what_it_says(self):
        guide = (ROOT / "docs/product/SENSORS.md").read_text(encoding="utf-8")
        blocks = re.findall(r"```bash\n(.*?)```", guide, re.DOTALL)
        script = "".join(blocks).replace("cargo build --locked --offline --workspace --bins\n", "")
        script = f"set -eu\ntrap 'rm -rf \"$demo\"' EXIT\n{script}"
        target = str(binary("pcap-session").parent.parent)
        done = subprocess.run(
            ["bash", "-c", script],
            cwd=ROOT,
            env={**os.environ, "CARGO_TARGET_DIR": target},
            capture_output=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(b"{'candidate': 5, 'partial_visibility': 1}\n", done.stdout)
        self.assertRegex(done.stdout, rb"'transaction_id': 2.* missing at B not_observed_in_cov")
