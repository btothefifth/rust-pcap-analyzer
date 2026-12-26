"""The packets of a session are those of the capture, whatever is in them and however many."""

import random
import struct
import subprocess
from ipaddress import ip_address
from unittest.mock import Mock, patch

from scripts import fixture_builder as build
from tools.desktop.investigation import drilldown, session_packets
from tools.desktop.investigation.common import Problem
from tools.tests.captures import SECOND, START, Plant, Site
from tools.tests.native import binary
from tools.tests.test_rotation_store import Rotation


def transfer(rng, files):
    """Two connections with a file in each, in this many captures, and what each packet of the
    first one is: the capture, its frame there, and its record. The clock is set back twice."""
    built = Plant().connect("a", service=8443).connect("b", service=8443)
    captures, truth = [], []
    for n in range(files):
        for i in range(rng.randrange(70, 90)):
            if n in (1, 3) and i == 10:
                built.now -= SECOND // 50
            built.send(rng.choice("aab"), rng.randrange(2), rng.randbytes(rng.randrange(1400)))
        for frame, record in enumerate(built.records, 1):
            if 42000 in struct.unpack("!HH", record[1][34:38]):
                truth.append((n + 1, frame, record))
        captures.append(built.pcap())
        built.records = []
    return captures, truth


def fragment(packet, first, last):
    """These bytes of what an IPv4 packet carries, in a packet of their own."""
    body = packet[20 + first : 20 + last]
    more = 20 + last < len(packet)
    head = struct.pack("!BBHHH", 0x45, 0, 20 + len(body), 7, more << 13 | first // 8)
    head += packet[8:10] + bytes(2) + packet[12:20]
    return head[:10] + struct.pack("!H", build.internet_checksum(head)) + head[12:] + body


def told(row):
    return row["member"], int(row["frame"]), int(row["timestamp_ns"])


class Rotated(Rotation):
    def setUp(self):
        super().setUp()
        self.raw, self.truth = transfer(random.Random(7), 5)
        self.supply(*range(1, 6))
        self.add(5)
        rows = self.site.call("search-sessions", dict(snapshot=self.site.pin))["rows"]
        self.links = {row["initiator_port"]: row["link"] for row in rows}

    def page(self, **place):
        request = dict(snapshot=self.site.pin, link=self.links[42000], **place)
        found = self.site.call("session-packets", request)
        self.assertEqual((found["snapshot"], found["link"]), (request["snapshot"], request["link"]))
        self.assertEqual(
            (found["total"], found["verification"]), (len(self.truth), "record_verified")
        )
        return found

    def test_the_pages_have_every_packet_once(self):
        wanted = [(member, frame, record[0]) for member, frame, record in self.truth]
        self.assertGreater(len(wanted), 101)
        for size in (1, 7, 100, len(wanted), 1000):
            seen, offset = [], 0
            with self.subTest(size), patch.object(session_packets, "LISTED", size):
                while offset is not None and len(seen) < 300:
                    page = self.page(offset=offset)
                    places = [row["packet"] for row in page["packets"]]
                    self.assertEqual(places, list(range(offset, offset + len(places))))
                    seen += map(told, page["packets"])
                    offset = page["next_offset"]
                self.assertEqual(seen, wanted[: len(seen)])
                self.assertEqual(offset, None if len(seen) == len(wanted) else len(seen))
        self.assertEqual(self.page(), self.page(offset=0))
        last = self.page(offset=len(wanted))
        self.assertEqual((last["packets"], last["next_offset"]), ([], None))

    def test_a_page_leaves_out_files_far_from_it(self):
        links, calls = self.links[42000], []
        native = self.site.workspace.native

        def spy(program, operation, *arguments, **options):
            if operation == "packets":
                calls.append(arguments[arguments.index("--members") + 1])
            return native(program, operation, *arguments, **options)

        entry, inputs = self.site.workspace.repo.open_snapshot(
            self.site.workspace.repo.load(), self.site.pin
        )
        workspace = Mock(native=Mock(side_effect=spy, paths=native.paths))
        for n in (0, len(self.truth) - 1):
            request = dict(snapshot=self.site.pin, link=links, packet=n)
            session_packets.listing(workspace, entry, inputs, request)
        self.assertEqual(calls, ["1-3", "3-5"])

    def test_a_time_gives_the_first_packet_from_then_on(self):
        times = [record[0] for *_, record in self.truth]
        self.assertNotEqual(times, sorted(times))
        for time in [
            *random.Random(1).sample(times, 12),
            min(times) - 1,
            max(times),
            max(times) + 1,
        ]:
            for wanted in (time, time + 1):
                with self.subTest(wanted):
                    later = (n for n, at in enumerate(times) if at >= wanted)
                    page = self.page(from_ns=str(wanted))
                    self.assertEqual(page["offset"], next(later, len(times)))
                    self.assertEqual(page["packets"], self.page(offset=page["offset"])["packets"])
                    self.assertEqual(
                        page["next_offset"], self.page(offset=page["offset"])["next_offset"]
                    )
        self.assertEqual(self.page(from_ns="-" + "9" * 38)["offset"], 0)
        self.assertEqual(self.page(from_ns="9" * 38)["offset"], len(times))

    def test_one_packet_shows_its_bytes_and_what_they_say(self):
        with patch.object(session_packets, "SHOWN", 1000):
            for n in random.Random(2).sample(range(len(self.truth)), 20):
                member, frame, (time, raw, _) = self.truth[n]
                page = self.page(packet=n)
                (row,) = page["packets"]
                self.assertEqual((row["packet"], page["offset"], page["next_offset"]), (n, n, None))
                self.assertEqual(told(row), (member, frame, time))
                self.assertEqual(row["data_hex"], raw[:1000].hex())
                self.assertEqual((row["captured_bytes"], row["original_bytes"]), (len(raw),) * 2)
                ports = struct.unpack("!HH", raw[34:38])
                sequence, acknowledged, _, flags = struct.unpack("!IIBB", raw[38:48])
                self.assertEqual([row[end]["port"] for end in ("source", "destination")], [*ports])
                self.assertEqual(row["source"]["address"], str(ip_address(raw[26:30])))
                self.assertEqual(row["destination"]["address"], str(ip_address(raw[30:34])))
                self.assertEqual(
                    row["tcp"],
                    dict(sequence=sequence, acknowledgement=acknowledged, flags=flags),
                )
                self.assertEqual((row["transport"], row["payload_bytes"]), ("tcp", len(raw) - 54))
        self.assertTrue(all(row["data_hex"] == "" for row in self.page()["packets"]))

    def test_other_requests_are_refused(self):
        link, total = self.links[42000], len(self.truth)
        part = dict(first="1", last="5")
        for code, wrong in (
            ("invalid_request", dict(offset=total + 1)),
            ("invalid_request", dict(packet=total)),
            ("invalid_request", dict(packet=-1)),
            ("invalid_request", dict(packet=None)),
            ("invalid_request", dict(offset=1.0)),
            ("invalid_request", dict(offset=True)),
            ("invalid_request", dict(from_ns=5)),
            ("invalid_request", dict(from_ns="1" * 39)),
            ("invalid_request", dict(offset=0, packet=0)),
            ("invalid_request", dict(limit=5)),
            ("invalid_request", dict(link=dict(link, part=part))),
            ("invalid_request", dict(link=None)),
            ("snapshot_mismatch", dict(link=dict(link, session="0" * 64))),
            ("snapshot_mismatch", dict(link=dict(link, input="0" * 64))),
            ("snapshot_mismatch", dict(link=dict(link, snapshot="0" * 64))),
        ):
            request = dict(dict(snapshot=self.site.pin, link=link), **wrong)
            with self.subTest(wrong), self.assertRaises(Problem) as caught:
                self.site.call("session-packets", request)
            self.assertEqual(caught.exception.code, code)
        with patch.object(self.site.workspace, "shared", Mock()) as shared:
            self.page()
            shared.authorize.assert_called_with("reader")

    def test_an_answer_about_another_session_is_not_shown(self):
        given = drilldown.packets
        for wrong in (dict(session="0" * 64), dict(verification="none")):
            with (
                self.subTest(wrong),
                patch.object(drilldown, "packets", lambda *a, **k: given(*a, **k) | wrong),  # noqa: B023
                self.assertRaises(Problem) as caught,
            ):
                self.page()
            self.assertEqual(caught.exception.code, "identity_mismatch")

    def test_the_program_takes_a_place_or_a_time(self):
        data = self.newest()
        run, source, flags = drilldown._locate(data)
        argv = [binary("pcap-session"), "packets", run, source, self.links[42000]["session"]]
        for options, code in (
            (["--from", "3"], 0),
            (["--from-ns", "3"], 0),
            (["--from", "3", "--from-ns", "3"], 2),
            (["--from-ns", "3", "--from", "3"], 2),
            (["--session", "0" * 64], 2),
            (["--part", "1-2"], 2),
        ):
            with self.subTest(options):
                done = subprocess.run([*map(str, (*argv, *options, *flags))], capture_output=True)
                self.assertEqual(done.returncode, code, done.stderr)

    def test_an_older_snapshot_has_only_its_own_files(self):
        old = self.site.pin
        self.assertEqual(self.page()["total"], len(self.truth))
        self.raw.append(Plant(start=START + 900 * SECOND).pcap())
        self.supply(6)
        self.add(6)
        request = dict(snapshot=old, link=self.links[42000], offset=len(self.truth) - 1)
        found = self.site.call("session-packets", request)
        self.assertEqual((len(found["packets"]), found["next_offset"]), (1, None))
        # The new file has none of its packets.
        self.links[42000] = dict(self.links[42000], snapshot=self.site.pin)
        found = self.page(offset=len(self.truth) - 1)
        self.assertEqual((len(found["packets"]), found["next_offset"]), (1, None))
        run, source, flags = drilldown._locate(self.newest())
        place = ("--from", str(len(self.truth)), "--count", "1")
        session = self.links[42000]["session"]
        native = self.site.workspace.native
        report = native("pcap-session", "packets", run, source, session, *place, *flags)
        self.assertEqual((len(report["packets"]), report["next"]), (1, None))


class Alone(Rotation):
    def test_a_capture_of_its_own_and_other_transports(self):
        client, server = ip_address("192.0.2.1").packed, ip_address("192.0.2.2").packed
        built = Plant().connect("a")
        for n in range(150):
            built.read("a", n, n)
        datagram = build.udp(b"question", client, server, 41000, 53)
        built.frame(build.ethernet(build.ipv4(datagram, build.PROTOCOL_UDP, client, server)))
        # A larger one, sent in two.
        whole = build.ipv4(
            build.udp(bytes(1592), client, server, 41001, 53), build.PROTOCOL_UDP, client, server
        )
        for first, last in ((0, 800), (800, 1600)):
            built.frame(build.ethernet(fragment(whole, first, last)))
        site = Site(self, {("x.pcap", "local"): built})
        rows = site.call("search-sessions", dict(snapshot=site.pin))["rows"]
        for row in rows:
            page = site.call("session-packets", dict(snapshot=site.pin, link=row["link"]))
            self.assertEqual(page["total"], int(row["frame_count"]))
            with self.subTest(row["transport"]):
                if row["transport"] == "tcp":
                    self.assertEqual((page["total"], page["next_offset"]), (303, 100))
                    end = site.call(
                        "session-packets", dict(snapshot=site.pin, link=row["link"], offset=300)
                    )
                    frames = [int(row["frame"]) for row in end["packets"]]
                    self.assertEqual((frames, end["next_offset"]), ([301, 302, 303], None))
                    continue
                if page["total"] == 2:
                    for packet in page["packets"]:
                        self.assertEqual((packet["fragment"], packet["ip_protocol"]), (True, 17))
                        self.assertEqual(packet["source"], dict(address="192.0.2.1", port=None))
                    continue
                (packet,) = page["packets"]
                self.assertEqual((packet["transport"], packet["tcp"]), ("udp", None))
                self.assertFalse(packet["fragment"])
                self.assertEqual((packet["member"], packet["payload_bytes"]), (0, 8))
        self.assertEqual(sorted(row["transport"] for row in rows), ["tcp", "udp", "udp"])

    def test_a_session_beyond_one_export_is_listed(self):
        built = Plant().connect("a", service=8443)
        for n in range(17000):
            built.send("a", n % 2, b"\x17\x03\x03")
        site = Site(self, {("x.pcap", "local"): built})
        (row,) = site.call("search-sessions", dict(snapshot=site.pin))["rows"]
        with self.assertRaises(Problem) as caught:
            site.call("open", dict(snapshot=site.pin, link=row["link"]))
        self.assertEqual(caught.exception.code, "limit_exceeded")
        request = dict(snapshot=site.pin, link=row["link"])
        page = site.call("session-packets", dict(request, offset=16990))
        self.assertEqual((page["total"], len(page["packets"])), (17003, 13))
        time = built.records[16500][0]
        page = site.call("session-packets", dict(request, from_ns=str(time)))
        self.assertEqual((page["offset"], page["next_offset"]), (16500, 16600))


del Rotation
