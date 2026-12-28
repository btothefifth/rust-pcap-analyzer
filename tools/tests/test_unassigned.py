"""The packets that the index put in no session, read from the capture itself."""

import struct
import unittest
from array import array
from ipaddress import ip_address
from pathlib import Path
from unittest import mock

from scripts import fixture_builder as build
from tools.desktop.investigation import baseline_inputs, semantic_search, unassigned
from tools.desktop.investigation.common import Problem
from tools.tests.captures import CLIENT, RST, SERVER, START, Plant, Site, classic, ports

ENDS = ip_address(CLIENT).packed, ip_address(SERVER).packed
OUTSIDE = ip_address("198.51.100.1").packed, ip_address("198.51.100.2").packed
WANTED = CLIENT, 1024, SERVER, 502
UNKNOWN = CLIENT, None, SERVER, None


def tcp(data=b"data"):
    return build.tcp(data, *ENDS, 1024, 502, 1, 1, 24, window=1)


def packet(data=b"data"):
    return build.ipv4(tcp(data), build.PROTOCOL_TCP, *ENDS)


def outer(protocol, data):
    return build.ipv4(data, protocol, *OUTSIDE)


def datagram(port, data):
    return outer(build.PROTOCOL_UDP, build.udp(data, *OUTSIDE, 41000, port))


def version_6(protocol, data):
    ends = (ip_address(f"2001:db8::{n}").packed for n in (1, 2))
    return struct.pack("!IHBB", 6 << 28, len(data), protocol, 64) + b"".join(ends) + data


def read(raw, link=101, size=None, firsts=None):
    firsts = unassigned.Firsts() if firsts is None else firsts
    return unassigned.conversation(link, raw, size or len(raw), firsts)


UNREADABLE = ValueError, IndexError, struct.error


class Conversations(unittest.TestCase):
    def test_link_types(self):
        frames = {
            1: build.ethernet(packet()),
            113: bytes(14) + b"\x08\x00" + packet(),
            276: b"\x08\x00" + bytes(18) + packet(),
            0: struct.pack("<I", 2) + packet(),
            101: packet(),
            228: packet(),
        }
        for link, raw in frames.items():
            with self.subTest(link=link):
                self.assertEqual(read(raw, link), WANTED)
        # The length of the frame is where the type is.
        for head in ("aaaa030000000800", "aaaa030000f80800", "060603"):
            raw = build.ethernet(bytes.fromhex(head) + packet(), 60)
            with self.subTest(head=head):
                self.assertEqual(read(raw, 1), WANTED)
        with self.assertRaises(ValueError):
            read(frames[1], 147)

    def test_wifi(self):
        message = b"\xaa\xaa\x03\0\0\0\x08\0" + packet()

        def frame(control, more=b"", data=message):
            return struct.pack("<H", control) + bytes(22) + more + data

        wired = {
            "usual": frame(0x0108),
            "with_priority": frame(0x0188, bytes(2)),
            "with_priority_and_filled": frame(0x0188, bytes(4)),
            "with_all_fields": frame(0x8388, bytes(12)),
            "over_a_bridge": frame(0x0108, data=message[:5] + b"\xf8" + message[6:]),
            "old_and_filled": frame(0x0188, bytes(4), b"\x06\x06\x03" + packet()),
        }
        for name, raw in wired.items():
            with self.subTest(name):
                self.assertEqual(read(raw, 105), WANTED)
                self.assertEqual(read(b"\0\0\x09\0" + bytes(5) + raw, 127), WANTED)
        nothing = {
            "confirms": b"\xd4\0" + bytes(8),
            "beacon": frame(0x0080),
            "no_data": frame(0x0148, data=b""),
            "encrypted": frame(0x4108),
            "of_a_bridge": frame(0x0108, data=b"\x42\x42\x03" + bytes(20)),
            "with_a_wish": frame(0x0188, b"\0\1", b"\x42\x42\x03" + bytes(20)),
            "says_who_it_is": frame(0x0108, data=bytes.fromhex("0001af810100")),
            "key": frame(0x0108, data=b"\xaa\xaa\x03\0\0\0\x88\x8e" + bytes(20)),
        }
        for name, raw in nothing.items():
            with self.subTest(name):
                self.assertIsNone(read(raw, 105))
        unread = {
            "several": frame(0x0188, b"\x80\0"),
            "divided": frame(0x0508),
            "in_a_mesh": frame(0x0388, bytes(6) + b"\0\1" + bytes.fromhex("001001000000")),
            "cut": frame(0x0108)[:30],
        }
        for name, raw in unread.items():
            with self.subTest(name), self.assertRaises(UNREADABLE):
                read(raw, 105)

    def test_only_packets_with_data_count(self):
        # Bytes after the packet only fill the frame.
        self.assertEqual(read(packet(b"") + bytes(6)), ())
        self.assertEqual(read(datagram(502, b"")), ())
        self.assertIsNone(read(outer(1, bytes(20))))

    def test_tunnels(self):
        inside, frame = packet(), build.ethernet(packet())
        labels = b"\x00\x01\x00\x40\x00\x02\x01\x40"
        packets = dict(
            ip_in_ip=outer(4, inside),
            gre=outer(47, b"\0\0\x08\0" + inside),
            gre_with_all_fields=outer(47, b"\xb0\0\x08\0" + bytes(12) + inside),
            gre_with_frames=outer(47, b"\0\0\x65\x58" + frame),
            vxlan=datagram(4789, bytes(8) + frame),
            geneve=datagram(6081, b"\x01\0\x65\x58" + bytes(4 + 4) + frame),
            geneve_with_ip=datagram(6081, b"\0\0\x08\0" + bytes(4) + inside),
            mpls=outer(47, b"\0\0\x88\x47" + labels + inside),
            twice=outer(4, datagram(4789, bytes(8) + frame)),
            version_6=version_6(4, inside),
            authenticated=version_6(51, b"\x04\x04" + bytes(22) + inside),
            authenticated_4=outer(51, b"\x04\x04" + bytes(22) + inside),
            ppp=outer(47, b"\0\0\x88\x0b\xff\x03\0\x21" + inside),
            short_ppp=outer(47, b"\x30\x81\x88\x0b" + bytes(12) + b"\x21" + inside),
        )
        for name, raw in packets.items():
            with self.subTest(name):
                self.assertEqual(read(raw), WANTED)
        tagged = bytes(12) + b"\x88\xa8\0\1\x81\0\0\2\x08\0" + inside
        self.assertEqual(read(tagged, 1), WANTED)
        long = bytes(12) + struct.pack("!H", len(inside) + 8) + b"\xaa\xaa\x03\0\0\0\x08\0" + inside
        self.assertEqual(read(long, 1), WANTED)
        self.assertEqual(read(long[:12] + b"\x81\0\0\x14" + long[12:], 1), WANTED)
        self.assertEqual(read(build.ipv4(tcp(), 6, *ENDS)), WANTED)
        header = b"\x06\x04" + bytes(22)
        self.assertEqual(read(build.ipv4(header + tcp(), 51, *ENDS)), WANTED)
        # Encrypted packets have another number, and some only confirm that others came.
        self.assertIsNone(read(outer(47, b"\x30\x01\x88\x0b" + bytes(8) + b"\0\xfd" + bytes(9))))
        self.assertEqual(read(outer(47, b"\x20\x81\x88\x0b" + bytes(8))), ())

    def test_what_nobody_can_read_is_not_called_empty(self):
        frame = build.ethernet(packet())
        deep = packet()
        for _ in range(unassigned.DEPTH + 1):
            deep = outer(4, deep)
        loop = bytearray(outer(4, b""))
        loop[0] = 0x40
        packets = dict(
            pppoe=build.ethernet(bytes(40), 0x8864),
            erspan=build.ethernet(outer(47, b"\0\0\x88\xbe" + frame)),
            gre_with_a_route=build.ethernet(outer(47, b"\x40\0\x08\0" + bytes(40))),
            labels_before_a_frame=build.ethernet(b"\0\1\1\x40" + bytes(4) + frame, 0x8847),
            deep=build.ethernet(deep),
            no_header=build.ethernet(bytes(loop)),
            frames_in_frames=(bytes(12) + b"\x65\x58") * 1200,
            tags_in_tags=bytes(12) + b"\x81\0\0\1" * 1200 + b"\x08\0" + packet(),
            headers_in_headers=build.ethernet(
                outer(51, b"\x33\0" + bytes(6) + (b"\x33\0" + bytes(6)) * 1200)
            ),
            headers_after_that=build.ethernet(
                version_6(51, b"\x3c\x04" + bytes(22) + tcp()), 0x86DD
            ),
            nothing=frame[:10],
            half_an_address=frame[:30],
            ports_of_a_tunnel=build.ethernet(datagram(4789, bytes(8) + frame))[:36],
        )
        for name, raw in packets.items():
            with self.subTest(name), self.assertRaises(UNREADABLE):
                read(raw, 1)

    def test_fragments(self):
        def fragment(raw, field):
            return raw[:6] + field + raw[8:]

        self.assertEqual(read(fragment(packet(), b"\x20\x00")), WANTED)
        self.assertEqual(read(fragment(packet(), b"\x00\x10")), UNKNOWN)
        self.assertIsNone(read(fragment(outer(1, bytes(20)), b"\x00\x10")))
        # The first fragment has the header and no data yet.
        self.assertEqual(read(fragment(packet(b""), b"\x20\x00")), WANTED)
        later = version_6(44, struct.pack("!BBHI", 6, 0, 80 << 3, 7) + b"data")
        self.assertEqual(read(later), ("2001:db8::1", None, "2001:db8::2", None))
        hidden = version_6(44, struct.pack("!BBHI", 60, 0, 80 << 3, 7) + b"data")
        # Without its first fragment it can be anything, also a tunnel.
        for raw in (hidden, fragment(datagram(502, b"data"), b"\x00\x10")):
            with self.assertRaises(ValueError):
                read(raw)
        first = version_6(44, struct.pack("!BBHI", 6, 0, 1, 7) + tcp())
        self.assertEqual(read(first)[1::2], (1024, 502))

    def test_the_first_fragment_tells_whose_the_others_are(self):
        def fragment(port, number, field):
            raw = datagram(port, bytes(8) + build.ethernet(packet()))
            return raw[:4] + bytes([0, number]) + field + raw[8:]

        firsts = unassigned.Firsts()
        for number, (port, wanted) in enumerate(((4789, WANTED), (53, None))):
            first = read(fragment(port, number, b"\x20\x00"), firsts=firsts)
            self.assertEqual(first[1::2], wanted[1::2] if wanted else (41000, 53))
            self.assertEqual(read(fragment(port, number, b"\x00\x10"), firsts=firsts), first)
        with self.assertRaises(ValueError):
            read(fragment(53, 9, b"\x00\x10"), firsts=firsts)
        with mock.patch.object(unassigned, "_FIRSTS", 2):
            read(fragment(53, 3, b"\x20\x00"), firsts=firsts)
        self.assertEqual(len(firsts), 1)

    def test_fragments_on_two_vlans_are_of_two_packets(self):
        def fragment(vlan, port, field):
            raw = datagram(port, bytes(24))
            raw = raw[:6] + field + raw[8:]
            return build.ethernet(struct.pack("!HH", 0x6000 | vlan, 0x0800) + raw, 0x8100)

        firsts = unassigned.Firsts()
        for vlan, port in ((10, 502), (20, 443)):
            read(fragment(vlan, port, b"\x20\x00"), link=1, firsts=firsts)
        for vlan, port in ((10, 502), (20, 443)):
            found = read(fragment(vlan, port, b"\x00\x10"), link=1, firsts=firsts)
            self.assertEqual((found[3], firsts.vlans, firsts.path), (port, (vlan,), ()))
        read(outer(4, fragment(10, 502, b"\0\0")[18:]), firsts=firsts)
        self.assertEqual((firsts.vlans, firsts.path), ((), None))

    def test_the_other_fragments_are_from_the_same_place_and_time(self):
        inside = bytes(12) + b"\x81\0\0\x14\x08\0" + packet()
        whole = datagram(4789, bytes(8) + inside)
        first, last = (whole[:6] + field + whole[8:] for field in (b"\x20\x00", b"\x00\x10"))
        firsts = unassigned.Firsts()
        firsts.interface, firsts.time = 1, 5
        read(first, firsts=firsts)
        self.assertEqual(
            (firsts.vlans, firsts.path), ((20,), ("vxlan:0@198.51.100.1,198.51.100.2",))
        )
        self.assertEqual(read(last, firsts=firsts), WANTED)
        firsts.time += unassigned._TOGETHER
        self.assertEqual(read(last, firsts=firsts), WANTED)
        for interface, time in ((2, 5), (1, None), (1, 6 + unassigned._TOGETHER)):
            firsts.interface, firsts.time = interface, time
            with self.subTest(interface=interface, time=time), self.assertRaises(ValueError):
                read(last, firsts=firsts)

    def test_what_fills_a_frame_is_no_part_of_the_message(self):
        raw = outer(47, bytes.fromhex("00000800") + packet())
        first = raw[:2] + struct.pack("!H", 36) + raw[4:6] + b"\x20\x00" + raw[8:36]
        frame = build.ethernet(first).ljust(60, b"\0")
        with self.assertRaises(UNREADABLE):
            read(frame, 1)

    def test_a_time_between_two_nanoseconds_is_unknown(self):
        def time(ticks, exponent, kind=2):
            raw = struct.pack("<7I", 6, 60, 0, ticks >> 32, ticks & 0xFFFFFFFF, 1, 1)
            return unassigned._time("<", raw, (*[0] * 8, kind, exponent, 5))[0]

        self.assertEqual(time(1 << 9, 10), 5_500_000_000)
        self.assertIsNone(time(1, 10))
        self.assertEqual(time(1_000_001, 6, 1), 6_000_001_000)
        self.assertIsNone(time(1_000_001, 12, 1))
        # The year 2128, and one that an array has no room for.
        self.assertEqual(time(4_999_999_995 * 10**9, 9, 1), 5 * 10**18)
        self.assertIsNone(time(10**19, 9, 1))

    def test_a_cut_packet_tells_as_much_as_is_left(self):
        whole = packet()
        for snap, wanted in {40: WANTED, 32: WANTED, 24: WANTED, 23: UNKNOWN, 20: UNKNOWN}.items():
            self.assertEqual(read(whole[:snap], size=len(whole)), wanted, snap)
        empty = packet(b"")
        for snap in (33, 23, 20):
            self.assertEqual(read(empty[:snap], size=len(empty)), ())
        # The length of the header is wrong, and then nobody knows where the data begins.
        for size in (0x10, 0xF0):
            damaged = bytearray(whole)
            damaged[32] = size
            self.assertEqual(read(bytes(damaged)), WANTED)


class Files(unittest.TestCase):
    def setUp(self):
        self.plant = Plant().connect("a").read("a", 100, 1)
        self.plant.send("a", 0, flags=RST)
        for n in range(4):
            self.plant.read("a", 100, n)

    def data(self):
        site = Site(self, {("a.pcap", "tap"): self.plant})
        repo = site.workspace.repo
        (data,) = repo.open_snapshot(repo.load(), site.pin)[1].values()
        return data

    def of(self, data, *check):
        unassigned.kept.__init__()
        return unassigned.of(data, 0, *check)

    def test_one_flow_for_each_direction(self):
        flows, unread = self.of(self.data())
        self.assertEqual(unread, 0)
        self.assertEqual(sorted(flow[1::2][0] for flow in flows), [502, 42000])
        self.assertEqual([len(flow.times) for flow in flows], [4, 4])
        self.assertEqual({flow.reason for flow in flows}, {"closed_generation_requires_syn"})

    def test_the_scope_of_a_packet_is_the_one_that_the_index_gives(self):
        """What the two say must be equal text, or a loss in a tunnel is not one of its devices."""
        frame = build.ethernet(packet())
        inner = frame[:12] + b"\x81\0\0\x15" + frame[12:]
        labels = b"\x00\x01\x00\x40\x00\x02\x01\x40"
        frames = dict(
            plain=frame,
            tagged=frame[:12] + b"\x88\xa8\0\x14\x81\0\0\x15" + frame[12:],
            gre=build.ethernet(outer(47, b"\0\0\x08\0" + packet())),
            gre_with_a_key=build.ethernet(outer(47, b"\x20\0\x08\0\0\1\0\7" + packet())),
            gre_with_all=build.ethernet(
                outer(47, b"\x30\0\x65\x58" + b"\0\0\0\x09" + bytes(4) + inner)
            ),
            vxlan=build.ethernet(datagram(4789, b"\x08\0\0\0\0\1\2\0" + inner)),
            geneve=build.ethernet(datagram(6081, b"\0\0\x65\x58\0\1\3\0" + frame)),
            mpls=build.ethernet(labels + packet(), 0x8847),
            mpls_in_gre=build.ethernet(outer(47, b"\0\0\x88\x47" + labels + packet())),
        )
        records = [(START + n, raw, len(raw)) for n, raw in enumerate(frames.values())]
        cooked = struct.pack("!HHIHBB8s", 0x0800, 0, 7, 1, 0, 6, bytes(8)) + packet()
        captures = {
            "all": (classic(records), frames),
            "ports": (ports(a=[], b=records), frames),
            "devices": (classic([(START, cooked, len(cooked))], 276), dict(cooked=cooked)),
        }
        for name, (raw, wanted) in captures.items():
            site = Site(self, {("a.pcap", "tap"): raw})
            repo = site.workspace.repo
            (data,) = repo.open_snapshot(repo.load(), site.pin)[1].values()
            told = [baseline_inputs._place(row) for row in semantic_search.sessions(data).values()]
            scope, firsts = unassigned._scopes(data, 0), unassigned.Firsts()
            for kind, raw in wanted.items():
                with self.subTest(name, frame=kind):
                    ends = read(raw, 276 if name == "devices" else 1, firsts=firsts)
                    self.assertEqual(ends, WANTED)
                    place = scope((0, int(name == "ports")), firsts)
                    found = [text for text, both in told if text == place]
                    self.assertEqual(len(found), 1, place)
            self.assertEqual(len(told), len(wanted))

    def test_a_limit_is_told(self):
        data = self.data()
        for name, limit, seen in (("PACKETS", 3, 3), ("FLOWS", 1, 4), ("BYTES", 200, None)):
            with self.subTest(name), mock.patch.object(unassigned, name, limit):
                flows, unread = self.of(data)
                found = sum(len(flow.times) for flow in flows)
                self.assertEqual(found + unread, 8)
                self.assertLess(found, 8)
                if seen:
                    self.assertEqual(found, seen)

    def test_packets_of_foreign_protocols_do_not_use_up_the_limit(self):
        """There can be millions of them, and a few say what the others are."""
        for n in range(6):
            self.plant.frame(build.ethernet(bytes(60), 0x88B8 if n % 2 else 0x8892))
            self.plant.frame(build.ethernet(outer(2, bytes(8))))
        with (
            mock.patch.object(unassigned, "FOREIGN", 2),
            mock.patch.object(unassigned, "PACKETS", 8),
        ):
            flows, unread = self.of(self.data())
            self.assertEqual((len(flows), unread), (2, 0))
            # These could hold anything.
            self.plant.records.insert(0, self.plant.records[-1])
            self.plant.records[0] = START, build.ethernet(bytes(60), 0x8864), 74
            flows, unread = self.of(self.data())
        self.assertEqual((len(flows), unread), (3, 11))

    def test_files_that_are_not_the_imported_ones(self):
        data = self.data()
        run = Path(data["directory"]) / data["runs"]["0"]
        places = {
            run / "unassigned-frames.ndjson": 20,
            run / "range-index.bin": 60,
            Path(data["directory"]) / "sources/0.pcap": -1,
        }
        for path, at in places.items():
            raw = bytearray(path.read_bytes())
            mode = path.stat().st_mode
            other = raw[:]
            other[at] ^= 1
            path.chmod(0o600)
            with self.subTest(path.name):
                path.write_bytes(other)
                # Neither the answer from before counts, nor is there a new one.
                self.assertIsNone(unassigned.of(data, 0))
                self.assertIsNone(self.of(data))
                path.write_bytes(raw)
                self.assertEqual(len(self.of(data)[0]), 2)
            path.chmod(mode)

    def test_a_failure_and_a_signal_are_not_kept(self):
        data = self.data()
        cancelled = Problem("import_cancelled", "import", "retry")
        limit = Problem("baseline_limit", "time_ms", "reduce_input")
        for problem in (cancelled, limit, TimeoutError("late")):
            check = mock.Mock(side_effect=[None, problem])
            if isinstance(problem, Problem):
                with self.assertRaises(Problem):
                    self.of(data, check)
            else:
                self.assertIsNone(self.of(data, check))
            self.assertEqual(len(unassigned.of(data, 0)[0]), 2)

    def test_answers_are_kept_by_their_size(self):
        kept = unassigned._Kept()
        flow = unassigned.Flow(*WANTED, "reason", array("q", [START] * 60), 0)
        with mock.patch.object(unassigned, "_KEPT", 250):
            for key in "abc":
                kept.put(key, ((flow,), 0))
                kept.get("a")
        self.assertEqual([key for key in "abc" if kept.get(key)], ["a", "c"])
        self.assertEqual(kept.size, 202)


if __name__ == "__main__":
    unittest.main()
