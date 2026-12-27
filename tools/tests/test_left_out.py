"""A search over connections says what it cannot see."""

import struct
import unittest
from ipaddress import ip_address
from unittest import mock

from scripts import fixture_builder as build
from tools.desktop.investigation import left_out, semantic_search, timeline_service, unassigned
from tools.desktop.investigation.common import Problem
from tools.tests import stations
from tools.tests.captures import CLIENT, RST, SECOND, SERVER, START, Plant, Site

MINUTE = 60 * SECOND
REQUEST, REPLY = "0300640001", "0302002a"


def over_udp(plant, polls, port=502, request=None):
    ends = [(ip_address(CLIENT).packed, 41000), (ip_address(SERVER).packed, port)]
    for n in range(polls):
        for side, pdu in enumerate((REQUEST, REPLY)):
            (source, sport), (target, dport) = ends[side], ends[1 - side]
            data = request or build.modbus_adu(bytes.fromhex(pdu), n, 1)
            datagram = build.udp(data, source, target, sport, dport)
            packet = build.ipv4(datagram, build.PROTOCOL_UDP, source, target)
            plant.frame(build.ethernet(packet, build.ETHERTYPE_IPV4))
    return plant


def polls(plant, name, count, **options):
    for n in range(count):
        plant.read(name, 100, n, **options)
    return plant


def reset(**options):
    """Five polls, a stray reset packet, and twenty more polls as if nothing had happened."""
    plant = polls(Plant(**options).connect("a"), "a", 5)
    plant.send("a", 0, flags=RST)
    return polls(plant, "a", 20)


class LeftOut(unittest.TestCase):
    def found(self, plant, relation="exchanges", site=None, **selector):
        site = site or Site(self, {("a.pcap", "tap"): plant})
        found = site.search(relation=relation, selector=selector)
        told = found["left_out"]
        self.assertEqual(found["coverage"], found["completeness"]["capture"])
        self.assertEqual(found["coverage"] == "incomplete", bool(found["reasons"]))
        return len(found["rows"]), found["reasons"], told

    def test_nothing_is_left_out_of_an_ordinary_capture(self):
        plant = polls(Plant().connect("a"), "a", 5).close("a")
        # ARP belongs to no connection and has no message.
        plant.frame(build.ethernet(bytes(28), 0x0806))
        rows, reasons, told = self.found(plant)
        self.assertEqual((rows, reasons), (5, []))
        self.assertEqual(
            told,
            dict(
                packets=0,
                packet_reasons={},
                first_time_ns=None,
                last_time_ns=None,
                packets_not_examined=0,
                files_not_examined=0,
                udp_sessions=0,
                not_recorded=[],
            ),
        )

    def test_packets_after_a_reset_are_counted(self):
        rows, reasons, told = self.found(reset())
        self.assertEqual((rows, reasons), (5, ["packets_without_session"]))
        self.assertEqual(told["packet_reasons"], {"closed_generation_requires_syn": 40})
        self.assertEqual(int(told["first_time_ns"]) - START, 14_000_000)
        self.assertEqual(int(told["last_time_ns"]) - START, 53_000_000)

    def test_a_reused_port_whose_start_was_not_recorded_is_counted(self):
        plant = polls(Plant().connect("a", port=1024), "a", 5).close("a")
        plant.now += 10 * SECOND
        plant.connect("a", port=1024, handshake=False, sequence=(900000, 800000))
        rows, _, told = self.found(polls(plant, "a", 20))
        self.assertEqual((rows, told["packets"]), (5, 40))

    def test_only_packets_that_the_search_is_about_count(self):
        site = Site(self, {("a.pcap", "tap"): reset()})
        ends = [f"{CLIENT}:42000", f"{SERVER}:502"]
        after = [str(START + 14_000_000), str(START + SECOND)]
        for selector in (
            dict(port=502),
            dict(port=42000),
            dict(address=SERVER),
            dict(tuple=ends),
            dict(tuple=ends[::-1]),
            dict(time_ns=after),
        ):
            self.assertEqual(self.found(None, site=site, **selector)[2]["packets"], 40, selector)
        for selector in (
            dict(port=80),
            dict(address="192.0.2.9"),
            dict(tuple=[ends[0], f"{SERVER}:503"]),
            dict(time_ns=[str(START), after[0]]),
        ):
            self.assertEqual(self.found(None, site=site, **selector)[2]["packets"], 0, selector)
        # Nothing on this port looks like DNP3 or IEC 104.
        self.assertEqual(self.found(None, "points", site)[1:][0], [])

    def test_a_named_session_counts_only_its_own_ends(self):
        plant = reset().connect("b")
        polls(plant, "b", 3)
        site = Site(self, {("a.pcap", "tap"): plant})
        counts = {}
        for row in site.search(relation="exchanges")["rows"]:
            told = self.found(None, site=site, sessions=[row["session"]])[2]
            counts[row["session"]] = told["packets"]
        self.assertEqual(sorted(counts.values()), [0, 40])

    def test_other_traffic_after_a_reset_does_not_matter(self):
        plant = polls(Plant().connect("a"), "a", 5).connect("web", service=443)
        plant.send("web", 0, b"\x16\x03\x01" + bytes(40))
        plant.send("web", 0, flags=RST)
        plant.send("web", 0, b"\x16\x03\x01" + bytes(40))
        site = Site(self, {("a.pcap", "tap"): plant})
        self.assertEqual(self.found(None, site=site)[2]["packets"], 0)
        # Whoever asks for this port wants to know.
        self.assertEqual(self.found(None, site=site, port=443)[2]["packets"], 1)

    def test_a_port_where_modbus_was_seen_counts_like_its_own(self):
        plant = polls(Plant().connect("a", service=15020), "a", 5)
        plant.send("a", 0, flags=RST)
        self.assertEqual(self.found(polls(plant, "a", 2))[2]["packets"], 4)

    def test_packets_without_data_do_not_matter(self):
        plant = polls(Plant().connect("a"), "a", 5)
        plant.send("a", 0, flags=RST)
        for side in (0, 1):
            plant.send("a", side, flags=16)
        self.assertEqual(self.found(plant)[1], [])

    def test_packets_that_the_recorder_cut_are_counted(self):
        # 64 bytes hold all headers, 40 no length of the TCP header, 36 one port, 30 no address
        # of the receiver, and 20 nothing of IP.
        for snap in (64, 40, 36, 30, 20):
            for vlans in ((), (7,)):
                with self.subTest(snap=snap, vlans=vlans):
                    plant = Plant(vlans=vlans).connect("a")
                    for n in range(4):
                        for side, pdu in enumerate((REQUEST, REPLY)):
                            data = build.modbus_adu(bytes.fromhex(pdu), n, 1)
                            plant.send("a", side, data, snap=snap)
                    rows, reasons, told = self.found(plant)
                    self.assertEqual((rows, reasons), (0, ["packets_without_session"]))
                    self.assertEqual(told["packets"], 8)

    def test_version_6_of_ip(self):
        ends = dict(client="2001:db8::1", server="2001:db8::2")
        plant = polls(Plant().connect("a", **ends), "a", 5)
        plant.send("a", 0, flags=RST)
        site = Site(self, {("a.pcap", "tap"): polls(plant, "a", 2)})
        for selector in ({}, dict(address="2001:0db8::2")):
            self.assertEqual(self.found(None, site=site, **selector)[2]["packets"], 4)

    def test_inside_a_tunnel_nobody_can_tell_whose_they_are(self):
        inner = reset()
        plant = Plant()
        ends = ip_address("198.51.100.1").packed, ip_address("198.51.100.2").packed
        for _, raw, _ in inner.records:
            # GRE
            packet = build.ipv4(b"\0\0\x08\0" + raw[14:], 47, *ends)
            plant.frame(build.ethernet(packet, build.ETHERTYPE_IPV4))
        site = Site(self, {("a.pcap", "tap"): plant})
        rows, _, told = self.found(None, site=site, address=SERVER)
        self.assertEqual((rows, told["packets"]), (5, 40))

    def test_messages_over_udp(self):
        rows, reasons, told = self.found(over_udp(Plant(), 3))
        self.assertEqual((rows, reasons, told["udp_sessions"]), (0, ["udp_not_decoded"], 1))
        site = Site(self, {("a.pcap", "tap"): over_udp(Plant(), 3)})
        self.assertEqual(self.found(None, site=site, address=CLIENT)[2]["udp_sessions"], 1)
        self.assertEqual(self.found(None, site=site, address="192.0.2.9")[1], [])
        self.assertEqual(self.found(None, "points", site)[1], [])
        # A name service is none of these protocols.
        self.assertEqual(self.found(over_udp(Plant(), 3, 53, bytes(20)))[1], [])

    def test_a_timeline_names_the_connections_of_other_protocols(self):
        plant = polls(Plant().connect("a"), "a", 2).close("a")
        plant.connect("b", service=stations.DNP3)
        plant.send("b", 1, stations.dnp3(129, stations.points(30, 2, 7, b"\1\2\0")))
        plant.close("b")
        plant.connect("c", service=stations.IEC104)
        plant.send("c", 1, stations.iec104(0, 0, 11, 3, stations.at(9) + b"\5\0\0"))
        plant.close("c")
        site = Site(self, {("a.pcap", "tap"): plant})
        report = site.call("timeline", dict(snapshot=site.pin))
        self.assertEqual([row["reason"] for row in report["omitted"]], ["not_modbus"] * 2)
        points = site.search(relation="points")["rows"]
        self.assertEqual(
            {row["session"] for row in report["omitted"]}, {row["session"] for row in points}
        )
        self.assertIn("value_reported", {row["kind"] for row in report["rows"]})

    def test_dnp3_over_udp(self):
        plant = over_udp(
            Plant(), 3, 20000, stations.dnp3(129, stations.points(30, 2, 7, b"\1\2\0"))
        )
        self.assertEqual(self.found(plant, "points")[1:][0], ["udp_not_decoded"])

    def test_the_index_looks_at_the_first_message_over_udp_only(self):
        message = stations.dnp3(129, stations.points(30, 2, 7, b"\1\2\0"))
        damaged = message[:-1] + bytes([message[-1] ^ 1])
        plant = over_udp(Plant(), 1, 20000, damaged)
        plant = over_udp(plant, 1, 20000, message)
        self.assertEqual(self.found(plant, "points")[1], ["udp_not_decoded"])

    def test_a_tunnel_that_the_index_did_not_open(self):
        ends = ip_address("198.51.100.1").packed, ip_address("198.51.100.2").packed
        # It has an option that must be known, and nobody knows it.
        header = bytes.fromhex("014008000000010001028000")
        plant = Plant()
        for _, raw, _ in polls(Plant().connect("a"), "a", 1).records[3:]:
            datagram = build.udp(header + raw[14:], *ends, 41000, 6081)
            packet = build.ipv4(datagram, build.PROTOCOL_UDP, *ends)
            plant.frame(build.ethernet(packet, build.ETHERTYPE_IPV4))
        site = Site(self, {("a.pcap", "tap"): plant})
        for selector in ({}, dict(address=SERVER), dict(port=502)):
            for relation in ("exchanges", "points"):
                found = self.found(None, relation, site, **selector)
                self.assertEqual(found[1], ["udp_not_decoded"])
        window = [str(START + n * MINUTE) for n in (60, 70)]
        self.assertEqual(self.found(None, site=site, time_ns=window)[1], ["time_not_recorded"])

    def test_many_conversations_can_be_stopped(self):
        flows = [unassigned.Flow(CLIENT, n, SERVER, 9, "r", [], 1) for n in range(3000)]
        checks = []
        search = left_out.LeftOut({}, {"modbus"})
        with mock.patch.object(unassigned, "of", return_value=(flows, 0)):
            search._file("key", {}, 0, {502}, lambda: checks.append(1))
        self.assertEqual(len(checks), 2)

    def test_a_time_without_a_recording(self):
        plant = Plant().connect("a")
        polls(plant, "a", 5)
        plant.at(600)
        polls(plant, "a", 5)
        site = Site(self, {("a.pcap", "tap"): plant})

        def missing(start, end):
            window = [str(START + start * SECOND), str(START + end * SECOND)]
            told = self.found(None, site=site, time_ns=window)
            gaps = told[2]["not_recorded"]
            self.assertEqual(told[1], ["time_not_recorded"] * bool(gaps))
            return [
                tuple((int(gap[k]) - START) // SECOND for k in ("from_ns", "until_ns"))
                for gap in gaps
            ]

        self.assertEqual(missing(0, 600), [])
        # Quiet minutes in the middle of a capture were recorded.
        self.assertEqual(missing(100, 200), [])
        self.assertEqual(missing(-3600, 60), [(-3600, 0)])
        self.assertEqual(missing(3600, 3610), [(3600, 3610)])
        # Less than a minute before the first or after the last packet says nothing.
        self.assertEqual(missing(-30, 630), [])

    def test_periods_between_captures(self):
        spans = [(0, 10 * MINUTE), (10 * MINUTE + 1, 20 * MINUTE), (60 * MINUTE, 70 * MINUTE)]
        far = 2**126

        def missing(start, end):
            return left_out.unrecorded(spans, (start, end))

        self.assertEqual(missing(0, 70 * MINUTE), [(20 * MINUTE + 1, 60 * MINUTE)])
        self.assertEqual(missing(30 * MINUTE, 31 * MINUTE), [(30 * MINUTE, 31 * MINUTE)])
        self.assertEqual(missing(5 * MINUTE, 15 * MINUTE), [])
        # Nobody asked for all of the past or of the future.
        self.assertEqual(missing(-far, 15 * MINUTE), [])
        self.assertEqual(missing(65 * MINUTE, far), [])
        self.assertEqual(missing(80 * MINUTE, far), [(80 * MINUTE, None)])
        self.assertEqual(missing(-far, -MINUTE), [(None, -MINUTE)])
        # Between two captures lies less than a minute, but all of the period.
        spans = [(0, MINUTE), (MINUTE + 30, 2 * MINUTE)]
        self.assertEqual(missing(MINUTE + 1, MINUTE + 25), [(MINUTE + 1, MINUTE + 25)])
        self.assertEqual(missing(MINUTE, MINUTE + 25), [])
        # Without any recording the whole period is missing, however short it is.
        self.assertEqual(left_out.unrecorded([], (0, 1)), [(0, 1)])
        self.assertEqual(left_out.unrecorded([], (-far, far)), [(None, None)])

    def test_a_file_that_cannot_be_read_is_told_and_does_not_stop_the_search(self):
        site = Site(self, {("a.pcap", "tap"): reset()})
        with mock.patch.object(unassigned, "of", return_value=None):
            rows, reasons, told = self.found(None, site=site)
        self.assertEqual((rows, reasons), (5, ["packets_without_session"]))
        self.assertEqual((told["packets"], told["files_not_examined"]), (0, 1))
        with mock.patch.object(unassigned, "of", return_value=None):
            # Nobody knows from when to when that file is.
            window = [str(START + n * MINUTE) for n in (60, 70)]
            told = self.found(None, site=site, time_ns=window)[2]
        self.assertEqual((told["not_recorded"], told["files_not_examined"]), ([], 1))
        self.assertEqual(self.found(None, site=site)[2]["packets"], 40)

    def test_no_time_for_the_files_is_told(self):
        captures = {(f"{n}.pcap", "tap"): reset(start=START + n * MINUTE) for n in range(3)}
        site = Site(self, captures)
        actual, seen = unassigned.of, []

        def of(data, member, check):
            seen.append(member)
            if len(seen) > 1:
                raise left_out.Late
            return actual(data, member, check)

        with mock.patch.object(unassigned, "of", of):
            told = self.found(None, site=site)[2]
        self.assertEqual((len(seen), told["packets"], told["files_not_examined"]), (2, 40, 2))

    def test_the_time_of_the_search_is_for_these_files_too(self):
        site = Site(self, {("a.pcap", "tap"): reset()})
        actual = unassigned.of

        def of(*args):
            with mock.patch.object(semantic_search.time, "monotonic_ns", return_value=2**62):
                return actual(*args)

        with mock.patch.object(unassigned, "of", of):
            found = site.search()
        self.assertEqual(found["left_out"]["files_not_examined"], 1)
        self.assertEqual((found["coverage"], found["exhausted"]), ("incomplete", ["time_ms"]))

    def test_a_packet_of_two_possible_connections_counts(self):
        plant = polls(Plant().connect("a", port=1024), "a", 3)
        late = plant.records[-1]
        plant.close("a")
        plant.now += 10 * SECOND
        polls(plant.connect("a", port=1024, sequence=(1010, 5010)), "a", 3)
        plant.records.append((plant.now, *late[1:]))
        site = Site(self, {("a.pcap", "tap"): plant})
        rows, _, told = self.found(None, site=site)
        self.assertEqual(told["packet_reasons"], {"ambiguous_tcp_generation": 1})
        first, last = (int(told[k]) for k in ("first_time_ns", "last_time_ns"))
        window = [str(first), str(last + 1)]
        self.assertEqual(self.found(None, site=site, time_ns=window)[2]["packets"], told["packets"])

    def test_a_period_counts_the_packets_in_it_and_no_others(self):
        site = Site(self, {("a.pcap", "tap"): reset()})
        for first, last, count in ((14, 15, 1), (14, 54, 40), (20, 30, 10), (54, 90, 0)):
            window = [str(START + n * 1_000_000) for n in (first, last)]
            told = self.found(None, site=site, time_ns=window)[2]
            self.assertEqual(told["packets"], count)
            if count:
                self.assertEqual(int(told["first_time_ns"]), START + first * 1_000_000)
                self.assertEqual(int(told["last_time_ns"]), START + (last - 1) * 1_000_000)

    def test_named_sessions_are_those_of_their_own_capture(self):
        site = Site(self, {("a.pcap", "one"): reset(), ("b.pcap", "two"): reset().connect("b")})
        rows = site.search(relation="exchanges")["sessions"]
        self.assertEqual(len({row["epoch"] for row in rows}), 2)
        for port, wanted in ((502, [0, 40, 40]), (503, [0, 0, 0])):
            selectors = [dict(sessions=[row["session"]], port=port) for row in rows]
            counts = [self.found(None, site=site, **s)[2]["packets"] for s in selectors]
            self.assertEqual(sorted(counts), wanted)

    def test_an_unknown_place_has_no_recording(self):
        site = Site(self, {("a.pcap", "tap"): reset()})
        window = [str(START), str(START + SECOND)]
        for selector, start, end in ((dict(time_ns=window), *window), ({}, None, None)):
            rows, reasons, told = self.found(None, site=site, capture_point="other", **selector)
            self.assertEqual((rows, reasons), (0, ["time_not_recorded"]))
            self.assertEqual(told["not_recorded"], [dict(from_ns=start, until_ns=end)])

    def test_packets_without_a_session_were_recorded_too(self):
        plant = Plant().connect("a", handshake=False)
        for n in range(3):
            plant.at(n * 40)
            data = build.modbus_adu(bytes.fromhex(REQUEST), n, 1)
            plant.send("a", 0, data, snap=40)
        window = [str(START), str(START + 81 * SECOND)]
        rows, reasons, told = self.found(plant, time_ns=window)
        self.assertEqual((rows, reasons), (0, ["packets_without_session"]))
        self.assertEqual((told["packets"], told["not_recorded"]), (3, []))

    def test_messages_over_udp_without_a_time(self):
        raw = build.pcapng_section_header() + build.pcapng_block(
            1, struct.pack("<HHI", 1, 0, 65535)
        )
        for _, data, size in over_udp(Plant(), 2).records:
            raw += build.pcapng_block(3, struct.pack("<I", size) + build.pad32(data))
        site = Site(self, {("a.pcapng", "tap"): raw})
        window = [str(START), str(START + SECOND)]
        for selector in ({}, dict(time_ns=window)):
            _, reasons, told = self.found(None, site=site, **selector)
            # Nobody can say that this capture has nothing from any period.
            self.assertEqual((reasons, told["udp_sessions"]), (["udp_not_decoded"], 1))

    def test_other_protocols_over_udp_do_not_matter(self):
        # A name service, asked from the port that DNP3 or Modbus has.
        query = struct.pack("!6H", 7, 256, 1, 0, 0, 0) + b"\7example\3com\0\0\1\0\1"
        plant = Plant()
        ends = ip_address(CLIENT).packed, ip_address(SERVER).packed
        for port in (20000, 502):
            datagram = build.udp(query, *ends, port, 53)
            plant.frame(build.ethernet(build.ipv4(datagram, build.PROTOCOL_UDP, *ends)))
        site = Site(self, {("a.pcap", "tap"): plant})
        for selector in ({}, dict(port=20000), dict(port=53)):
            self.assertEqual(self.found(None, "points", site, **selector)[1], [])
        self.assertEqual(self.found(None, site=site)[1], [])

    def test_whoever_asks_for_a_port_hears_of_udp_there(self):
        site = Site(self, {("a.pcap", "tap"): over_udp(Plant(), 3, 1502)})
        self.assertEqual(self.found(None, site=site)[1], [])
        self.assertEqual(self.found(None, site=site, port=1502)[2]["udp_sessions"], 1)

    def test_a_selection_that_makes_no_sense(self):
        site = Site(self, {("a.pcap", "tap"): polls(Plant().connect("a"), "a", 1)})
        for selector, name in (
            ([], "selector"),
            (dict(sessions="a"), "sessions"),
            (dict(sessions=[{}]), "digest"),
            (dict(port="502"), "port"),
        ):
            with self.assertRaises(Problem) as refused:
                semantic_search.search(site.workspace, dict(snapshot=site.pin, selector=selector))
            self.assertEqual(refused.exception.artifact, name)

    def test_connections_of_other_protocols_take_no_room_in_a_timeline(self):
        plant = polls(Plant().connect("a"), "a", 2)
        for n in range(3):
            plant.connect(str(n), service=stations.DNP3)
            plant.send(str(n), 1, stations.dnp3(129, stations.points(30, 2, 7, b"\1\2\0")))
        site = Site(self, {("a.pcap", "tap"): plant})
        with mock.patch.object(timeline_service, "MAX_REPLAYS", 1):
            report = site.call("timeline", dict(snapshot=site.pin))
        self.assertEqual((len(report["jobs"]), len(report["omitted"])), (1, 3))

    def test_a_timeline_believes_the_messages_and_not_the_port_of_the_client(self):
        plant = Plant().connect("b", port=502, service=stations.DNP3)
        plant.send("b", 1, stations.dnp3(129, stations.points(30, 2, 7, b"\1\2\0")))
        site = Site(self, {("a.pcap", "tap"): plant.close("b")})
        report = site.call("timeline", dict(snapshot=site.pin))
        self.assertEqual([row["reason"] for row in report["omitted"]], ["not_modbus"])


if __name__ == "__main__":
    unittest.main()
