"""Records of other tools against native sessions: what makes a match, and why there is none."""

import shutil
import struct
import unittest
from ipaddress import ip_address

from scripts import fixture_builder as build
from tools import saved_logs, session_match
from tools.tests import ROOT
from tools.tests.captures import (
    ACK,
    CLIENT,
    FIN,
    SECOND,
    SERVER,
    START,
    SYN,
    SYN_ACK,
    Plant,
    Site,
)
from tools.tests.external import answer, conn, json_log, modbus, session

HOUR = 3600 * SECOND


def milliseconds(result):
    """The sessions of one result, by their first packet's time after START."""
    return [None if s.first is None else (s.first - START) // 1_000_000 for s in result.sessions]


def outcomes(site, system, *records, point="tap", tolerance=0, pin=None):
    """Status, reason and the fields which differ, for every record in order."""
    repository = site.workspace.repo
    _, inputs = repository.open_snapshot(repository.load(), pin or site.pin, partial=True)
    raw = json_log(records) if system == "zeek" else answer(*records)
    rows = list(saved_logs.read(system, raw)[1])
    results = session_match.match(
        session_match.Sessions(inputs),
        rows,
        point,
        tolerance,
        session_match.outside(site.workspace, inputs),
    )
    by_row = {n: result for result in results for n in result.pairs}
    assert sorted(by_row) == list(range(len(records)))
    return [by_row[n] for n in range(len(records))]


def brief(results):
    return [(r.status, r.reason, [d["field"] for d in r.differences]) for r in results]


def poll(plant, name, port, exchanges=2, **options):
    """A connection of 6 + 2 * exchanges packets, one each millisecond."""
    plant.connect(name, port=port, **options)
    for _ in range(exchanges):
        plant.read(name)
    return plant.close(name)


def datagram(plant, port):
    ends = [ip_address(a).packed for a in (CLIENT, SERVER)]
    plant.frame(build.ethernet(build.ipv4(build.udp(b"x", *ends, port, 53), 17, *ends)))


MATCHED = ("matched", None, [])


class Compared(unittest.TestCase):
    """Records which belong to a session, so that counts and times decide."""

    def setUp(self):
        # Ten packets from 0 to 9 ms: six from the client and four from the server.
        self.site = Site(self, {("a.pcap", "tap"): poll(Plant(), "a", 41000)})

    def test_either_tool_agrees_on_counts_and_times(self):
        rows = [conn("C1", 41000, 0, "0.009", (6, 4)), session("3@a", 41000, 0, 9, (6, 4))]
        for system, row in zip(("zeek", "arkime"), rows, strict=True):
            (found,) = outcomes(self.site, system, row)
            self.assertEqual(brief([found]), [MATCHED])
            self.assertEqual((found.external["packets"], found.local["packets"]), (10, 10))
            self.assertEqual(milliseconds(found), [0])

    def test_a_record_made_from_the_other_side_is_the_same_connection(self):
        turned = dict(client=SERVER, server=CLIENT)
        row = conn("C1", 502, 0, "0.009", (4, 6), ends=dict(turned, service=41000))
        self.assertEqual(brief(outcomes(self.site, "zeek", row)), [MATCHED])
        row = conn("C1", 502, 0, "0.009", (6, 4), ends=dict(turned, service=41000))
        self.assertEqual(
            brief(outcomes(self.site, "zeek", row)), [("different", None, ["packets_by_endpoint"])]
        )

    def test_counts_and_times_which_disagree_are_named_and_never_matched(self):
        for row, fields in {
            (0, 9, (8996, 4)): ["packets"],
            (0, 90_000, (6, 4)): ["last_timestamp_ns"],
            (0, 8, (6, 4)): ["last_timestamp_ns"],
            (1, 9, (6, 4)): ["first_timestamp_ns"],
            (-500, 90_000, (5, 4)): ["packets", "first_timestamp_ns", "last_timestamp_ns"],
        }.items():
            with self.subTest(row=row):
                (found,) = outcomes(self.site, "arkime", session("3@a", 41000, *row))
                self.assertEqual(brief([found]), [("different", None, fields)])
        # The values of both sides are kept.
        self.assertEqual(
            found.differences[0], dict(field="packets", external=9, local=10), found.differences
        )

    def test_zeek_leaves_closing_packets_out_of_a_tcp_duration(self):
        early = conn("C1", 41000, 0, "0.007", (6, 4))
        late = conn("C1", 41000, 0, "0.011", (6, 4))
        fewer = conn("C1", 41000, 0, "0.007", (5, 4))
        self.assertEqual(
            [brief(outcomes(self.site, "zeek", row))[0][2] for row in (early, late, fewer)],
            [[], ["last_timestamp_ns"], ["packets", "last_timestamp_ns"]],
        )

    def test_a_stated_clock_difference_is_accepted_and_no_more(self):
        row = conn("C1", 41000, 3, "0.009", (6, 4))
        for tolerance, expected in {
            0: ["first_timestamp_ns", "last_timestamp_ns"],
            2_999_999: ["first_timestamp_ns", "last_timestamp_ns"],
            3_000_000: [],
        }.items():
            with self.subTest(tolerance=tolerance):
                ((_, _, fields),) = brief(outcomes(self.site, "zeek", row, tolerance=tolerance))
                self.assertEqual(fields, expected)

    def test_a_record_without_a_count_or_duration_is_compared_on_the_rest(self):
        row = conn("C1", 41000, 0)
        del row["orig_pkts"], row["resp_pkts"]
        (found,) = outcomes(self.site, "zeek", row)
        self.assertEqual(brief([found]), [MATCHED])
        self.assertEqual(
            (found.external["packets"], found.external["last_timestamp_ns"]), (None,) * 2
        )


class Times(unittest.TestCase):
    def test_a_microsecond_is_the_precision_of_a_zeek_time(self):
        """One packet at .123456789 s, which Zeek prints as .123456."""
        plant = Plant(start=START + 123_456_789)
        datagram(plant, 5353)
        site = Site(self, {("a.pcap", "tap"): plant})
        ends = dict(proto="udp", ends=dict(service=53))
        row = conn("C1", 5353, 0, "0.0", (1, 0), **ends)
        miss = "time_mismatch"
        for fraction, reason in {"123455": miss, "123456": None, "123457": miss}.items():
            with self.subTest(fraction=fraction):
                (found,) = outcomes(site, "zeek", dict(row, ts=f"1700000000.{fraction}"))
                self.assertEqual(found.reason, reason)
                self.assertEqual(found.status == "matched", reason is None)

    def test_a_reused_port_goes_to_the_session_of_that_time(self):
        plant = poll(Plant(), "old", 41000)
        poll(plant.at(0.4), "new", 41000)
        site = Site(self, {("a.pcap", "tap"): plant})
        # Zeek prints .400000 as .4, which is not a time of low precision.
        (found,) = outcomes(site, "zeek", conn("C1", 41000, 400, "0.009", (6, 4)))
        self.assertEqual(milliseconds(found), [400])
        # Both have the same numbers. The last packet, after both were closed, can be of either.
        self.assertEqual((found.local["packets"], found.local["ambiguous_packets"]), (9, 1))
        self.assertEqual(brief([found]), [MATCHED])
        (found,) = outcomes(site, "zeek", conn("C1", 41000, 400, "0.009", (7, 4)))
        self.assertEqual(brief([found]), [("different", None, ["packets"])])
        (found,) = outcomes(site, "zeek", conn("C1", 41000, 200, "0.009", (6, 4)))
        self.assertEqual(brief([found]), [("not_found", "time_mismatch", [])])

    def test_one_record_can_cover_consecutive_local_sessions(self):
        plant = poll(Plant(), "old", 41000)
        poll(plant.at(200), "new", 41000)
        site = Site(self, {("a.pcap", "tap"): plant})
        (found,) = outcomes(site, "arkime", session("3@a", 41000, 0, 200_009, (12, 8)))
        self.assertEqual((found.status, milliseconds(found)), ("matched", [0, 200_000]))
        # Exact agreement with one of two sessions settles which record is whose.
        pair = [
            session("3@a", 41000, 0, 200_009, (3, 3)),
            session("3@b", 41000, 200_000, 200_009, (6, 4)),
        ]
        first, second = outcomes(site, "arkime", *pair)
        self.assertEqual((second.status, milliseconds(second)), ("matched", [200_000]))
        self.assertEqual((first.status, milliseconds(first)), ("different", [0]))

    def test_sessions_with_packets_without_a_time_are_not_judged(self):
        plant = poll(Plant(), "a", 41000)
        for untimed in (10, 1):
            raw = build.pcapng_section_header()
            raw += build.pcapng_block(1, struct.pack("<HHI", 1, 0, 65535))
            for n, (time, frame, size) in enumerate(plant.records):
                if n < untimed:
                    raw += build.pcapng_block(3, struct.pack("<I", size) + build.pad32(frame))
                    continue
                ticks = time // 1000
                head = struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(frame), size)
                raw += build.pcapng_block(6, head + build.pad32(frame))
            site = Site(self, {("a.pcapng", "tap"): raw})
            with self.subTest(untimed=untimed):
                (found,) = outcomes(site, "zeek", conn("C1", 41000, 0, "0.009", (6, 4)))
                self.assertEqual(brief([found]), [("not_comparable", "local_time_unknown", [])])
                self.assertEqual(milliseconds(found), [None])


class Segments(unittest.TestCase):
    """Arkime saves a long connection as several documents."""

    def setUp(self):
        self.site = Site(self, {("a.pcap", "tap"): poll(Plant(), "a", 41000, exchanges=200)})

    def documents(self, count):
        """406 packets, one each millisecond, cut into `count` documents.

        Arkime repeats the time of the first packet in each and empties the counts.
        """
        edges = [406 * n // count for n in range(count + 1)]
        result = []
        for n, (first, stop) in enumerate(zip(edges, edges[1:], strict=False)):
            row = session(f"3@{n}", 41000, 0, stop - 1, (stop - first, 0), rootId="3@0")
            # Only the total is stated, as for sessions whose sides Arkime did not load.
            row["source"]["packets"] = row["destination"]["packets"] = -1
            result.append(row)
        return result

    def test_all_documents_of_a_connection_match_it_together(self):
        for count in (2, 406):
            found = outcomes(self.site, "arkime", *self.documents(count))
            self.assertEqual({id(r) for r in found}, {id(found[0])})
            self.assertEqual((found[0].status, len(found[0].pairs)), ("matched", count))

    def test_missing_or_extra_segments_are_a_difference(self):
        first, middle, last = self.documents(3)
        (found, _) = outcomes(self.site, "arkime", middle, last)
        self.assertEqual(brief([found]), [("different", None, ["packets"])])
        found = outcomes(self.site, "arkime", first, last)
        self.assertEqual(brief(found[:1]), [("different", None, ["packets"])])
        late = dict(session("3@z", 41000, 0, 3_600_000, (5, 5)), rootId="3@0")
        found = outcomes(self.site, "arkime", *self.documents(2), late)
        self.assertEqual(brief(found), [("different", None, ["packets", "last_timestamp_ns"])] * 3)

    def test_an_empty_last_segment_stays_with_its_connection(self):
        """Arkime saves a connection once more when it ends, even without another packet."""
        whole = session("3@0", 41000, 0, 405, (204, 202), rootId="3@0")
        empty = session("3@1", 41000, 0, 405, (0, 0), rootId="3@0")
        found = outcomes(self.site, "arkime", whole, empty)
        self.assertEqual(brief(found), [MATCHED] * 2)
        self.assertIs(found[0], found[1])

    def test_two_records_at_once_for_one_session_are_not_added_up(self):
        half = [session(f"3@{n}", 41000, 0, 405, (101, 102)) for n in range(2)]
        found = outcomes(self.site, "arkime", *half)
        self.assertEqual(brief(found), [("not_comparable", "several_records", [])] * 2)


class Unplaced(unittest.TestCase):
    """Packets the index puts in no session, and other tools count with the connection."""

    def compared(self, plant, last, packets):
        site = Site(self, {("a.pcap", "tap"): plant})
        (found,) = outcomes(site, "arkime", session("3@a", 41000, 0, last, packets))
        return brief([found]), found.local

    def test_a_packet_after_the_connection_closed_explains_one_more(self):
        plant = poll(Plant(), "a", 41000)
        plant.at(1).send("a", 0, b"late")
        found, local = self.compared(plant, 1000, (7, 4))
        self.assertEqual((local["packets"], local["ambiguous_packets"]), (10, 1))
        self.assertEqual(found, [MATCHED])
        self.assertEqual(self.compared(plant, 9, (6, 4))[0], [MATCHED])
        self.assertEqual(self.compared(plant, 1000, (8, 4))[0][0][0], "different")

    def test_a_packet_with_a_foreign_sequence_number_explains_one_more(self):
        plant = Plant().connect("a", port=41000).read("a")
        plant.connections["a"]["sequence"][0] += 1 << 30
        plant.send("a", 0, flags=4)
        found, local = self.compared(plant, 5, (4, 2))
        self.assertEqual((local["packets"], local["ambiguous_packets"]), (5, 1))
        self.assertEqual(found, [MATCHED])

    def test_it_counts_only_between_its_endpoints_and_on_its_vlan(self):
        plant = poll(Plant(), "a", 41000)
        poll(plant, "b", 41001)
        plant.at(1).send("b", 0, b"late")
        plant.vlans = (7,)
        plant.send("a", 0, b"late")
        self.assertEqual(self.compared(plant, 9, (6, 4))[1]["ambiguous_packets"], 0)


class Directions(unittest.TestCase):
    """A connection whose directions have different VLANs. Arkime makes one session of it."""

    def setUp(self):
        plant = Plant().connect("a", port=41000, handshake=False)
        for side, flags in ((0, SYN), (1, SYN_ACK), (0, ACK), (0, FIN), (1, FIN), (0, ACK)):
            plant.vlans = ((10,), (20,))[side]
            plant.send("a", side, flags=flags)
        self.site = Site(self, {("a.pcap", "tap"): plant})

    def found(self, system, row):
        (found,) = outcomes(self.site, system, row)
        return brief([found])[0], len(found.sessions)

    def test_an_arkime_session_covers_both(self):
        for vlans in ([10, 20], [20, 10], None):
            row = session("3@a", 41000, 0, 5, (4, 2), vlans=vlans)
            self.assertEqual(self.found("arkime", row), (MATCHED, 2))
        row = session("3@a", 41000, 0, 5, (5, 2), vlans=[10, 20])
        self.assertEqual(self.found("arkime", row), (("different", None, ["packets"]), 2))
        # Without the tags, a wrong total does not tell which directions it is about.
        row = session("3@a", 41000, 0, 5, (5, 2))
        self.assertEqual(self.found("arkime", row), (("not_comparable", "several_sessions", []), 2))

    def test_an_arkime_session_of_other_tags_does_not(self):
        for vlans in ([10, 30], [30]):
            row = session("3@a", 41000, 0, 5, (4, 2), vlans=vlans)
            self.assertEqual(self.found("arkime", row)[0][:2], ("not_found", "vlan_mismatch"))

    def test_zeek_keeps_the_directions_apart(self):
        row = conn("C1", 41000, 0, "0.005", (4, 0), vlan=10)
        self.assertEqual(self.found("zeek", row), (MATCHED, 1))
        row = conn("C1", 41000, 0, "0.005", (4, 2))
        self.assertEqual(self.found("zeek", row), (("not_comparable", "several_sessions", []), 2))


class Places(unittest.TestCase):
    """The same endpoints at the same time on different VLANs."""

    def setUp(self):
        plant = Plant()
        for vlans, exchanges in (((), 1), ((100, 20), 2), ((10,), 3)):
            plant.at(0).vlans = vlans
            poll(plant, vlans, 41000, exchanges)
        plant.records.sort(key=lambda record: record[0])
        self.site = Site(self, {("a.pcap", "tap"): plant})

    def packets(self, system, row):
        (found,) = outcomes(self.site, system, row)
        return [sum(s.packets.values()) for s in found.sessions], found

    def test_vlans_are_compared_as_a_set(self):
        zeek = conn("C1", 41000, 0, "0.009", (6, 4))
        for tags in (dict(vlan=100, inner_vlan=20), dict(vlan=20, inner_vlan=100)):
            packets, found = self.packets("zeek", zeek | tags)
            self.assertEqual((packets, found.status), ([10], "matched"))
        for tags in ([20, 100], [100, 20]):
            packets, found = self.packets("arkime", session("3@a", 41000, 0, 9, vlans=tags))
            self.assertEqual((packets, found.status), ([10], "different"))

    def test_a_record_of_another_vlan_is_not_a_match(self):
        for system, row in (
            ("zeek", conn("C1", 41000, 0, "0.009", (6, 4), vlan=100)),
            ("arkime", session("3@a", 41000, 0, 9, (6, 4), vlans=[30])),
        ):
            packets, found = self.packets(system, row)
            self.assertEqual((packets, *brief([found])), ([], ("not_found", "vlan_mismatch", [])))

    def test_a_record_without_vlans_offers_every_session(self):
        packets, found = self.packets("zeek", conn("C1", 41000, 0, "0.2", (60, 40)))
        self.assertEqual(sorted(packets), [8, 10, 12])
        self.assertEqual(found.reason, "several_sessions")
        # Exact counts and times settle it.
        packets, found = self.packets("zeek", conn("C1", 41000, 0, "0.009", (6, 4)))
        self.assertEqual((packets, found.status), ([10], "matched"))


class Misses(unittest.TestCase):
    """A record without a session here says why, and says `not_found` only when we would know."""

    def setUp(self):
        one = poll(Plant(), "a", 41000)
        poll(one.at(10), "b", 41001)
        self.site = Site(
            self,
            {
                ("a.pcap", "tap"): one,
                ("b.pcap", "other"): poll(Plant(), "c", 41002, 500),
            },
        )

    def reason(self, port, start, *, point="tap", pin=None, **ends):
        row = conn("C1", port, start, "0.001", ends=ends)
        ((status, reason, _),) = brief(outcomes(self.site, "zeek", row, point=point, pin=pin))
        return status, reason

    def test_the_closest_miss_is_named(self):
        self.assertEqual(self.reason(41000, 5000), ("not_found", "time_mismatch"))
        self.assertEqual(self.reason(41002, 5), ("not_found", "other_capture_point"))
        self.assertEqual(self.reason(49999, 5), ("not_found", "endpoints_not_found"))
        self.assertEqual(self.reason(41000, 5, server="192.0.2.9")[1], "endpoints_not_found")

    def test_nothing_is_called_missing_outside_local_traffic(self):
        self.assertEqual(self.reason(49999, 60_000), ("not_comparable", "outside_local_traffic"))
        self.assertEqual(self.reason(41000, 60_000), ("not_comparable", "time_mismatch"))
        self.assertEqual(
            self.reason(41000, 0, point="nowhere"), ("not_comparable", "capture_not_imported")
        )

    def test_a_session_imported_after_the_snapshot_is_named_as_such(self):
        (self.site.sources / "later.pcap").write_bytes(poll(Plant(), "d", 41005).pcap())
        self.site.call("import", dict(path="later.pcap", capture_point="tap"))
        old = self.site.pin
        self.assertEqual(self.reason(41005, 0), ("not_comparable", "outside_snapshot"))
        self.site.pin = self.site.call("refresh", {})["snapshot"]
        self.assertEqual(self.reason(41005, 0)[0], "different")
        self.assertEqual(self.reason(41005, 0, pin=old)[1], "outside_snapshot")

    def test_a_missing_file_of_a_rotated_capture_is_named(self):
        """The first file ends at 4 ms and the third starts at 6 ms. The second is not here."""
        for name in ("1.pcap", "3.pcap", "chain.json"):
            shutil.copyfile(ROOT / "fixtures/rotated/boundary" / name, self.site.sources / name)
        self.site.call("import", dict(path="chain.json", gaps=[2]))
        self.site.pin = self.site.call("refresh", {})["snapshot"]
        missing = "chain_member_missing"
        self.assertEqual(self.reason(43002, 5, point="local"), ("not_comparable", missing))
        self.assertEqual(self.reason(43002, 1, point="local"), ("not_found", "endpoints_not_found"))
        whole = conn("C1", 41000, 0, "0.007", (6, 3))
        (found,) = outcomes(self.site, "zeek", whole, point="local")
        self.assertEqual(brief([found]), [("different", missing, ["packets"])])
        self.assertEqual(len(found.sessions), 2)

    def test_nothing_is_called_missing_while_a_capture_is_damaged(self):
        known = self.site.workspace.call("status", {})["inputs"]
        (version,) = (
            self.site.workspace.repo.load()["inputs"][row["input"]]
            for row in known
            if row["capture_point"] == "tap"
        )
        data = self.site.workspace.repo.dataset(version)
        (data["directory"] / "sources/0.pcap").unlink()
        for port in (41000, 49999):
            self.assertEqual(self.reason(port, 0), ("not_comparable", "input_damaged"))
        self.assertEqual(self.reason(41002, 500, point="other")[0], "different")
        self.assertEqual(
            self.reason(49999, 500, point="other"), ("not_found", "endpoints_not_found")
        )

    def test_without_a_capture_point_sessions_are_offered_and_nothing_is_decided(self):
        rows = [conn("C1", 41002, 0, "0.001"), conn("C2", 49999, 0, "0.001")]
        found = outcomes(self.site, "zeek", *rows, point=None)
        self.assertEqual(brief(found), [("not_comparable", "capture_point_not_stated", [])] * 2)
        self.assertEqual([len(r.sessions) for r in found], [1, 0])

    def test_a_row_about_one_moment_needs_a_session_at_that_moment(self):
        rows = [modbus("C1", 41000, at, 1, "READ_COILS") for at in (3, 5000)]
        found = outcomes(self.site, "zeek", *rows)
        self.assertEqual(brief(found), [MATCHED, ("not_found", "time_mismatch", [])])


class Addresses(unittest.TestCase):
    def test_an_ipv4_mapped_session_matches_the_ipv4_address_zeek_prints(self):
        mapped = dict(client="::ffff:192.0.2.1", server="::ffff:192.0.2.2")
        plant = poll(Plant(), "mapped", 41000, **mapped)
        poll(plant, "plain", 41001, client="2001:db8::1", server="2001:db8::2")
        site = Site(self, {("a.pcap", "tap"): plant})
        six = dict(client="2001:db8::1", server="2001:DB8:0::2")
        rows = [
            conn("C1", 41000, 0, "0.009", (6, 4)),
            conn("C2", 41001, 10, "0.009", (6, 4), ends=six),
        ]
        self.assertEqual(brief(outcomes(site, "zeek", *rows)), [MATCHED] * 2)


if __name__ == "__main__":
    unittest.main()
