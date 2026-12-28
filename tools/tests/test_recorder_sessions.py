"""The comparison of the sessions of a workspace with the connections that were sent, and whether it
notices each member that can be wrong."""

import copy
import unittest

from scripts import recorder_sessions
from scripts.recorder_book import FIN, RST, SYN, Connection, Share
from scripts.recorder_sessions import FAULTS, MEMBERS, UNCHECKED, Site
from scripts.recorder_wire import Wire
from tools.desktop.investigation.session_query import FIELDS
from tools.tests import test_recorder_messages

BOTH = ("192.0.2.1", 42000), ("192.0.2.2", 502)
SITE = Site("pin", "tap", Wire(vlans=[7]).scope)
OPENED = Share([2, 1], [20, 10], 10, 19, 0, [SYN, SYN])
WENT_ON = Share([1, 3], [30, 10], 20, 29, 1, [0, 0])
ENDED = Share([3, 2], [0, 0], 30, 39, 0, [FIN, FIN])


def connection(number=1, ends=BOTH, files=None, closed=39, **more):
    files = files or {1: OPENED, 2: WENT_ON, 3: ENDED}
    opened = min(share.first for share in files.values())
    return Connection(number, "tcp", ends, opened, closed, files, "modbus")._replace(**more)


def row(first, last, packets, size, signs, name="a", speaks=("modbus",), ends=BOTH):
    """What a workspace says of a session."""
    (one, one_port), (two, two_port) = ends
    return dict(
        input="input",
        session=name,
        link=dict(snapshot="pin", input="input", session=name),
        scope=SITE.scope,
        scope_id=recorder_sessions._digest(SITE.scope),
        capture_point="tap",
        transport="tcp",
        initiator_ip=one,
        initiator_port=one_port,
        responder_ip=two,
        responder_port=two_port,
        frame_count=str(packets),
        payload_bytes=str(size),
        first_ns=str(first),
        last_ns=str(last),
        tcp_closed="closed" in signs,
        tcp_signs=list(signs),
        application_candidates=list(speaks),
    )


WHOLE = row(10, 39, 12, 70, ("syn_observed", "fin_observed", "closed"))


class Sessions(unittest.TestCase):
    def compare(self, connections, *rows, lost=()):
        found = recorder_sessions.compare(connections, rows, SITE, lost)
        return {name: n for name, n in found.items() if n and name not in ("held", "written")}

    def test_every_session_as_it_was_sent(self):
        ends = ("192.0.2.1", 42001), BOTH[1]
        both = connection(), connection(2, ends)
        other = row(10, 39, 12, 70, WHOLE["tcp_signs"], "b", ends=ends)
        stranger = row(10, 39, 1, 0, (), "c", ends=(("192.0.2.9", 1), BOTH[1]))
        one = row(10, 29, 7, 70, ("syn_observed",))
        two = row(30, 39, 5, 0, ("fin_observed", "closed", "midstream"), "b", ())
        members = dict(other_packets=1, other_bytes=1, other_time=1, other_signs=1)
        for name, connections, rows, expected in (
            ("right", both, [WHOLE, other], dict(right=2)),
            ("missing", both, [WHOLE], dict(right=1, missing=1)),
            ("unexpected", both, [WHOLE, other, stranger], dict(right=2, unexpected=1)),
            ("twice", both, [WHOLE, WHOLE], dict(right=1, divided=1, missing=1, other_name=1)),
            # The totals of the two are right, and nothing is missing between them.
            ("divided", both[:1], [one, two], dict(divided=1) | members | dict(other_bytes=0)),
        ):
            with self.subTest(name):
                found = self.compare(connections, *rows)
                self.assertEqual(found, {name: n for name, n in expected.items() if n})

    def test_a_lost_file_can_divide_a_session(self):
        one = row(10, 19, 3, 30, ("syn_observed",))
        two = row(30, 39, 5, 0, ("fin_observed", "closed", "midstream"), "b", ())
        whole = row(10, 39, 8, 30, WHOLE["tcp_signs"])
        self.assertEqual(self.compare([connection()], one, two, lost={2}), dict(right=2))
        self.assertEqual(self.compare([connection()], whole, lost={2}), dict(right=1))
        self.assertEqual(self.compare([connection()], one, lost={2}), dict(right=1, missing=1))
        # Without the beginning nobody knows who opened it. The first packet is one of the server.
        end = "fin_observed", "closed", "midstream"
        rest = row(20, 39, 9, 40, end, speaks=(), ends=BOTH[::-1])
        self.assertEqual(self.compare([connection()], rest, lost={1}), dict(right=1))
        # Then it speaks no protocol that anybody can know from its first bytes.
        rest = rest | dict(application_candidates=["modbus"])
        self.assertEqual(self.compare([connection()], rest, lost={1}), dict(other_protocol=1))
        # Nothing was lost, so nothing may be divided.
        self.assertIn("divided", self.compare([connection()], one, two))
        self.assertEqual(self.compare([connection()], lost={1, 2, 3}), {})

    def test_a_lost_file_in_which_nobody_spoke(self):
        """The program cannot know that nothing is missing, so it may divide the session there. It
        may also join it, because the numbers of the bytes went on."""
        files = {1: OPENED, 3: ENDED, 4: WENT_ON._replace(first=40, last=49)}
        sent = connection(files=files, closed=49)
        ends = "fin_observed", "closed", "midstream"
        one = row(10, 19, 3, 30, ("syn_observed",))
        two = row(30, 49, 9, 40, ends, "b", ())
        whole = row(10, 49, 12, 70, WHOLE["tcp_signs"])
        self.assertEqual(self.compare([sent], one, two, lost={2}), dict(right=2))
        self.assertEqual(self.compare([sent], whole, lost={2}), dict(right=1))
        # Only there, and not between two files that came one after the other.
        one = row(10, 39, 8, 30, WHOLE["tcp_signs"])
        two = row(40, 49, 4, 40, ("midstream",), "b", (), BOTH[::-1])
        self.assertIn("divided", self.compare([sent], one, two, lost={2}))
        self.assertIn("other_packets", self.compare([sent], one, lost={2}))
        # Nothing is missing before the bytes that a program needs to know what is spoken.
        quiet = OPENED._replace(sizes=[0, 0])
        sent = connection(files={1: quiet, 3: WENT_ON._replace(first=30, last=39)})
        whole = row(10, 39, 7, 40, ("syn_observed",))
        self.assertEqual(self.compare([sent], whole, lost={2}), dict(right=1))
        whole = whole | dict(application_candidates=[])
        self.assertEqual(self.compare([sent], whole, lost={2}), dict(other_protocol=1))

    def test_the_same_ends_come_again(self):
        later = connection(
            2, files={4: Share([3, 3], [9, 0], 50, 59, 0, [SYN | RST, SYN])}, closed=59
        )
        signs = "syn_observed", "reset_observed", "closed"
        both = [WHOLE, row(50, 59, 6, 9, signs, "b")]
        self.assertEqual(self.compare([connection(), later], *both), dict(right=2))
        # One session for both has all packets, and is two connections.
        one = row(10, 59, 18, 79, ("syn_observed", "fin_observed", "reset_observed", "closed"))
        found = self.compare([connection(), later], one)
        self.assertEqual((found["missing"], found["other_packets"]), (1, 1))

    def test_another_transport(self):
        """It has no packets that open or end it."""
        share = Share([1, 1], [4, 5], 10, 11, 0, [0, 0])
        sent = connection(files={1: share}, transport="udp", closed=11, protocol=None)
        found = row(10, 11, 2, 9, (), speaks=()) | dict(transport="udp", tcp_closed=None)
        self.assertEqual(self.compare([sent], found), dict(right=1))
        self.assertEqual(self.compare([sent], found | dict(tcp_closed=False)), dict(other_signs=1))


class Workspace(test_recorder_messages.Recorded):
    """The rows of a real workspace, of which each test changes one."""

    def compare_sessions(self, rows):
        found = recorder_sessions.compare(self.book.connections, rows, self.site, self.gone.files)
        return {name for name in FAULTS if found[name]}, found

    def test_every_member_of_a_row_is_compared_or_has_a_reason(self):
        """A member that is new in the program makes this fail, until somebody decides."""
        for one in self.sessions:
            self.assertEqual(one.keys(), MEMBERS.keys() | UNCHECKED.keys())
        self.assertLessEqual({*FIELDS}, MEMBERS.keys() | UNCHECKED.keys())
        self.assertFalse(MEMBERS.keys() & UNCHECKED.keys())
        faults, found = self.compare_sessions(self.sessions)
        self.assertEqual((faults, found["right"]), (set(), len(self.sessions)))

    def test_a_member_that_says_something_else(self):
        for name in MEMBERS:
            for at in (0, len(self.sessions) // 2, -1):
                with self.subTest(name, at=at):
                    rows = copy.deepcopy(self.sessions)
                    rows[at][name] = test_recorder_messages.another(rows[at][name], name)
                    faults, found = self.compare_sessions(rows)
                    self.assertTrue(faults)
                    self.assertLess(found["right"], len(rows))
        rows = [one | dict(news=1) for one in self.sessions]
        self.assertEqual(self.compare_sessions(rows)[0], {"other_members"})


if __name__ == "__main__":
    unittest.main()
