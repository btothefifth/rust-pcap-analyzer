"""Random recordings that are right, and whether the check accepts each of them. Then random faults
in what the workspace says of them, and whether it notices each.

A few run with the tests. For more, name the first seed and how many:

    python3 -B -m tools.tests.test_recorder_sweep 0 200
"""

import contextlib
import json
import random
import sys
import unittest
from unittest import mock

from scripts import recorder_sessions
from scripts.recorder_claims import FAULTS
from tools.tests.test_recorder_messages import Recording, allowed, broken

KINDS = "modbus", "modbus-varied", "dnp3", "dnp3-varied", "iec104-varied", "office", "short"


def profile(chance):
    """Some traffic. A slow device is quiet for longer than a file lasts."""
    kinds = chance.sample(KINDS, chance.randint(1, 3))
    traffic = [
        dict(
            kind=kind,
            connections=chance.randint(1, 3),
            per_second=chance.choice((0.2, 0.5, 1, 3, 7, 12, 25)),
        )
        for kind in kinds
    ]
    found = dict(traffic=traffic)
    if chance.random() < 0.3:
        found["vlans"] = chance.choices(range(1, 4095), k=chance.randint(1, 2))
    if chance.random() < 0.6:
        found["segment_bytes"] = chance.choice((40, 60, 120, 300, 536))
    if chance.random() < 0.3:
        found["tunnel"] = True
        if chance.random() < 0.7:
            found["split_bytes"] = chance.choice((64, 100, 200, 400, 600))
    return found


def arguments(seed):
    chance = random.Random(seed)
    files = chance.randint(2, 8)
    lost = {n for n in range(1, files) if chance.random() < 0.3}
    return profile(chance), files, chance.choice((1, 2, 3, 5)), lost


def refused(recording):
    """What the check says against a workspace that is right."""
    connections, rows = recording.book.connections, recording.sessions
    sessions = recorder_sessions.compare(connections, rows, recording.site, recording.gone.files)
    tally, search = recording.compare()
    found = {name: sessions[name] for name in recorder_sessions.FAULTS if sessions[name]}
    found |= {name: tally.count(name) for name in FAULTS if tally.count(name)}
    if search.counted != search.given:
        found["counted"] = search.counted - search.given
    return found, tally


@contextlib.contextmanager
def recorded(seed):
    done = []
    test = mock.Mock(addCleanup=lambda call, *given: done.append((call, given)))
    try:
        yield Recording(test, *arguments(seed))
    finally:
        for call, given in reversed(done):
            call(*given)


def unnoticed(recording, seed, count):
    """The faults of `count` random ones that the check does not notice."""
    answers, found = recording.answers, []
    rows = answers.rows()
    for n in range(count if rows else 0):
        what, answers.changed = broken([*rows.values()], random.Random(f"{seed}:{n}"))
        if not allowed(rows, what, answers.changed):
            tally, search = recording.compare()
            if not tally.count(*FAULTS) and search.counted == search.given:
                found.append(what)
        answers.changed = {}
    return found


# How many faults each recording gets.
FAULTY = 5


class Sweep(unittest.TestCase):
    # In these a file is lost in which a connection said nothing, or before a request that nobody
    # answers, and the first piece of a packet does not have the first byte of a message.
    SEEDS = 7, 25, 28, 62, 65, 70, 83, 108, 140, 293

    def test_what_is_right_is_accepted_and_what_is_wrong_is_not(self):
        for seed in self.SEEDS:
            with self.subTest(seed=seed), recorded(seed) as recording:
                found, tally = refused(recording)
                self.assertEqual((found, tally.differences), ({}, []))
                self.assertTrue(tally.count("right", "uncertain"))
                self.assertEqual(unnoticed(recording, seed, FAULTY), [])


def main(first, count):
    wrong = 0
    for seed in range(first, first + count):
        with recorded(seed) as recording:
            found, tally = refused(recording)
            missed = unnoticed(recording, seed, FAULTY)
        wrong += bool(found or missed)
        told = dict(seed=seed, refused=found, unnoticed=missed, arguments=str(arguments(seed)))
        if found:
            told["differences"] = tally.differences[:4]
        print(json.dumps(told), flush=True)
    print(f"{count} recordings, {wrong} judged wrongly")
    return bool(wrong)


if __name__ == "__main__":
    raise SystemExit(main(*map(int, sys.argv[1:])))
