"""Which bytes of a long connection no part could decode, each told once."""

import unittest

from tools.desktop.investigation import part_streams


class Connection:
    """Hand-made replays of the parts of one connection, with what each could not decode."""

    def __init__(self):
        self.regions = part_streams.Regions()

    def part(self, first, last, *flows, shared=0):
        """`flows` gives the first frame and the sequence number at which each direction begins.
        The first `shared` frames are those of the part before."""
        export = dict(
            part=dict(first_frame=str(shared + 1)),
            packets=[dict(origin=dict(member=0, frame=str(first - shared + n))) for n in range(99)],
        )
        analysis = [
            dict(
                id=str(number),
                packets=[dict(member=0, frame=str(frame))],
                streams=[dict(base_sequence=str(base)) for base in bases],
            )
            for number, (frame, *bases) in enumerate(flows)
        ]
        self.regions.enter(
            dict(
                inputs=dict(part=dict(first=str(first), last=str(last))),
                export=export,
                replay=dict(analysis=dict(flows=analysis)),
            )
        )
        return self

    def new(self, *spans, flow=0, direction=0, reason="missing_capture_bytes"):
        seen = [dict(offset=str(start), length=str(end - start)) for start, end in spans]
        region = dict(direction=direction, reason=reason, ranges=list(range(len(spans))))
        return self.regions.new(dict(flow=flow, observations=seen), region)


class Regions(unittest.TestCase):
    def test_what_lies_outside(self):
        for spans, told, left in (
            ([(0, 10)], [], [(0, 10)]),
            ([(0, 10)], [(0, 10)], []),
            ([(2, 8)], [(0, 10)], []),
            ([(0, 10)], [(2, 8)], [(0, 2), (8, 10)]),
            ([(5, 20)], [(0, 10)], [(10, 20)]),
            ([(0, 10)], [(10, 20)], [(0, 10)]),
            ([(0, 10)], [(5, 10), (0, 5)], []),
            ([(0, 10), (20, 30)], [(0, 25)], [(25, 30)]),
            ([(0, 30)], [(20, 25), (5, 10), (7, 12)], [(0, 5), (12, 20), (25, 30)]),
        ):
            with self.subTest(spans=spans, told=told):
                self.assertEqual(part_streams.outside(spans, told), left)

    def connection(self):
        """The first part tells of 5 to 15 of one direction, which began at the number 1000."""
        found = Connection().part(1, 40, (1, 1000, 0))
        self.assertTrue(found.new((5, 15)))
        return found

    def test_a_region_is_told_again_only_if_some_of_it_is_new(self):
        # The second part begins eight bytes later in both directions.
        found = self.connection().part(41, 80, (33, 1008, 8), shared=8)
        for spans, new in (
            ([(0, 7)], False),
            ([(1, 3)], False),
            ([(0, 8)], True),
            ([(0, 7), (20, 21)], True),
            ([(30, 40)], True),
        ):
            with self.subTest(spans=spans):
                self.assertEqual(found.new(*spans), new)
        self.assertTrue(found.new((0, 7), direction=1))
        self.assertTrue(found.new((0, 7), reason="conflicting_capture_bytes"))
        # The third part knows what both others told.
        found.part(81, 120, (73, 1000, 0), shared=8)
        self.assertFalse(found.new((5, 16), (28, 29), (38, 48)))
        self.assertTrue(found.new((5, 17)))

    def test_sequence_numbers_that_begin_again(self):
        found = Connection().part(1, 40, (1, 2**32 - 10, 0))
        self.assertTrue(found.new((5, 25)))
        found.part(41, 80, (33, 10, 0), shared=8)
        self.assertFalse(found.new((0, 5)))
        self.assertTrue(found.new((0, 6)))

    def test_another_connection_with_the_same_numbers_has_its_own_bytes(self):
        """A client that connects again from one port can begin at the same number."""
        found = self.connection().part(41, 80, (33, 1000, 0), (60, 1000, 0), shared=8)
        self.assertFalse(found.new((5, 15)))
        self.assertTrue(found.new((5, 15), flow=1))
        found.part(81, 120, (73, 1000, 0), shared=8)
        self.assertFalse(found.new((5, 15)))
        self.assertTrue(found.new((5, 16)))

    def test_nothing_is_known_across_a_part_that_was_not_read(self):
        found = self.connection().part(81, 120, (73, 1000, 0), shared=8)
        self.assertTrue(found.new((5, 15)))


if __name__ == "__main__":
    unittest.main()
