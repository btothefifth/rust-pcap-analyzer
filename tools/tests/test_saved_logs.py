"""Rows as stock Zeek and Arkime write them, read without losing a digit or a bad row."""

import json
import unittest

from tools import saved_logs
from tools.tests.captures import CLIENT, SERVER, START
from tools.tests.external import answer, conn, flat, json_log, session, table_log

T = str(START)[:10]


def read(system, raw):
    return list(saved_logs.read(system, raw)[1])


def times(claim):
    return claim["first_timestamp_ns"], claim["last_timestamp_ns"], claim["precision_ns"]


class Zeek(unittest.TestCase):
    def test_times_are_exact_and_always_have_microsecond_precision(self):
        def ns(fraction):
            return T + fraction.ljust(9, "0")

        for (ts, duration), (first, last) in {
            # Zeek prints doubles, so it drops trailing zeros and adds binary noise.
            ("{T}.4", None): ("4", None),
            ("{T}.003001", "0.06685185432434082"): ("003001", "069853"),
            ("{T}.003001", "3.0994415283203125e-05"): ("003001", "003032"),
            ("{T}", "0"): ("0", "0"),
            ("{T}.123456789", "0.0"): ("123457", "123457"),
        }.items():
            row = dict(conn("C", 1, 0, duration), ts=ts.format(T=T))
            for raw in (json_log([row]), table_log("conn", [row])):
                with self.subTest(ts=ts, duration=duration, raw=raw[:1]):
                    (found,) = read("zeek", raw)
                    self.assertEqual(
                        times(found["claim"]), (ns(first), last and ns(last), 1000), found
                    )

    def test_the_two_other_json_time_formats_are_read(self):
        iso = dict(conn("C", 1, 0), ts="2023-11-14T22:13:20.250000Z")
        whole = dict(conn("C", 1, 0), ts=int(T) * 1000 + 250)
        claims = [read("zeek", json_log([row]))[0]["claim"] for row in (iso, whole)]
        self.assertEqual(times(claims[0]), (T + "250000000", None, 1000))
        self.assertEqual(times(claims[1]), (T + "250000000", None, 1_000_000))

    def test_json_and_tab_separated_logs_make_the_same_claims(self):
        rows = [
            conn("C1", 1, 0, "0.5", vlan=100, inner_vlan=20, tunnel_parents=[]),
            conn("C2", 2, 7, proto="udp", service="a\tb", tunnel_parents=["C9", "C8"]),
        ]
        plain, table = read("zeek", json_log(rows)), read("zeek", table_log("conn", rows))
        self.assertEqual([r["claim"] for r in plain], [r["claim"] for r in table])
        self.assertEqual(plain[0]["claim"]["vlans"], [20, 100])
        self.assertEqual(plain[0]["claim"]["packets"], [5, 3])
        self.assertEqual(table[1]["record"]["tunnel_parents"], ["C9", "C8"])
        # The table has eight header lines.
        self.assertEqual([r["position"] for r in plain + table], [1, 2, 9, 10])

    def test_a_table_can_name_its_own_separators_and_repeat_its_header(self):
        first = table_log("conn", [conn("C1", 1, 0)]).replace(b"\t", b"|")
        first = first.replace(b"#separator \\x09", b"#separator \\x7c").replace(b"|-", b"|?")
        first = first.replace(b"#unset_field|-", b"#unset_field|?")
        found = read("zeek", first + table_log("conn", [conn("C2", 2, 0, "1.5")]))
        self.assertEqual([r["claim"] and r["claim"]["id"] for r in found], ["C1", "C2"])

    def test_every_bad_row_keeps_its_position_and_true_reason(self):
        good = conn("C1", 1, 0)
        cases = [
            (good, None, None),
            (dict(good, proto="icmp"), "unsupported_transport", "proto"),
            (dict(good, ts=None), "missing_field", "ts"),
            (dict(good, ts="yesterday"), "bad_time", "ts"),
            (dict(good, duration="-1.0"), "bad_time", "duration"),
            (dict(good, **{"id.resp_h": "plc-1"}), "bad_address", "id.resp_h"),
            (dict(good, **{"id.resp_p": 70000}), "bad_number", "id.resp_p"),
            (dict(good, orig_pkts=1.5), "bad_number", "orig_pkts"),
            (dict(good, uid=7), "bad_text", "uid"),
            (["C1"], "not_an_object", None),
            (good, None, None),
        ]
        raw = json_log([row for row, _, _ in cases]) + b'{"ts":17000\n'
        found = read("zeek", raw)
        cases.append((None, "not_json", None))
        self.assertEqual(
            [(r["position"], r["reason"], r["field"]) for r in found],
            [(n, reason, field) for n, (_, reason, field) in enumerate(cases, 1)],
        )
        self.assertEqual(
            [r["claim"] is None for r in found], [r["reason"] is not None for r in found]
        )
        short = table_log("conn", [good, good]).replace(b"\tSF\t", b"\t", 1)
        self.assertEqual([r["reason"] for r in read("zeek", short)], ["wrong_column_count", None])
        headless = short.split(b"\n", 6)[-1].replace(b"#fields", b"#lost")
        self.assertEqual({r["reason"] for r in read("zeek", headless)}, {"not_json"})

    def test_any_log_with_a_uid_and_endpoints_marks_a_moment(self):
        row = dict(ts=T + ".25", uid="C1", proto="udp", query="plant.example", qtype=1)
        row |= {"id.orig_h": CLIENT, "id.orig_p": 5353, "id.resp_h": SERVER, "id.resp_p": 53}
        (found,) = read("zeek", json_log([row]))
        claim = found["claim"]
        self.assertEqual((claim["kind"], claim["packet_count"]), ("event", None))
        self.assertEqual(claim["first_timestamp_ns"], claim["last_timestamp_ns"])
        self.assertEqual(found["record"]["query"], "plant.example")


class Arkime(unittest.TestCase):
    def test_nested_and_flat_documents_make_the_same_claim(self):
        document = session("3@a", 41000, 1, 9, vlans=[20, 100], rootId="3@a")
        nested, plain = (read("arkime", answer(d))[0] for d in (document, flat(document)))
        self.assertEqual(nested["claim"], plain["claim"])
        self.assertEqual(nested["used_fields"], plain["used_fields"])
        claim = nested["claim"]
        self.assertEqual(claim["vlans"], [20, 100])
        self.assertEqual((claim["packets"], claim["packet_count"]), ([5, 3], 8))
        self.assertEqual(times(claim), (T + "001000000", T + "009000000", 1_000_000))
        self.assertEqual((claim["node"], claim["root"]), ("sensor", "3@a"))

    def test_every_bad_document_keeps_its_position_and_true_reason(self):
        good = session("3@a", 1, 0, 9)
        lacking = {k: v for k, v in good.items() if k != "source"}
        documents = [
            good,
            dict(good, score=0.5),
            lacking,
            dict(good, ipProtocol=1),
            dict(good, lastPacket=1),
            7,
            dict(good, network=dict(packets=-1), source=dict(good["source"], packets=-1)),
        ]
        found = read("arkime", answer(*documents))
        self.assertEqual(
            [(r["position"], r["reason"], r["field"]) for r in found],
            [
                (1, None, None),
                (2, None, None),
                (3, "missing_field", "source.ip"),
                (4, "unsupported_transport", "ipProtocol"),
                (5, None, None),
                (6, "not_an_object", None),
                (7, None, None),
            ],
        )
        # In a capture out of order, the last packet read can be older than the first.
        turned = found[4]["claim"]
        self.assertLess(int(turned["first_timestamp_ns"]), int(turned["last_timestamp_ns"]))
        # A count Arkime did not load is not a count.
        self.assertIsNone(found[-1]["claim"]["packet_count"])

    def test_a_reply_states_how_many_sessions_matched_and_an_error_is_not_a_reply(self):
        about, _ = saved_logs.read("arkime", answer(session("3@a", 1, 0, 9), total=3))
        self.assertEqual(about, dict(records_filtered=3))
        bare = json.dumps([session("3@a", 1, 0, 9)]).encode()
        self.assertEqual(len(read("arkime", bare)), 1)
        for raw in (b'{"error":"bad query","data":[]}', b"<html>", b"", b'{"data":{}}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                saved_logs.read("arkime", raw)


if __name__ == "__main__":
    unittest.main()
