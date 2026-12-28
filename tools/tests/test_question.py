"""Questions about writes, asked of captures with a known history."""

import copy
import json
import re
import shutil
import subprocess
import sys
import unittest
from collections import Counter
from unittest.mock import patch

from scripts.timeline_fixture import NAME
from tools.desktop.investigation import casefile, health, question, question_notes, replay
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.captures import SECOND, SERVER, START, Plant, Site, open_all, register_map
from tools.tests.native import binary
from tools.tests.test_parts import late, small

SAMPLES = ROOT / "tools/tests/fixtures/schema_samples"
EXAMPLE = SAMPLES / "investigation-answer.v2.json"
SCHEMA = ROOT / "docs/schemas/investigation-answer.v2.schema.json"
CHAIN = ROOT / "fixtures/semantics"
QUESTION = "Writes to the {} before the shutdown"
CUTOFF = str(START + 60 * SECOND)
OTHER = "c" * 64


def valid(answer):
    return Validator(read(SCHEMA)).errors(answer)


def endpoint(site, point, *vlans):
    rows = site.call("endpoints", dict(snapshot=site.pin, address=SERVER))["endpoints"]
    (row,) = [r for r in rows if r["capture_point"] == point and r["scope"]["vlans"] == list(vlans)]
    return row["endpoint"]


def label(site, *labels, assets=()):
    labels = [dict(dict(roles=[], aliases=[]), **item) for item in labels]
    request = dict(snapshot=site.pin, labels=labels, assets=list(assets))
    site.pin = site.call("annotate", request)["snapshot"]


def site(test, *plants, prepare=True, model=None):
    """A workspace whose device at SERVER is called PLC-1, or `pump`."""
    captures = {(f"{n}.pcap", f"tap-{n}"): plant for n, plant in enumerate(plants)}
    found = Site(test, captures, model=model)
    label(found, dict(endpoint=endpoint(found, "tap-0"), name="PLC-1", aliases=["pump"]))
    if prepare:
        found.search(include_quality=False)
    return found


def asking(site, name="pump", **request):
    base = dict(
        snapshot=site.pin,
        provider="builtin",
        question=QUESTION.format(name),
        shutdown_ns=CUTOFF,
    )
    return dict(base, **request)


def ask(site, name="pump", op="question", **request):
    return site.call(op, asking(site, name, **request))


def writes(answer):
    return [claim["text"] for claim in answer["claims"] if claim["kind"] == "write"]


def sure(answer):
    """How sure each write is, and what became of it."""
    return [
        tuple(part["outcome"] for part in claim["statements"])
        for claim in answer["claims"]
        if claim["kind"] == "write"
    ]


def plant(*values, name="a", start=0, **options):
    """One connection which writes each value to register 100."""
    out = Plant().at(start).connect(name)
    for value in values:
        out.write(name, 100, value, **options)
    return out.close(name)


class Questions(unittest.TestCase):
    def test_every_kind_of_write_is_told_in_time_order_with_its_reply(self):
        two = Plant().connect("a").connect("b")
        two.at(1).write("a", 100, 2500)
        two.at(2).write("b", 100, 1, 2, 3)
        two.at(3).exchange("a", "05000aff00", "05000aff00")
        two.at(4).exchange("b", "0f0013000a02cd01", "0f0013000a")
        two.at(5).exchange("a", "16000400f20025", "16000400f20025")
        two.at(6).exchange("b", "060007000a", "8602")
        two.at(7).exchange("a", "17006400010065000204000a000b", "17020005")
        two.at(8).exchange("b", "0600080009", None)
        two.at(9).read("a", 100, 7)
        two.at(60).write("a", 100, 9999)
        found = site(self, two.close("a").close("b"), model=register_map())
        answer = ask(found)
        accepted = "The device replied that it accepted the request."
        self.assertEqual(
            writes(answer),
            [
                f"2023-11-14 22:13:{20 + n} UTC: 192.0.2.1 asked 192.0.2.2 unit 1 to {what}"
                for n, what in enumerate(
                    [
                        "write 2500 to holding register 100 (setpoint 25 psi) (function 6). "
                        + accepted,
                        "write 1, 2, 3 to holding registers 100 to 102 (setpoint 1/100 psi) "
                        "(function 16). " + accepted,
                        "write 1 to coil 10 (function 5). " + accepted,
                        "write 1, 0, 1, 1, 0, 0, 1, 1 and 2 more values to coils 19 to 28 "
                        "(function 15). " + accepted,
                        "change holding register 4 with masks AND 0x00f2 OR 0x0025 "
                        "(function 22). " + accepted,
                        "write 10 to holding register 7 (function 6). "
                        "The device rejected it with exception 2 (illegal data address).",
                        "write 10, 11 to holding registers 101 to 102 (function 23). " + accepted,
                        "write 9 to holding register 8 (function 6). No reply was recorded up to "
                        "2023-11-14 22:14:20.007 UTC, the end of the connection, 52 seconds later.",
                    ],
                    1,
                )
            ],
        )
        self.assertEqual(sure(answer), [("verified", "verified")] * 8)
        self.assertEqual({c["label"] for c in answer["claims"]}, {"supported"})
        count, rest = answer["claims"][-1]["statements"]
        self.assertEqual(count["text"], "The search found 8 write requests.")
        # Each of them was read again, but nobody read the rest again.
        self.assertEqual(count["label"], "verified (stored_bundle)")
        self.assertEqual((rest["about"], rest["label"]), ("search", "candidate (search_result)"))
        self.assertEqual((answer["partial"], answer["omitted"]), (False, []))
        self.assertEqual(valid(answer), [])
        self.assertEqual(ask(found, "192.0.2.2")["claims"], answer["claims"])
        self.assert_spans_hold_the_words(found, answer)

    def assert_spans_hold_the_words(self, found, answer):
        raw = (found.sources / "0.pcap").read_bytes()

        def words(spans):
            held = b""
            for span in spans:
                offset = int(span["record_offset"]) + span["start"]
                held += raw[offset : offset + span["length"]]
            return held

        for item in answer["evidence"]:
            write = item["write"]
            self.assertEqual(
                words(item["spans"]["address"]), write["span"]["start"].to_bytes(2, "big")
            )
            values = write["values"] or [write["masks"]["and"], write["masks"]["or"]]
            sent = b"".join(v.to_bytes(2, "big") for v in values)
            sent = {5: b"\xff\x00", 15: b"\xcd\x01"}.get(write["source_function"], sent)
            self.assertEqual(words(item["spans"]["value"]), sent)

    def test_a_reply_that_may_belong_to_another_request_is_never_called_the_answer(self):
        """The reply to the second of four writes is lost. All bytes of the others were captured,
        but the lost ones could hold a reply that has the number of a later one."""
        built = Plant().connect("a").at(1).write("a", 100, 1)
        built.at(2).write("a", 100, 2, lost=[1]).at(3).write("a", 100, 3)
        built.at(4).exchange("a", "0600640004", "8602").close("a")
        found = site(self, built)
        answer = ask(found)
        self.assertEqual(valid(answer), [])
        unsure = (
            ". Packets are missing, or another request with its transaction ID got no reply "
            "or two, so this reply could belong to another request."
        )
        replies = [text.partition("(function 6). ")[2] for text in writes(answer)]
        self.assertEqual(
            replies,
            [
                "The device replied that it accepted the request.",
                "Its reply is unknown, because packets are missing or could not be decoded, or "
                "because several requests with its transaction ID waited at the same time.",
                "A matching reply accepts it" + unsure,
                "A matching reply rejects it with exception 2 (illegal data address)" + unsure,
            ],
        )
        # The device got each of these requests, whatever became of them.
        self.assertEqual(
            sure(answer),
            [
                ("verified", "verified"),
                ("verified", "unknown"),
                ("verified", "candidate"),
                ("verified", "candidate"),
            ],
        )
        outcomes = [(i["write"]["outcome"], i["write"]["reply"]) for i in answer["evidence"]]
        self.assertEqual(
            outcomes[1:],
            [("unresolved", None), ("candidate", "accepted"), ("candidate", "exception")],
        )
        # A candidate was reported, so it is not among what the answer leaves out.
        self.assertEqual(answer["omitted"], [])

    def test_a_write_with_a_late_reply_counts_once(self):
        # Every fourth of 120 requests writes.
        with small(33):
            found = site(self, late(60))
            answer = ask(found, shutdown_ns=str(START + 1000 * SECOND))
        self.assertEqual(answer["coverage"]["counts"]["matched"], 30)
        self.assertEqual(answer["excluded"]["reply_without_request"], 0)
        self.assertEqual(valid(answer), [])
        replies = Counter(
            re.sub(" up to .*", "", text.partition("(function 6). ")[2]) for text in writes(answer)
        )
        self.assertEqual(
            replies,
            {
                "The device replied that it accepted the request.": 20,
                "The device rejected it with exception 2 (illegal data address).": 2,
                "No reply was recorded": 6,
                "The device replied, but so much later that a search lists that reply on "
                "its own.": 2,
            },
        )

    def test_a_request_after_a_loss_may_begin_elsewhere(self):
        built = Plant().connect("a")
        built.records.clear()
        answer = ask(site(self, built.at(1).write("a", 100, 1).close("a")))
        (text,) = writes(answer)
        self.assertIn("It is not certain where this message begins.", text)
        self.assertEqual(sure(answer), [("candidate", "candidate")])

    def test_what_the_answer_leaves_out_is_counted_and_named(self):
        mixed = Plant().connect("a").write("a", 100, 1)
        for unit in (0, 5, 5):
            mixed.write("a", 100, 2, unit=unit)
        mixed.exchange("a", "5a0001", "5a00fe")
        mixed.exchange("a", "11", None)
        mixed.exchange("a", None, "060064000a")
        found = site(self, mixed.close("a"))
        answer = ask(found)
        self.assertEqual(answer["coverage"]["counts"]["matched"], 4)
        self.assertEqual(
            answer["excluded"],
            dict(
                units={},
                functions={"90": 1},
                reply_without_request=1,
                request_time_unknown=0,
                outside_label_validity=0,
            ),
        )
        self.assertEqual(answer["reasons"], ["unknown_predicate", "functions_not_evaluated"])
        one = ask(found, unit_id=1)
        self.assertEqual(one["coverage"]["counts"]["matched"], 1)
        self.assertEqual(one["excluded"]["units"], {"0": 1, "5": 2})
        self.assertEqual(valid(one), [])

    def test_an_answer_stays_partial_while_sessions_are_unread_or_unreadable(self):
        found = site(self, plant(1), prepare=False)
        pending = ask(found)
        self.assertEqual(pending["coverage"]["reasons"], ["pending"])
        self.assertEqual(pending["reasons"], ["incomplete_coverage"])
        count, rest = pending["claims"][0]["statements"]
        self.assertEqual(count["text"], "The search found 0 write requests.")
        self.assertEqual((rest["about"], rest["outcome"]), ("search", "unknown"))
        self.assertEqual(valid(pending), [])
        with patch.object(
            replay.drilldown, "export", side_effect=Problem("limit_exceeded", "", "")
        ):
            found.search()
        self.assertEqual(ask(found)["coverage"]["reasons"], ["replay_limit"])
        found.search()
        self.assertEqual(ask(found)["reasons"], [])

    def test_a_missing_capture_file_keeps_the_answer_partial(self):
        found = site(self, plant(1))
        for name in ("chain.json", "1.pcap", "3.pcap"):
            shutil.copyfile(ROOT / "fixtures/rotated/boundary" / name, found.sources / name)
        name = found.call("import", dict(path="chain.json", gaps=[2]))["input"]
        found.pin = found.call("refresh", {})["snapshot"]
        found.search()
        rows = found.call("endpoints", dict(snapshot=found.pin))["endpoints"]
        device = next(r["endpoint"] for r in rows if r["capture_point"] != "tap-0")
        label(found, dict(endpoint=device, name="rotated"))
        answer = ask(found, "rotated")
        (gap,) = answer["coverage"]["missing_members"]
        self.assertEqual((gap["input"], gap["member"], gap["in_time"]), (name, 2, True))
        self.assertEqual(valid(answer), [])
        self.assertIn("incomplete_coverage", answer["reasons"])

    def test_the_latest_writes_are_listed_and_earlier_ones_counted(self):
        found = site(self, plant(1, 2, 3, 4, 5))
        two = ask(found, limits=dict(rows=2))
        self.assertEqual([i["write"]["values"] for i in two["evidence"]], [[4], [5]])
        self.assertEqual(two["claims"][-1]["asserted"], 5)
        self.assertEqual(
            two["claims"][-1]["statements"][0]["text"],
            "The search found 5 write requests. 2 of them are listed here and were checked. "
            "The others were not.",
        )
        self.assertEqual(two["claims"][-1]["statements"][0]["outcome"], "candidate")
        self.assertEqual(two["reasons"], ["earlier_writes_not_listed"])
        size = len(canonical(ask(found)["evidence"][-1]))
        room = ask(found, limits=dict(output_bytes=2 * (2 * size + size // 2)))
        self.assertEqual([i["write"]["values"] for i in room["evidence"]], [[4], [5]])
        self.assertEqual((room["reasons"], len(room["claims"])), (two["reasons"], 3))

    def test_notes_on_capture_quality_never_displace_a_write(self):
        busy = Plant()
        for n in range(4):
            busy.connect(str(n)).write(str(n), 100, n)
            busy.send(str(n), 0, b"lost", lost=True)
            busy.write(str(n), 100, n + 10).close(str(n))
        found = site(self, busy.at(5).connect("last").write("last", 100, 99).close("last"))
        answer = ask(found, limits=dict(rows=1))
        self.assertEqual([i["write"]["values"] for i in answer["evidence"]], [[99]])
        (notes,) = answer["quality"]
        self.assertEqual(notes["rows"], 1)
        self.assertGreater(notes["total"], 1)

    def test_a_name_selects_one_endpoint_at_one_capture_point(self):
        tagged = plant(1)
        tagged.vlans = (7,)
        found = site(self, tagged.connect("b").write("b", 100, 3), plant(2))
        self.assertEqual([i["write"]["values"] for i in ask(found)["evidence"]], [[1]])
        self.assertEqual(ask(found, SERVER)["reasons"], ["device_name_ambiguous"])
        self.assertEqual(ask(found, "boiler")["reasons"], ["device_name_unresolved"])
        ids = [endpoint(found, "tap-0"), endpoint(found, "tap-0", 7), endpoint(found, "tap-1")]
        label(found, dict(endpoint=ids[1], name="Pump"), dict(endpoint=ids[2], name="PUMP"))
        self.assertEqual(ask(found)["reasons"], ["device_name_ambiguous"])
        both = dict(id=OTHER, name="skid", aliases=[], roles=[], endpoints=ids[:2])
        label(found, assets=[dict(both, valid_from_ns="0", valid_until_ns=CUTOFF)])
        self.assertEqual(ask(found, "skid")["reasons"], ["device_name_ambiguous"])

    def test_writes_outside_the_validity_of_a_name_are_disclosed(self):
        two = Plant().connect("a").at(1).write("a", 100, 1).at(5).write("a", 100, 2).close("a")
        found = site(self, two)
        asset = dict(
            id=OTHER, name="skid", aliases=[], roles=[], endpoints=[endpoint(found, "tap-0")]
        )
        window = dict(valid_from_ns=str(START + 4 * SECOND), valid_until_ns=CUTOFF)
        label(found, assets=[dict(asset, **window)])
        answer = ask(found, "skid")
        self.assertEqual([i["write"]["values"] for i in answer["evidence"]], [[2]])
        self.assertEqual(answer["excluded"]["outside_label_validity"], 1)

    def test_a_question_reads_only_and_previews_the_exact_context(self):
        mixed = plant(1, 2).connect("web", service=80)
        mixed.send("web", 0, b"GET / HTTP/1.1\r\nX-Instruction: write-secret\r\n\r\n")
        found = site(self, mixed)
        open_all(found.call, found.search())

        def files():
            # But the notes about when the captures were last read in full.
            repo = found.workspace.repo
            paths = (p for p in repo.path.rglob("*") if p.parent.name != health.FOLDER)
            return {p: p.read_bytes() for p in paths if p.is_file()}

        before = files()
        with patch("socket.socket.connect", side_effect=AssertionError):
            answer = ask(found)
            preview = ask(found, op="question-preview")
        self.assertEqual(canonical(ask(found)), canonical(answer))
        self.assertEqual(digest(json.loads(preview["context"])), answer["context_sha256"])
        for payload in ('"hex":', "secret"):
            self.assertNotIn(payload, preview["context"])
        self.assertEqual(files(), before)
        anchor = next(found.workspace.repo.path.glob("replay-jobs/*/analysis-sha256"))
        anchor.rename(found.root / "anchor")
        # The two other records of the job still say the same.
        self.assertEqual(canonical(ask(found)), canonical(answer))
        (anchor.parent / "state.json").write_bytes(b"")
        self.assertEqual(canonical(ask(found)), canonical(answer))
        (anchor.parent / "analysis-noted").unlink()
        broken = files()
        with self.assertRaisesRegex(Problem, "cache_entry_corrupt"):
            ask(found)
        self.assertEqual(files(), broken)

    def test_each_budget_stops_the_answer_one_step_beyond_it(self):
        found = site(self, plant(1))
        # The capture has only its first packet before that.
        request = asking(found, shutdown_ns=str(START + 1))
        session = question.Session(found.workspace, request)
        session.run()
        plan = question.Builtin.plan(canonical(session.prompt))
        output = len(plan) + len(question.Builtin.complete(session.context))
        for key, limit in (("calls", 4), ("output_bytes", output)):
            answer = found.call("question", dict(request, limits={key: limit}))
            self.assertEqual((answer["reasons"], len(answer["claims"])), ([], 1), key)
            answer = found.call("question", dict(request, limits={key: limit - 1}))
            self.assertEqual((answer["reasons"], answer["claims"]), ([key], []))
        for key, limit in (("rows", 0), ("context_bytes", 500)):
            answer = found.call("question", dict(request, limits={key: limit}))
            self.assertEqual((answer["reasons"], answer["claims"]), ([key], []))
        with patch.object(question, "monotonic_ns", side_effect=[0, 0, 0, 1_000_001]):
            session = question.Session(found.workspace, dict(request, limits=dict(time_ms=1)))
            self.assertEqual(session.run()["reasons"], ["time_ms"])

    def test_the_pinned_sample_matches_a_real_answer(self):
        found = Site(self, {(NAME + ".pcap", "local"): (CHAIN / (NAME + ".pcap")).read_bytes()})
        (found.sources / "map.json").write_bytes((CHAIN / (NAME + ".map.json")).read_bytes())
        found.pin = found.call("refresh", dict(register_map="map.json"))["snapshot"]
        label(found, dict(endpoint=endpoint(found, "local"), name="PLC-1", aliases=["pump"]))
        found.search(include_quality=False)
        request = dict(unit_id=1, shutdown_ns="1700000015000000000")
        answer, sample = ask(found, **request), read(EXAMPLE)
        self.assertEqual((valid(answer), valid(sample)), ([], []))
        told = ("excluded", "reasons", "coverage", "limits")
        self.assertEqual({k: answer[k] for k in told}, {k: sample[k] for k in told})
        self.assertEqual(
            [c["text"] for c in answer["claims"]], [c["text"] for c in sample["claims"]]
        )
        self.assertEqual(answer["excluded"]["request_time_unknown"], 2)

    def test_an_answer_of_the_first_version_still_says_the_same(self):
        """Cases have such answers, and what they say must still follow from their evidence."""
        old = read(SAMPLES / "investigation-answer.v1.json")
        pin = old["snapshot"]
        self.assertTrue(question_notes._consistent(pin, old))
        for change in (
            lambda a: a["claims"][0].update(text="The pump stopped."),
            lambda a: a["claims"][0].update(outcome="candidate"),
            lambda a: a["claims"].pop(),
            lambda a: a["evidence"][0]["write"].update(outcome="open"),
            lambda a: a.update(schema="pcap-evidence.investigation-answer.v2"),
        ):
            other = copy.deepcopy(old)
            change(other)
            self.assertFalse(question_notes._consistent(pin, other))


class SavedAnswers(unittest.TestCase):
    def case(self):
        found = site(self, plant(1, 2))
        call, pin = found.call, found.pin
        link = call("query", dict(snapshot=pin))["sessions"][0]["link"]
        bundle = call("open", dict(snapshot=pin, link=link))["bundles"][0]["bundle_sha256"]
        first = call(
            "case-export",
            dict(
                snapshot=pin,
                mode="references_only",
                selections=[dict(link=link, bundle_sha256=bundle)],
            ),
        )
        return found, first["manifest_sha256"]

    def test_only_the_answer_this_workspace_gives_now_can_be_saved(self):
        found, case = self.case()
        answer = ask(found)

        def save(changed):
            return found.call("case-revise", dict(manifest_sha256=case, answer=changed))

        def forged(change):
            other = copy.deepcopy(answer)
            change(other)
            return other

        for name, change in {
            "text": lambda a: a["claims"][0].update(text="The pump stopped."),
            "label": lambda a: a["claims"][-1]["statements"][1].update(outcome="verified"),
            "count": lambda a: a["claims"][-1].update(asserted=3),
            "claim": lambda a: a["claims"].pop(0),
            "schema": lambda a: a.update(extra=1),
            "snapshot": lambda a: a.update(snapshot=OTHER),
            "inputs": lambda a: a["investigation"]["inputs"].pop(),
        }.items():
            with self.subTest(name), self.assertRaisesRegex(Problem, "invalid_answer"):
                save(forged(change))
        for name, change in {
            "quality": lambda a: a["quality"][0].update(total=0),
            "coverage": lambda a: a["excluded"]["units"].update({"9": 1}),
        }.items():
            with self.subTest(name), self.assertRaisesRegex(Problem, "answer_mismatch"):
                save(forged(change))
        saved = save(answer)
        checked = found.call(
            "case-verify", dict(manifest_sha256=saved["manifest_sha256"], pin=saved["pin"])
        )
        (note,) = checked["notes"]
        self.assertEqual((note["sha256"], note["authoritative"]), (digest(answer), False))
        # The answer needs what the search kept of a result, not the result.
        found.call("evict-job", dict(key=answer["evidence"][0]["analysis_key"]))
        save(answer)
        (found.workspace.repo.path / "search.v1").unlink()
        with self.assertRaisesRegex(Problem, "answer_mismatch"):
            save(answer)

    def test_a_package_with_an_altered_answer_is_refused(self):
        found, case = self.case()
        saved = found.call("case-revise", dict(manifest_sha256=case, answer=ask(found)))
        path = found.workspace.repo.path / "cases" / (saved["manifest_sha256"] + ".zip")
        _, manifest, files = casefile.unpack(path.read_bytes())

        def rebuilt(answer=None, notes=None):
            changed = dict(files)
            if answer:
                changed["answer.json"] = canonical(answer)
            held = notes or [dict(manifest["notes"][0], sha256=digest(answer))]
            return casefile.encode(dict(manifest, notes=held), changed)[1]

        answer = json.loads(files["answer.json"])
        casefile.unpack(rebuilt(answer))
        answer["claims"][0]["text"] = "The pump stopped."
        elsewhere = dict(ask(found, "boiler"), snapshot=OTHER)
        for raw in (
            rebuilt(answer),
            rebuilt(elsewhere),
            rebuilt(notes=[dict(manifest["notes"][0], authoritative=True)]),
        ):
            with self.assertRaisesRegex(Problem, "case_mismatch"):
                casefile.unpack(raw)

    def test_the_command_line_reads_an_answer_too_large_for_an_argument(self):
        found, case = self.case()
        many = site(self, plant(*range(90)))
        request = dict(manifest_sha256=case, answer=ask(many))
        raw = canonical(request)
        self.assertGreater(len(raw), 128 << 10)
        (found.root / "request.json").write_bytes(raw)
        command = [
            sys.executable,
            "-B",
            "-m",
            "tools.desktop.workspace",
            *("--workspace", str(found.root / "workspace")),
            *("--capture-root", str(found.sources), "--bin-dir", str(binary().parent)),
            "case-revise",
        ]
        # The answer belongs to another workspace, so reading it ends in its refusal.
        for argument, data in (("-", raw), (f"@{found.root / 'request.json'}", None)):
            done = subprocess.run(
                [*command, argument], input=data, cwd=ROOT, capture_output=True, check=False
            )
            self.assertEqual(json.loads(done.stderr)["error"], "invalid_answer")


if __name__ == "__main__":
    unittest.main()
