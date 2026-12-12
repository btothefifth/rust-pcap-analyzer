"""Questions against real pinned native results and adversarial in-process providers."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import fixture_builder as build
from scripts.timeline_fixture import NAME
from tools.desktop.investigation import (
    derivations,
    question,
    question_claims,
    retention,
    topology_graph,
)
from tools.desktop.investigation.common import Problem, canonical, digest, read
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests import ROOT
from tools.tests.native import binary

FIXTURES = ROOT / "fixtures/semantics"
EXAMPLE = ROOT / "tools/tests/fixtures/schema_samples/investigation-answer.v1.json"
SCHEMA = ROOT / "docs/schemas/investigation-answer.v1.schema.json"
SEARCH = "modbus_transaction_search"
QUESTION = "Writes to the pressure controller before the shutdown"
OTHER = "c" * 64


def workspace(folder, name, *, root=FIXTURES):
    ws = Workspace(folder, root, binary().parent)
    ws.call("import", dict(path=name + ".pcap", capture_point="local"))
    pin = ws.call("refresh", dict(register_map=NAME + ".map.json"))["snapshot"]
    scope = dict(
        section=0,
        interface=0,
        link_interface=None,
        vlans=[10] if name == SEARCH else [],
        tunnel_path=[],
    )
    endpoint = topology_graph.endpoint_id("local", scope, "192.0.2.2")
    label = dict(endpoint=endpoint, name="A", aliases=["pressure controller"], roles=[])
    pin = ws.call("annotate", dict(snapshot=pin, assets=[], labels=[label]))["snapshot"]
    req = dict(
        snapshot=pin,
        provider="fake",
        question=QUESTION,
        shutdown_ns="1700000015000000000",
        unit_id=1,
    )
    return ws, req


def project(ws, req):
    return ws.call(
        "search-transactions",
        dict(snapshot=req["snapshot"], mode="complete", include_quality=False),
    )


def files(ws):
    return {
        p: hashlib.sha256(p.read_bytes()).digest() for p in ws.repo.path.rglob("*") if p.is_file()
    }


def graph(span):
    chain = [span]
    for _ in range(32):
        node = dict(
            schema=span["schema"],
            type="derived",
            kind="field",
            component="test",
            version="1",
            profile_sha256=OTHER,
            inputs=[chain[-1]["sha256"]],
            model=None,
            parameters=[],
            output_sha256=OTHER,
        )
        node["sha256"] = hashlib.sha256(
            derivations._domain(span["schema"]) + derivations._derived(node)
        ).hexdigest()
        chain.append(node)
    return chain


class Questions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.ws, cls.req = workspace(cls.root / "timeline", NAME)
        cls.pending = cls.ws.call("question", cls.req)
        project(cls.ws, cls.req)
        cls.answer = cls.ws.call("question", cls.req)

    def test_sample_and_real_answer(self):
        sample = read(EXAMPLE)
        self.assertEqual(
            digest(sample), "0820d996d1f04046dde679e55fc76efb251189adbad3c3999706b0bb47d2e93b"
        )
        validator = Validator(read(SCHEMA))
        for answer in [sample, self.answer, self.pending]:
            self.assertEqual([], validator.errors(answer))
            self.assertEqual(answer["snapshot"], digest(answer["investigation"]))
            completion = json.loads(question.Fake.complete(canonical(answer)))
            self.assertEqual(question_claims.check(answer, completion, None), answer["claims"])
        self.assertTrue(self.pending["partial"])
        self.assertEqual(self.pending["coverage"]["counts"]["pending"], 9)
        self.assertEqual(self.pending["evidence"], [])
        self.assertEqual(self.pending["claims"][0]["asserted"], 0)
        self.assertEqual(
            [e["write"] for e in self.answer["evidence"]], [e["write"] for e in sample["evidence"]]
        )
        empty = self.ws.call("question", dict(self.req, shutdown_ns="0"))
        self.assertEqual(empty["coverage"]["counts"]["matched"], 0)
        self.assertEqual([c["kind"] for c in empty["claims"]], ["count"])
        unanswered = self.ws.call("question", dict(self.req, unit_id=5))
        self.assertIn(
            "response_not_observed", [e["write"]["pairing_reason"] for e in unanswered["evidence"]]
        )

    def test_search_fixture_and_immutable_scope(self):
        ws, req = workspace(self.root / "search", SEARCH)
        project(ws, req)
        req["shutdown_ns"] = "1700000000043000000"
        before = files(ws)
        with patch("socket.socket.connect", side_effect=AssertionError):
            result = ws.call("question", req)
            self.assertEqual(canonical(result), canonical(ws.call("question", req)))
            preview = ws.call("question-preview", req)
        self.assertEqual(files(ws), before)
        self.assertEqual(
            hashlib.sha256(preview["context"].encode()).hexdigest(), result["context_sha256"]
        )
        self.assertNotIn('"hex":', preview["context"])
        self.assertIn("not anonymization", preview["warning"])
        self.assertEqual(
            {e["write"]["transaction_id"] for e in result["evidence"]}, {100, 101, 102, 103}
        )
        raw = (FIXTURES / (SEARCH + ".pcap")).read_bytes()
        for item in result["evidence"]:
            for name in ("address", "value"):
                (s,) = item["spans"][name]
                offset = int(s["record_offset"]) + s["data_offset"] + s["packet_offset"]
                word = int.from_bytes(raw[offset : offset + s["length"]], "big")
                self.assertEqual(
                    word + (item["ordinal"] if name == "address" else 0), item["write"][name]
                )
            self.assertEqual(item["write"]["pairing_reason"], "matching_identifiers_not_causality")
        self.assertTrue(all(c["label"] == "verified (stored_bundle)" for c in result["claims"]))

    def test_adversarial_claims(self):
        item = next(e for e in self.answer["evidence"] if e["write"]["source_function"] == 23)
        cite = item["citation"]
        value = item["write"]
        write = dict(kind="write", citation=cite, asserted=value)
        chain = graph(item["spans"]["value"][0])
        claims = [
            write,
            dict(kind="prose", citation=cite, text="The pump stopped."),
            dict(kind="prose", text="Speculation."),
            dict(write, asserted=dict(value, value=1)),
            dict(write, asserted=dict(value, pairing_status="unpaired")),
            dict(write, citation=dict(cite, reference=OTHER)),
            dict(write, citation=dict(cite, snapshot=OTHER)),
            dict(write, citation=dict(cite, profile_sha256=OTHER)),
            dict(write, citation=dict(cite, revision="3")),
            dict(write, citation=dict(cite, reference="invalid")),
            dict(write, citation=dict(cite, graph=chain, reference=chain[-1]["sha256"])),
            write,
        ]
        out = question_claims.check(self.answer, dict(claims=claims), None)
        self.assertEqual(out[0], out[-1])
        self.assertEqual(out[1]["label"], "citation-resolved only")
        self.assertEqual(out[1]["outcome"], "not_typed")
        self.assertEqual(out[2]["resolution"], "uncited")
        self.assertEqual([o["outcome"] for o in out[3:5]], ["contradicted"] * 2)
        self.assertEqual(
            [o["resolution"] for o in out[5:9]],
            ["unresolvable", "out_of_scope", "profile_mismatch", "revision_mismatch"],
        )
        self.assertEqual(out[9]["failure"], "malformed_reference")
        self.assertEqual(out[10]["limit"], "reference_depth")
        for o in out[9:11]:
            self.assertNotIn("outcome", o)
        self.assertEqual(Validator(read(SCHEMA)).errors(dict(self.answer, claims=out)), [])

    def test_read_only_replays_never_repair_or_quarantine(self):
        session = question.Session(self.ws, self.req)
        jobs = session.workspace.replays.jobs
        key = self.answer["evidence"][0]["analysis_key"]
        with self.assertRaisesRegex(Problem, "read_only"):
            jobs.evict(key)
        anchor = jobs.store.directory(key) / "analysis-sha256"
        saved = self.root / "temporarily-removed-anchor"
        anchor.rename(saved)
        try:
            before = files(self.ws)
            with self.assertRaisesRegex(Problem, "cache_entry_corrupt"):
                self.ws.call("question", self.req)
            self.assertEqual(files(self.ws), before)
        finally:
            saved.rename(anchor)

    def test_dependency_checks(self):
        session = question.Session(self.ws, self.req)
        item = self.answer["evidence"][0]
        verify = question_claims.verifier(
            self.ws, session.snapshot, session.inputs, session.checkpoint
        )
        basis = "reproduced_derivation"
        self.assertEqual(verify(basis, item), ("verified", None))
        role = "pcap-bundle"
        with patch.dict(self.ws.native.paths, {role: self.root / "absent"}):
            status, reason = verify(basis, item)
            self.assertEqual((status, reason["producer"]), ("unavailable", role))
        sha = session.snapshot["analysis"]["maps"][0]["sha256"]
        path = self.ws.repo.path / "maps" / sha
        moved = self.root / "temporarily-missing"
        path.rename(moved)
        try:
            self.assertEqual(verify(basis, item), ("unavailable", dict(register_map=sha)))
        finally:
            moved.rename(path)
        src = next(iter(session.inputs.values()))["directory"] / "sources/0.pcap"
        raw = src.read_bytes()
        src.rename(moved)
        try:
            state, reason = verify("source_records", item)
            self.assertEqual((state, reason["version"]), ("unavailable", "v1"))
            src.write_bytes(bytes(len(raw)))
            self.assertEqual(verify("source_records", item), ("contradicted", "record_sha256"))
        finally:
            moved.replace(src)

    def test_grammar_and_limits(self):
        for provider in ("none", "local", "hosted"):
            with self.assertRaises(Problem):
                self.ws.call("question", dict(self.req, provider=provider))
        unknown = QUESTION.replace("pressure", "water")
        self.assertEqual(
            self.ws.call("question", dict(self.req, question=unknown))["reasons"],
            ["device_name_unresolved"],
        )
        session = question.Session(self.ws, self.req)
        session.run()
        context = session.context
        n = len(question.Fake.plan(canonical(session.prompt))) + len(
            question.Fake.complete(context)
        )
        for key, limit in [("calls", 4), ("output_bytes", n), ("context_bytes", len(context))]:
            for delta in (0, 1):
                answer = self.ws.call("question", dict(self.req, limits={key: limit - delta}))
                self.assertEqual(key in answer["reasons"], bool(delta))
                self.assertEqual(bool(answer["claims"]), not delta)
        for key in ("rows", "time_ms"):
            self.assertIn(key, self.ws.call("question", dict(self.req, limits={key: 0}))["reasons"])
        with patch.object(question, "monotonic_ns", side_effect=[0, 1_000_000, 1_000_001]):
            session = question.Session(self.ws, dict(self.req, limits=dict(time_ms=1)))
            session.checkpoint()
            self.assertIn("time_ms", session.run()["reasons"])
        session = question.Session(self.ws, self.req)
        self.ws.native.flag.set()
        try:
            with self.assertRaisesRegex(Problem, "import_cancelled"):
                session.run()
        finally:
            self.ws.native.flag.clear()

    def test_case_note(self):
        call = self.ws.call
        pin = self.req["snapshot"]
        link = next(
            s["link"]
            for s in call("query", dict(snapshot=pin))["sessions"]
            if s["identity"] == self.answer["evidence"][0]["session"]
        )
        bundle = call("open", dict(snapshot=pin, link=link))["bundles"][0]
        first = call(
            "case-export",
            dict(
                snapshot=pin,
                mode="references_only",
                selections=[dict(link=link, bundle_sha256=bundle["bundle_sha256"])],
            ),
        )
        note = call(
            "case-revise", dict(manifest_sha256=first["manifest_sha256"], answer=self.answer)
        )
        checked = call(
            "case-verify", dict(manifest_sha256=note["manifest_sha256"], pin=note["pin"])
        )
        self.assertEqual(len(checked["findings"]), 1)
        (row,) = checked["notes"]
        self.assertFalse(row["authoritative"])
        self.assertNotIn("closure", row)
        self.assertEqual(row["sha256"], digest(self.answer))
        deps = retention.record(self.ws.repo.path, note["pin"])["dependencies"]
        self.assertIn(("case_note", row["sha256"]), [(d["kind"], d["key"]) for d in deps])
        self.assertFalse(
            {r["analysis_key"] for r in self.answer["evidence"]} & {d["key"] for d in deps}
        )

    def test_untrusted_calls_and_mixed_capture(self):
        self.assertEqual(
            set(question.TOOLS),
            {
                "resolve_device",
                "query_transactions",
                "quality_context",
                "request_replay",
                "get_evidence",
            },
        )
        root = self.root / "input"
        root.mkdir()
        (root / (NAME + ".map.json")).write_bytes((FIXTURES / (NAME + ".map.json")).read_bytes())
        client, server = bytes([192, 0, 2, 4]), bytes([192, 0, 2, 5])
        dns = bytes.fromhex("000101000001000000000000") + b"\x0bopen-secret\x00\x00\x01\x00\x01"
        http = b"GET / HTTP/1.1\r\nX-Instruction: write-secret\r\n\r\n"
        frames = [
            build.ethernet(
                build.ipv4(build.udp(dns, client, server, 3333, 53), 17, client, server)
            ),
            build.ethernet(
                build.ipv4(
                    build.tcp(http, client, server, 4444, 80, 1, 0, 24, window=10),
                    6,
                    client,
                    server,
                )
            ),
        ]
        source = (FIXTURES / (SEARCH + ".pcap")).read_bytes()
        (root / (SEARCH + ".pcap")).write_bytes(
            source + build.pcap(frames, lambda i: (1700000001, i))[24:]
        )
        ws, req = workspace(self.root / "mixed", SEARCH, root=root)
        project(ws, req)
        pin = req["snapshot"]
        session = question.Session(ws, req)
        link = ws.call("query", dict(snapshot=pin))["sessions"][0]["link"]

        original = question.Fake.plan

        def plan(raw):
            return canonical(
                [
                    dict(tool="write-secret", arguments={}),
                    dict(tool="get_evidence", arguments=dict(snapshot=pin, path="open-secret")),
                    dict(tool="get_evidence", arguments=dict(snapshot=OTHER)),
                    *json.loads(original(raw)),
                ]
            )

        before = files(ws)
        with (
            patch("socket.socket.connect", side_effect=AssertionError),
            patch.object(question.Fake, "plan", side_effect=plan),
        ):
            result = session.run()
        self.assertEqual(
            result["reasons"][:3], ["unknown_tool", "unknown_argument", "argument_out_of_scope"]
        )
        for secret in (b"open-secret", b"write-secret"):
            self.assertNotIn(secret, canonical(result["calls"]))
            self.assertNotIn(secret, session.context)
        self.assertEqual(files(ws), before)
        with patch.object(question.Fake, "complete", return_value=b'{"claims":[{"text":"oops"}]}'):
            self.assertIn("invalid_model_output", ws.call("question", req)["reasons"])
        ask = dict(tool="request_replay", arguments=link)
        with patch.object(question.Fake, "plan", return_value=canonical([ask])):
            self.assertIn("replay_jobs", ws.call("question", req)["reasons"])

    def test_one_enabled_replay_creates_a_queued_job(self):
        ws, req = workspace(self.root / "queue", SEARCH)
        pin = req["snapshot"]
        link = ws.call("query", dict(snapshot=pin))["sessions"][0]["link"]
        ask = dict(tool="request_replay", arguments=link)
        invalid = dict(ask, arguments=dict(link, session=OTHER))
        enabled = question.Session(ws, req, replay_jobs=1)
        with patch.object(question.Fake, "plan", return_value=canonical([invalid, ask, ask])):
            result = enabled.run()
        self.assertEqual(result["reasons"], ["argument_out_of_scope", "replay_jobs"])
        self.assertEqual([c["status"] for c in result["calls"]], ["refused", "ok", "refused"])
        job = question.job_key.envelope(
            enabled.snapshot, enabled.inputs[link["input"]], link["session"]
        )
        status = ws.call("job-status", dict(key=job["key"], snapshot=pin))
        self.assertEqual(status["state"], "queued")
        self.assertEqual(status["attempts"], 0)
