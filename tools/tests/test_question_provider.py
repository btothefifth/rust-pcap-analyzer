"""A host's own provider gets bytes, uses four read-only tools and is checked on every claim."""

import json
import unittest
from unittest.mock import Mock, patch

from tools.desktop.investigation import question, question_claims
from tools.desktop.investigation.common import Problem, canonical, read
from tools.desktop.investigation.question import Builtin
from tools.desktop.investigation.question_provider import ProviderUnavailable, QuestionProvider
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests.native import binary
from tools.tests.test_question import CUTOFF, OTHER, QUESTION, SCHEMA, asking, plant, site


class Providers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = site(cls, plant(1, 2))
        cls.request = asking(cls.site, provider="example")

    @classmethod
    def addCleanup(cls, *args):
        cls.addClassCleanup(*args)

    def host(self, plan=Builtin.plan, complete=Builtin.complete):
        provider = QuestionProvider("example", plan, complete)
        root = self.site.root
        return Workspace(
            root / "workspace", root / "captures", binary().parent, question_provider=provider
        )

    def ask(self, host, **request):
        """Preview, then ask with the approved digest."""
        request = dict(self.request, **request)
        approved = host.call("question-preview", request)["context_sha256"]
        return host.call("question", dict(request, approved_sha256=approved or OTHER))

    def test_a_provider_runs_only_when_its_host_registers_it_and_the_request_names_it(self):
        plan, complete = Mock(wraps=Builtin.plan), Mock(wraps=Builtin.complete)
        host = self.host(plan, complete)
        for name, reason in (("none", "provider_disabled"), ("other", "provider_not_enabled")):
            with self.assertRaisesRegex(Problem, reason):
                host.call("question", dict(self.request, provider=name))
        with self.assertRaisesRegex(Problem, "provider_not_enabled"):
            self.site.call("question", self.request)
        builtin = host.call("question", asking(self.site))
        plan.assert_not_called()
        preview = host.call("question-preview", self.request)
        complete.assert_not_called()
        self.assertEqual(
            json.loads(plan.call_args.args[0]),
            dict(
                question=QUESTION.format("pump"),
                snapshot=self.site.pin,
                shutdown_ns=CUTOFF,
                unit_id=None,
                rows=200,
            ),
        )
        result = host.call(
            "question", dict(self.request, approved_sha256=preview["context_sha256"])
        )
        complete.assert_called_once_with(preview["context"].encode())
        self.assertEqual(result["claims"], builtin["claims"])
        self.assertNotIn("schema", result)
        self.assertTrue(Validator(read(SCHEMA)).errors(result))

    def test_a_provider_gets_only_the_context_the_analyst_approved(self):
        complete = Mock(wraps=Builtin.complete)
        host = self.host(complete=complete)
        for approval, reason in (
            ({}, "preview_not_approved"),
            (dict(approved_sha256=OTHER), "context_changed"),
        ):
            result = host.call("question", dict(self.request, **approval))
            self.assertEqual((result["reasons"], result["claims"]), ([reason], []))
        complete.assert_not_called()
        stale = host.call("question", dict(asking(self.site), approved_sha256=OTHER))
        self.assertEqual((stale["reasons"], stale["claims"]), (["context_changed"], []))

    def test_evidence_a_provider_leaves_out_or_misstates_is_listed(self):
        def second_write_only(context):
            claims = json.loads(Builtin.complete(context))["claims"]
            claims[0]["asserted"]["values"] = [77]
            return canonical(dict(claims=claims[:2]))

        result = self.ask(self.host(complete=second_write_only))
        wrong, right = result["claims"]
        self.assertEqual(wrong["label"], "contradicted (stored_bundle)")
        self.assertNotIn("77", wrong["text"])
        self.assertIn("write 1 to holding register 100", wrong["text"])
        self.assertEqual(right["label"], "verified (stored_bundle)")
        (omitted,) = result["omitted"]
        self.assertEqual(omitted["row"], result["evidence"][0]["row"])
        self.assertIn("write 1 to holding register 100", omitted["text"])
        self.assertEqual(result["reasons"], ["evidence_not_reported"])
        self.assertTrue(result["partial"])

    def test_no_claim_is_verified_without_matching_evidence_it_cites(self):
        answer = self.site.call("question", asking(self.site))
        first, _, count = json.loads(Builtin.complete(canonical(answer)))["claims"]
        row, result = first["citation"], count["citation"]
        cases = [
            (dict(kind="prose", citation=row, text="The pump stopped."), "citation-resolved only"),
            (dict(kind="prose", text="The pump stopped."), "uncited"),
            (dict(kind="write", asserted=first["asserted"]), "uncited"),
            (dict(first, citation=dict(row, row=OTHER)), "unresolvable"),
            (dict(first, citation=dict(row, snapshot=OTHER)), "out_of_scope"),
            (dict(first, citation=dict(row, row="short")), "malformed"),
            (dict(first, citation=dict(row, extra=OTHER)), "malformed"),
            (dict(first, citation=result), "unresolvable"),
            (dict(count, citation=row), "unresolvable"),
            (dict(count, citation=dict(result, result_sha256=OTHER)), "unresolvable"),
            (dict(count, asserted=3), "contradicted (search_result)"),
            (dict(first, asserted=None), "contradicted (stored_bundle)"),
        ]
        claims, omitted = question_claims.check(answer, dict(claims=[c for c, _ in cases]))
        self.assertEqual([c["label"] for c in claims], [label for _, label in cases])
        self.assertNotIn("verified", {c["outcome"] for c in claims})
        self.assertEqual(len(omitted), 2)
        for bad in (dict(first, text="x"), dict(kind="prose", text="a\u202eb"), dict(kind="x"), 1):
            with self.assertRaisesRegex(Problem, "invalid_model_output"):
                question_claims.check(answer, dict(claims=[bad]))

    def test_faults_are_named_without_the_providers_own_words(self):
        def fails(error):
            return Mock(side_effect=error("private detail"))

        for callback, reason in (
            (fails(ProviderUnavailable), "provider_unavailable"),
            (fails(ConnectionRefusedError), "provider_unavailable"),
            (fails(TimeoutError), "provider_timeout"),
            (fails(RuntimeError), "provider_failed"),
            (lambda _: "private detail", "invalid_model_output"),
            (lambda _: b"private detail", "invalid_model_output"),
            (lambda _: b'{"claims":[{"kind":"private detail"}]}', "invalid_model_output"),
            (lambda _: b'{"claims":[{"kind":"prose","text":"\\ud800"}]}', "invalid_model_output"),
            (lambda _: b" " * (2 << 20), "output_bytes"),
        ):
            for phase in ("plan", "complete"):
                with self.subTest(reason=reason, phase=phase):
                    result = self.ask(self.host(**{phase: callback}))
                    self.assertEqual((result["reasons"], result["claims"]), ([reason], []))
                    self.assertTrue(result["partial"])
                    self.assertNotIn(b"private detail", canonical(result))

    def test_a_plan_reaches_only_the_pinned_question(self):
        pin = self.site.pin
        resolve, query, evidence, notes = json.loads(
            Builtin.plan(canonical(dict(self.request, rows=200)))
        )
        window = query["arguments"]

        def call(tool, **arguments):
            return dict(tool=tool, arguments=dict(arguments, snapshot=pin))

        for bad, reason in (
            (call("write-secret"), "unknown_tool"),
            (call("get_evidence", path="open-secret"), "unknown_argument"),
            (call("resolve_device"), "invalid_argument"),
            (call("get_evidence"), "invalid_tool_order"),
            (dict(evidence, arguments=dict(snapshot=OTHER)), "argument_out_of_scope"),
            (dict(query, arguments=dict(window, before_ns="9" * 20)), "argument_out_of_scope"),
            (dict(query, arguments=dict(window, operation="read")), "argument_out_of_scope"),
            (dict(query, arguments=dict(window, rows="200")), "invalid_argument"),
        ):
            with self.subTest(reason=reason, bad=bad):
                host = self.host(
                    plan=lambda _, bad=bad: canonical([resolve, bad, query, evidence, notes])
                )
                result = self.ask(host)
                self.assertEqual((result["reasons"], len(result["claims"])), ([reason], 3))
                self.assertNotIn(b"secret", canonical(result))
        for calls, reason in (
            ([resolve, dict(query, arguments=dict(window, rows=201))], "rows"),
            ([resolve, query, evidence], "incomplete_tool_plan"),
            ([resolve, query, notes, notes, notes], "incomplete_tool_plan"),
        ):
            result = self.ask(self.host(plan=lambda _, calls=calls: canonical(calls)))
            self.assertEqual((result["reasons"][-1], result["claims"]), (reason, []))
        with patch.object(
            question.semantic_search, "search", wraps=question.semantic_search.search
        ) as run:
            self.site.call("question", asking(self.site))
        self.assertTrue(run.call_args.kwargs["read_only"])

    def test_cancelling_during_either_callback_returns_no_answer(self):
        def cancel(raw):
            self.assertEqual(host.call("cancel", {}), {"requested": True})
            return b"invalid"

        for phase in ("plan", "complete"):
            host = self.host(**{phase: cancel})
            with self.assertRaisesRegex(Problem, "import_cancelled"):
                self.ask(host)

    def test_reserved_and_malformed_providers_cannot_be_registered(self):
        for name in ("none", "builtin", "a/b", "", "x" * 65):
            with self.assertRaises(ValueError):
                QuestionProvider(name, Builtin.plan, Builtin.complete)
        with self.assertRaises(TypeError):
            QuestionProvider("example", Builtin.plan, None)


if __name__ == "__main__":
    unittest.main()
