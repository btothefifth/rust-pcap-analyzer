"""An embedding opts in by name and gets checked, unsaved drafts."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from tools.desktop.investigation.common import Problem, canonical, read
from tools.desktop.investigation.question import Fake
from tools.desktop.investigation.question_provider import ProviderUnavailable, QuestionProvider
from tools.desktop.workspace import Workspace
from tools.schemas import Validator
from tools.tests.native import binary
from tools.tests.test_question import FIXTURES, NAME, SCHEMA, project, workspace


class ProviderBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        ws, cls.request = workspace(cls.root, NAME)
        project(ws, cls.request)
        cls.expected = ws.call("question", cls.request)
        cls.custom = dict(cls.request, provider="example")

    def host(self, plan=Fake.plan, complete=Fake.complete):
        provider = QuestionProvider("example", plan, complete)
        return Workspace(self.root, FIXTURES, binary().parent, question_provider=provider)

    def test_registered_provider_cannot_be_implicitly_selected_or_persist_as_fake(self):
        plan = Mock(wraps=Fake.plan)
        complete = Mock(wraps=Fake.complete)
        ws = self.host(plan, complete)
        for name, reason in (("none", "provider_disabled"), ("other", "provider_not_enabled")):
            with self.assertRaisesRegex(Problem, reason):
                ws.call("question", dict(self.request, provider=name))
        stock = Workspace(self.root, FIXTURES, binary().parent)
        with self.assertRaisesRegex(Problem, "provider_not_enabled"):
            stock.call("question", self.custom)
        self.assertEqual(ws.call("question", self.request), self.expected)
        plan.assert_not_called()
        preview = ws.call("question-preview", self.custom)
        complete.assert_not_called()
        prompt = json.loads(plan.call_args.args[0])
        self.assertEqual(
            prompt,
            dict(
                question=self.request["question"],
                snapshot=self.request["snapshot"],
                shutdown_ns=self.request["shutdown_ns"],
                unit_id=1,
                rows=200,
            ),
        )
        result = ws.call("question", self.custom)
        context = preview["context"].encode()
        complete.assert_called_once_with(context)
        self.assertEqual(result["context_sha256"], hashlib.sha256(context).hexdigest())
        self.assertTrue(result["claims"])
        self.assertEqual(result["claims"], self.expected["claims"])
        self.assertEqual(result["provider"], "example")
        self.assertNotIn("schema", result)
        self.assertTrue(Validator(read(SCHEMA)).errors(result))

    def test_adapter_failure_budget_and_unchecked_text_publish_no_claims(self):
        for host, limits, reason in (
            (
                self.host(plan=Mock(side_effect=ProviderUnavailable("private detail"))),
                {},
                "provider_unavailable",
            ),
            (
                self.host(complete=Mock(side_effect=ProviderUnavailable("private detail"))),
                {},
                "provider_unavailable",
            ),
            (
                self.host(complete=lambda _: b'{"claims":[{"text":"private detail"}]}'),
                {},
                "invalid_model_output",
            ),
            (self.host(plan=lambda _: "private detail"), {}, "invalid_model_output"),
            (self.host(), {"context_bytes": 1}, "context_bytes"),
            (self.host(), {"output_bytes": 1}, "output_bytes"),
        ):
            result = host.call("question", dict(self.custom, limits=limits))
            self.assertTrue(result["partial"])
            self.assertIn(reason, result["reasons"])
            self.assertEqual(result["claims"], [])
            self.assertNotIn(b"private detail", canonical(result))

    def test_cancellation_at_either_callback(self):
        def cancel(raw):
            self.assertEqual(ws.call("cancel", {}), {"requested": True})
            return b"invalid"

        for phase in ("plan", "complete"):
            ws = self.host(**{phase: cancel})
            with self.assertRaisesRegex(Problem, "import_cancelled"):
                ws.call("question", self.custom)

    def test_invalid_registration(self):
        for name in ("none", "fake", "a/b", "", "x" * 65):
            with self.assertRaises(ValueError):
                QuestionProvider(name, Fake.plan, Fake.complete)
        with self.assertRaises(TypeError):
            QuestionProvider("example", Fake.plan, None)
