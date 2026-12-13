"""Exercise the shared qualification boundary without optional drivers or services."""

import os
import unittest
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts import qualify_shared
from scripts.local_services import IMAGES
from scripts.price_shared import shared_cost
from tools.desktop.investigation.common import Problem, read
from tools.desktop.shared.profile import ROOT


class SharedQualification(unittest.TestCase):
    @patch("scripts.qualify_shared.check_bundle", return_value={"images": IMAGES})
    @patch("scripts.qualify_shared.client")
    def test_missing_remote_bindings_fail_before_sdk_initialization(self, client, _bundle):
        args = SimpleNamespace(
            profile=ROOT / "shared.toml", disposable_deployment=True, restart=False
        )
        for name in ("PCAP_POSTGRES_DSN", "PCAP_S3_BUCKET"):
            with patch.dict(os.environ, {name: "only_one_binding"}, clear=True):
                with self.assertRaisesRegex(Problem, "binding_required"):
                    qualify_shared.run(None, args, {})
        args.restart = True
        with self.assertRaisesRegex(Problem, "unsupported"):
            qualify_shared.run(None, args, {})
        client.assert_not_called()

    @patch("scripts.qualify_shared.migrate")
    def test_versioning_checked_before_migration(self, migrate):
        with patch(
            "scripts.qualify_shared.VersionedS3",
            side_effect=Problem("unsupported_versioning", "bucket", "enable_versioning"),
        ):
            with self.assertRaisesRegex(Problem, "unsupported_versioning"):
                qualify_shared.rehearse(None, None, {}, "dsn", (None, "bucket"), None)
        migrate.assert_not_called()

    @patch("scripts.qualify_shared.run_bounded")
    def test_partial_or_failed_dumps_are_refused(self, run):
        for code, reason, data in (
            (0, "output_limit", b"PGDMP"),
            (1, None, b"PGDMP"),
            (0, None, b""),
        ):
            run.return_value = SimpleNamespace(returncode=code, reason=reason, stdout=data)
            with self.assertRaisesRegex(Problem, "backup_failed"):
                qualify_shared.dump_database(SimpleNamespace(container="fixture"))


class SharedCost(unittest.TestCase):
    def setUp(self):
        self.card = read(Path(__file__).resolve().parents[2] / "scripts/example_rates.json")
        self.receipt = dict(
            schema="pcap-evidence.shared-trial.v1",
            step="complete",
            restart=True,
            checked=["replacement", "restore"],
            s3=dict(
                requests=7,
                get_object=3,
                put_object=2,
                head_object=1,
                get_bucket_versioning=1,
                read_bytes=9,
            ),
            replacement=dict(
                s3=dict(requests=3, get_object=2, get_bucket_versioning=1, read_bytes=7)
            ),
            restore=dict(s3=dict(requests=2, get_object=1, get_bucket_versioning=1, read_bytes=3)),
        )

    def price(self):
        return shared_cost(self.receipt, self.card, "2026-01-01")

    def test_one_allowance_includes_both_recoveries(self):
        self.card["rates"]["get"]["included"] = 2
        result = self.price()
        self.assertEqual(result["known_request_subtotal"], Decimal("0.000004"))
        self.assertEqual(result["s3"]["requests"], 12)
        self.assertEqual(result["s3"]["read_bytes"], 19)
        self.assertIn("put_object", result["missing"])
        self.assertIn("transfer", result["missing"])
        self.assertIsNone(result["total"])

    def test_single_stage_with_operator_rates_retains_unmeasured_costs(self):
        self.receipt.update(restart=False, checked=[])
        del self.receipt["replacement"], self.receipt["restore"]
        for rate in ("put", "head", "versioning"):
            self.card["rates"][rate] = dict(self.card["rates"]["get"], price="1.50")
        result = self.price()
        self.assertEqual(result["known_request_subtotal"], Decimal("6.000003"))
        self.assertNotIn("put_object", result["missing"])
        self.assertIn("database", result["missing"])
        self.assertIsNone(result["total"])

    def test_failed_or_inconsistent_trial_cannot_be_priced(self):
        for change in (
            dict(step="backup"),
            dict(restart=False),
            dict(error="backup_failed"),
            dict(checked=["replacement"]),
        ):
            with patch.dict(self.receipt, change), self.assertRaises(ValueError):
                self.price()
        for count in (-1, True, 10):
            self.receipt["restore"]["s3"]["get_object"] = count
            with self.assertRaises(ValueError):
                self.price()
