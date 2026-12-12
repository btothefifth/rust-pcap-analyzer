"""Exercise evidence retention independently of the case writer and the search cache."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.desktop.investigation import retention
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.schemas import Validator

SNAPSHOT = digest("snapshot")
CASE = digest("case")
OBJECT = ("object_version", digest({"store": "local", "key": "response", "version": "1"}))
RESULT = ("replay_result", digest("replay key"))
RECEIPT = ("receipt", digest("receipt key"))
SCHEMAS = Path(__file__).resolve().parents[2] / "docs/schemas"
SAMPLES = Path(__file__).resolve().parent / "fixtures/schema_samples"


def dependency(item):
    kind, key = item
    return dict(kind=kind, key=key, sha256=digest(item))


def examples(root):
    shared = [dependency(OBJECT), dependency(RECEIPT)]
    case = retention.pin(root, SNAPSHOT, [*shared, dependency(RESULT)], case_revision=CASE)
    snapshot = retention.pin(root, SNAPSHOT, shared)
    return {
        "retention-pin-case": retention.record(root, case),
        "retention-pin-snapshot": retention.record(root, snapshot),
        "retention-release": retention.release(root, case),
    }


class RetentionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_canonical_examples_and_schema(self):
        docs = examples(self.root)
        for name, doc in docs.items():
            sample = SAMPLES / f"{name}.v1.json"
            self.assertEqual(sample.read_bytes(), canonical(doc) + b"\n")
            schema = SCHEMAS / (doc["schema"].split(".")[1] + ".v1.schema.json")
            definition = json.loads(schema.read_bytes())
            self.assertEqual(definition["$id"], "urn:" + doc["schema"])
            self.assertEqual(
                set(definition["$defs"]["dependency"]["properties"]["kind"]["enum"]),
                retention.KINDS,
            )
            validator = Validator(definition)
            self.assertEqual(validator.errors(doc), [])
            self.assertTrue(
                validator.errors(dict(doc, dependencies=[dependency(("topology", "a"))]))
            )
            self.assertTrue(validator.errors(dict(doc, unexpected=True)))
        release = docs["retention-release"]
        self.assertEqual(release["pin_sha256"], digest(docs["retention-pin-case"]))
        self.assertEqual(release["previous_sha256"], digest(docs["retention-pin-snapshot"]))
        self.assertEqual(release["outcome"], "released_by_policy")
        self.assertEqual([row["kind"] for row in release["unpinned"]], ["case_revision", RESULT[0]])

    def test_one_pass_guard_for_versions_results_and_derived_dependencies(self):
        items = [
            OBJECT,
            RECEIPT,
            RESULT,
            ("revision", "old"),
            ("annotation_revision", "1"),
            ("correlation_result", "superseded"),
            ("clock_model", "sensor-A"),
            ("clock_model", "sensor-B"),
            ("correlation_profile", "clocks"),
            ("anomaly_run", "frozen"),
            ("rule_set", "baseline"),
        ]
        paths = {item: self.root / digest(item) for item in items}
        for item, path in paths.items():
            path.write_bytes(canonical(item))
        deps = [dependency(item) for item in items]
        token = retention.pin(self.root, SNAPSHOT, deps, case_revision=CASE)
        case = {"kind": "case_revision", "sha256": CASE}
        unpinned = ("revision", "other")
        with patch.object(retention, "_events", wraps=retention._events) as read:
            decisions = retention.decisions(self.root, [*items, OBJECT, unpinned])
            read.assert_called_once()
        self.assertEqual(decisions.pop(unpinned), dict(outcome="unprotected", holders=[]))
        for item in items:
            if decisions[item]["outcome"] == "unprotected":
                paths[item].unlink()
            self.assertEqual(hashlib.sha256(paths[item].read_bytes()).hexdigest(), digest(item))
            self.assertEqual(
                decisions[item], dict(outcome="retained_pinned_by_case", holders=[case])
            )
        with self.assertRaisesRegex(Problem, "pinned_by_case") as caught:
            retention.guard(self.root, *OBJECT)
        self.assertEqual(caught.exception.details["holders"], [case])
        self.assertEqual(caught.exception.details["key"], OBJECT[1])
        checks = self.root / "retention/checks"
        self.assertEqual(len(list(checks.iterdir())), len(items))
        for item in items:
            audit = dict(kind=item[0], key=item[1], tail=token, **decisions[item])
            self.assertEqual((checks / digest(audit)).read_bytes(), canonical(audit))
        self.assertEqual(retention.guard(self.root, "case_revision", CASE)["holders"], [case])

    def test_user_snapshot_and_case_share_sources_until_last_release(self):
        deps = [dependency(OBJECT), dependency(RECEIPT)]
        snapshot = retention.pin(self.root, SNAPSHOT, deps)
        holder = dict(kind="snapshot", sha256=SNAPSHOT)
        for item in (OBJECT, RECEIPT):
            self.assertEqual(retention.decisions(self.root, [item])[item]["holders"], [holder])
        case = retention.pin(self.root, SNAPSHOT, deps, case_revision=CASE)
        self.assertEqual(
            retention.guard(self.root, *RECEIPT)["holders"],
            [dict(kind="case_revision", sha256=CASE), holder],
        )
        self.assertEqual(retention.release(self.root, snapshot)["unpinned"], [])
        with self.assertRaisesRegex(Problem, "pinned_by_case"):
            retention.guard(self.root, *OBJECT)
        release = retention.release(self.root, case)
        self.assertEqual(release["dependencies"], release["unpinned"])
        self.assertEqual(retention.guard(self.root, *OBJECT)["outcome"], "unprotected")

    def test_missing_and_mismatched_are_distinct_after_release(self):
        deps = [dependency(OBJECT), dependency(RESULT), dependency(RECEIPT)]
        token = retention.pin(self.root, SNAPSHOT, deps, case_revision=CASE)
        original = retention.record(self.root, token)
        values = {(d["kind"], d["key"]): d["sha256"] for d in original["dependencies"]}

        def impact():
            return retention.impact(self.root, token, lambda kind, key: values.get((kind, key)))

        self.assertEqual(impact(), dict(outcome="available", missing=[], mismatched=[]))
        retention.release(self.root, token)
        values[RECEIPT] = digest("different receipt")
        self.assertEqual(impact()["outcome"], "dependency_mismatch")
        del values[OBJECT], values[RESULT]
        self.assertEqual(
            impact(),
            dict(
                outcome="dependency_missing",
                missing=[dependency(OBJECT), dependency(RESULT)],
                mismatched=[dependency(RECEIPT)],
            ),
        )
        self.assertEqual(retention.record(self.root, token), original)

    def test_projection_cleanup_neither_reads_nor_writes_retention(self):
        for kind in retention.PROJECTIONS:
            with self.assertRaisesRegex(Problem, "invalid_dependency"):
                retention.pin(self.root, SNAPSHOT, [dependency((kind, "projection"))])
        self.assertEqual(list(self.root.iterdir()), [])
        token = retention.pin(self.root, SNAPSHOT, [dependency(OBJECT)])
        with patch.object(retention, "_events", side_effect=AssertionError):
            for kind in retention.PROJECTIONS:
                self.assertEqual(retention.guard(self.root, kind, "x")["outcome"], "unprotected")
        self.assertEqual([path.name for path in (self.root / "retention").iterdir()], [token])

    def test_stale_release_cannot_cancel_a_new_pin(self):
        deps = [dependency(OBJECT), dependency(RESULT)]
        first = retention.pin(self.root, SNAPSHOT, deps)
        retention.pin(self.root, SNAPSHOT, deps, case_revision=CASE)
        self.assertEqual(first, retention.pin(self.root, SNAPSHOT, deps[::-1] + deps))
        with self.assertRaisesRegex(Problem, "pin_mismatch"):
            retention.pin(self.root, SNAPSHOT, deps[:1])
        old_release = retention.release(self.root, first)
        second = retention.pin(self.root, SNAPSHOT, deps)
        self.assertNotEqual(first, second)
        self.assertEqual(retention.release(self.root, first), old_release)
        self.assertEqual(len(retention.guard(self.root, *RESULT)["holders"]), 2)

    def test_interrupted_first_pin_can_be_retried(self):
        deps = [dependency(OBJECT)]
        with patch.object(retention, "publish_state", side_effect=OSError):
            with self.assertRaises(OSError):
                retention.pin(self.root, SNAPSHOT, deps)
        self.assertEqual(retention.guard(self.root, *OBJECT)["outcome"], "unprotected")
        publish = retention.publish_state

        def interrupt_tail(head, pointer):
            if pointer["tail"] is not None:
                raise OSError("interrupted before commit")
            publish(head, pointer)

        with patch.object(retention, "publish_state", side_effect=interrupt_tail):
            with self.assertRaises(OSError):
                retention.pin(self.root, SNAPSHOT, deps)
        self.assertEqual(retention.guard(self.root, *OBJECT)["outcome"], "unprotected")
        retry = retention.pin(self.root, SNAPSHOT, deps)
        self.assertEqual([p.name for p in (self.root / "retention").iterdir()], [retry])
        with self.assertRaisesRegex(Problem, "pinned_by_case"):
            retention.guard(self.root, *OBJECT)

    def test_record_limits_include_implicit_dependencies_and_reserve_release_space(self):
        with patch.object(retention, "MAX_ROWS", 2):
            deps = [dependency(OBJECT)]
            with self.assertRaisesRegex(Problem, "retention_limit"):
                retention.pin(self.root, SNAPSHOT, deps, case_revision=CASE)
            first = retention.pin(self.root, SNAPSHOT, deps)
            second = retention.pin(self.root, digest("second"), deps)
            with self.assertRaisesRegex(Problem, "retention_limit"):
                retention.pin(self.root, digest("third"), deps)
            self.assertEqual(len(retention.decisions(self.root, [OBJECT])[OBJECT]["holders"]), 2)
            self.assertEqual(len(retention.release(self.root, first)["unpinned"]), 1)
            self.assertEqual(len(retention.release(self.root, second)["unpinned"]), 2)
            self.assertFalse(retention.guard(self.root, *OBJECT)["holders"])

    def test_unpublished_release_does_not_unpin(self):
        token = retention.pin(self.root, SNAPSHOT, [dependency(RECEIPT)])
        with patch.object(retention, "publish_state", side_effect=OSError):
            with self.assertRaises(OSError):
                retention.release(self.root, token)
        self.assertTrue(retention.guard(self.root, *RECEIPT)["holders"])
        retention.release(self.root, token)
        self.assertFalse(retention.guard(self.root, *RECEIPT)["holders"])

    def test_corrupt_or_missing_history_stops_cleanup(self):
        token = retention.pin(self.root, SNAPSHOT, [dependency(OBJECT)])
        release = retention.release(self.root, token)
        directory = self.root / "retention"
        for path in (directory / token, directory / digest(release), self.root / "retention-head"):
            raw = path.read_bytes()
            for damage in (None, b"{}", raw + b" ", b"null", raw.replace(b"0", b"x", 1)):
                with self.subTest(path=path, damage=damage):
                    if damage is None:
                        path.unlink()
                    else:
                        path.write_bytes(damage)
                    with self.assertRaisesRegex(Problem, "retention_corrupt"):
                        retention.decisions(self.root, [OBJECT, RESULT])
                    path.write_bytes(raw)

    def test_inconsistent_release_is_rejected_even_with_valid_digests(self):
        token = retention.pin(self.root, SNAPSHOT, [dependency(OBJECT)])
        bad = dict(retention.release(self.root, token), unpinned=[])
        (self.root / "retention" / digest(bad)).write_bytes(canonical(bad))
        (self.root / "retention-head").write_bytes(canonical(retention._head(digest(bad))))
        with self.assertRaisesRegex(Problem, "retention_corrupt"):
            retention.guard(self.root, *OBJECT)

    def test_bad_dependency_and_identity_refused_before_publication(self):
        for row in (
            dependency(("record", "1")),
            dependency(("object_version", "")),
            dict(dependency(OBJECT), sha256=digest("wrong")),
            dict(dependency(OBJECT), sha256="unhashed"),
            dict(dependency(OBJECT), extra=None),
        ):
            with self.subTest(row=row), self.assertRaises(Problem):
                retention.pin(self.root, SNAPSHOT, [dependency(OBJECT), row])
        with self.assertRaisesRegex(Problem, "invalid_identifier"):
            retention.release(self.root, "../unknown")
        with self.assertRaisesRegex(Problem, "pin_missing"):
            retention.release(self.root, digest("missing"))
        with patch.object(retention, "_MAX_HISTORY", 1024):
            with self.assertRaisesRegex(Problem, "retention_limit"):
                retention.pin(self.root, SNAPSHOT, [dependency(OBJECT)])
        self.assertEqual(list(self.root.iterdir()), [])
