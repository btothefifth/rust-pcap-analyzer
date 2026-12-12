"""Offline boundary checks for the optional loopback service qualification."""

import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from scripts import local_services as services
from scripts import qualify_services as rehearsal
from tools.desktop.investigation.common import Problem, digest


class LocalServices(unittest.TestCase):
    def test_loopback_only_and_teardown_on_failure(self):
        for host in ("localhost:1234", "127.0.0.1:80", "0.0.0.0:4040", "127.0.0.1:120000"):
            with self.assertRaises(Problem):
                services.Loopback(host)
        image = services.OPENSEARCH.split("@")[1]
        container = "a" * 64
        with patch.object(
            services, "podman", side_effect=[image, container, "0.0.0.0:8080", ""]
        ) as run:
            with self.assertRaisesRegex(Problem, "loopback_required"), services.service("search"):
                self.fail("invalid binding accepted")
        self.assertIn("127.0.0.1::9200", run.call_args_list[1].args)
        self.assertIn("--pull=never", run.call_args_list[1].args)
        self.assertEqual(run.call_args.args[0], "rm")
        self.assertEqual(run.call_args.args[-1], container)

    def test_restart_volume_is_owned_and_released_on_error(self):
        volume = "c" * 64
        container = "a" * 64
        image = services.SEAWEED.split("@")[1]
        with patch.object(
            services, "podman", side_effect=[volume, image, container, "0.0.0.0:9999", "", ""]
        ) as run:
            with (
                self.assertRaisesRegex(Problem, "loopback_required"),
                services.data_volume(True) as data,
                services.service("storage", data),
            ):
                self.fail("invalid binding accepted")
        calls = [item.args for item in run.call_args_list]
        self.assertEqual(calls[0], ("volume", "create"))
        self.assertIn(f"--volume={volume}:/data:U", calls[2])
        self.assertFalse(any(arg.startswith("--tmpfs=") for arg in calls[2]))
        self.assertEqual(calls[-2][-1], container)
        self.assertEqual(calls[-1], ("volume", "rm", volume))

    def test_reopened_search_requires_the_rolled_back_marker_even_for_equal_rows(self):
        client = Mock()
        rows = [dict(ordinal=1)]
        client.json.return_value = (200, dict(timed_out=False))
        with patch.object(services.Projection, "read") as check:
            check.return_value = ({"_source": {"indices": [rehearsal.FIRST, rehearsal.REST]}}, rows)
            rehearsal.check_reopened_search(client, rows)
            check.return_value = ({"_source": {"indices": [rehearsal.COMPACT]}}, rows)
            with self.assertRaisesRegex(Problem, "recovery_mismatch"):
                rehearsal.check_reopened_search(client, rows)

    def test_stale_recovery_locator_inventory_fails_before_restore(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "recovery.json"
            original = dict(manifest={"items": []}, versions={"one": {"version": "a"}})
            rehearsal.seal(path, original)
            self.assertEqual(
                rehearsal.load_backup(path, digest(original)),
                (original["manifest"], original["versions"]),
            )
            path.write_bytes(path.read_bytes().replace(b'"a"', b'"b"'))
            with self.assertRaisesRegex(Problem, "backup_mismatch"):
                rehearsal.load_backup(path, digest(original))

    @patch.object(rehearsal.time, "sleep")
    def test_volume_readiness_is_bounded_and_never_retries_bad_evidence(self, sleep):
        store = Mock()
        pending = Problem("service_http_500", "GET", "wait")
        store.get.side_effect = [pending, b"verified"]
        self.assertEqual(rehearsal.storage_ready(store, {}), 1)
        sleep.assert_called_once_with(1)
        store.get.side_effect = Problem("source_quarantine", "object", "stop")
        with self.assertRaisesRegex(Problem, "source_quarantine"):
            rehearsal.storage_ready(store, {})
        self.assertEqual(store.get.call_count, 3)
        store.get.reset_mock()
        store.get.side_effect = pending
        with self.assertRaisesRegex(Problem, "service_http_500"):
            rehearsal.storage_ready(store, {})
        self.assertEqual(store.get.call_count, 16)

    def test_refuse_unpinned_image_before_launch(self):
        with patch.object(services, "podman", return_value="other") as run:
            with self.assertRaisesRegex(Problem, "image_digest"), services.service("storage"):
                self.fail("wrong image accepted")
        self.assertEqual(run.call_count, 1)

    def test_body_request_and_status_limits(self):
        with (
            patch.object(services.http.client, "HTTPConnection") as factory,
            patch.object(services, "BODY_LIMIT", 4),
            patch.object(services, "REQUEST_LIMIT", 2),
        ):
            client = services.Loopback("127.0.0.1:1234")
            conn = factory.return_value
            response = conn.getresponse.return_value
            response.status = 200
            response.read.side_effect = [b"1234", b"12345"]
            with self.assertRaisesRegex(Problem, "service_size"):
                client.send("PUT", "/object", b"12345")
            self.assertFalse(factory.called)
            self.assertEqual(client.send("PUT", "/object", b"1234")[2], b"1234")
            with self.assertRaisesRegex(Problem, "service_size"):
                client.send("GET", "/object")
            with self.assertRaisesRegex(Problem, "service_work"):
                client.send("GET", "/object")
            self.assertEqual(conn.close.call_count, 2)
            response.status = 307
            response.read.side_effect = [b""]
            with self.assertRaisesRegex(Problem, "service_http_307"):
                services.Loopback("127.0.0.1:1234").send("GET", "/object")
            self.assertEqual(factory.call_count, 3)

    def test_immutable_version_and_etag_and_digest_required(self):
        client = Mock()
        key = "a" * 64
        store = services.VersionedObjects(client)
        meta = {"x-amz-version-id": "a+1/", "ETag": '"first"'}
        client.send.return_value = (200, meta, b"")
        loc = store.put(key, b"abc")
        self.assertEqual(client.send.call_args.args[3], {"If-None-Match": "*"})
        client.send.return_value = (200, meta, b"abc")
        self.assertEqual(store.get(loc), b"abc")
        args = client.send.call_args
        self.assertTrue(args.args[1].endswith("versionId=a%2B1%2F"))
        self.assertEqual(args.kwargs["headers"], {"If-Match": '"first"'})
        for headers, raw in (
            (dict(meta, ETag="other"), b"abc"),
            ({"x-amz-version-id": "new", "ETag": meta["ETag"]}, b"abc"),
            (meta, b"xyz"),
        ):
            client.send.return_value = (200, headers, raw)
            with self.assertRaisesRegex(Problem, "source_quarantine"):
                store.get(loc)
        client.send.return_value = (200, {"ETag": "ok", "x-amz-version-id": "null"}, b"")
        with self.assertRaisesRegex(Problem, "missing_version"):
            store.put(key, b"second", previous=loc["etag"])
        self.assertEqual(client.send.call_args.args[3], {"If-Match": loc["etag"]})

    def test_wrong_source_stops_before_activation(self):
        with TemporaryDirectory() as folder:
            manager = Mock(root=Path(folder))
            manager.workspace.return_value.repo.path = Path(folder) / "backup" / "investigation"
            row = dict(path="sample", bytes=3, sha256=hashlib.sha256(b"abc").hexdigest())
            store = Mock()
            store.get.return_value = b"bad"
            versions = {"sample": dict(key=digest("sample"), sha256=row["sha256"])}
            with self.assertRaisesRegex(Problem, "copy_mismatch"):
                rehearsal.restore(store, manager, dict(items=[row]), versions)
            manager.activate.assert_not_called()

    def test_failed_bulk_item_stops_before_publication(self):
        client = Mock()
        client.json.side_effect = [
            (200, dict(acknowledged=True)),
            (200, dict(errors=False, items=[dict(create=dict(status=409))])),
        ]
        with self.assertRaisesRegex(Problem, "bulk_failure"):
            services.Projection(client).stage(rehearsal.FIRST, [dict(ordinal=0)])
        self.assertEqual(client.json.call_count, 2)

    def test_marker_requires_whole_page_and_committed_content(self):
        client = Mock()
        projection = services.Projection(client)
        rows = [dict(ordinal=0, identity="one")]
        hits = dict(
            total=dict(value=1, relation="eq"), hits=[{"_id": digest(rows[0]), "_source": rows[0]}]
        )
        valid = dict(timed_out=False, _shards=dict(failed=0), hits=hits)
        pin = {"_source": dict(indices=[rehearsal.FIRST], sha256=digest(rows))}
        client.json.return_value = (200, valid)
        self.assertEqual(projection.read(pin)[1], rows)
        for replacement in (
            dict(timed_out=True),
            dict(_shards=dict(failed=1)),
            dict(hits=dict(hits, total=dict(value=2, relation="eq"))),
            dict(hits=dict(hits, hits=[{"_id": "other", "_source": rows[0]}])),
        ):
            client.json.return_value = (200, dict(valid, **replacement))
            with self.assertRaisesRegex(Problem, "incomplete_search"):
                projection.read(pin)
        client.json.return_value = (200, valid)
        pin["_source"]["sha256"] = digest([])
        with self.assertRaisesRegex(Problem, "projection_mismatch"):
            projection.read(pin)
        client.json.reset_mock()
        with self.assertRaisesRegex(Problem, "projection_mismatch"):
            projection.publish(None, [rehearsal.FIRST], [])
        self.assertEqual(client.json.call_count, 1)
        self.assertEqual(client.json.call_args.args[0], "POST")
        self.assertTrue(client.json.call_args.args[1].endswith("/_search"))

    def test_success_on_mismatched_preconditions_disqualifies_backend(self):
        client = Mock()
        store = services.VersionedObjects(client)
        key = digest("capture")
        client.send.return_value = (200, {"ETag": "current", "x-amz-version-id": "current"}, b"")
        for previous, capability in [(None, "create_only"), ("current", "conditional_write")]:
            with self.assertRaisesRegex(Problem, "unsupported") as caught:
                store.put(key, b"same", previous=previous, rejected=True)
            self.assertEqual(caught.exception.artifact, capability)
        with self.assertRaisesRegex(Problem, "unsupported") as caught:
            store.get(dict(key=key, version="earlier", etag="current"), rejected=True)
        self.assertEqual(caught.exception.artifact, "conditional_version_read")

    def test_marker_conflict_must_be_a_version_conflict(self):
        client = Mock()
        marker = {"_seq_no": 9, "_primary_term": 2}
        projection = services.Projection(client)
        client.json.side_effect = [
            (
                200,
                dict(
                    _shards=dict(failed=0),
                    timed_out=False,
                    hits=dict(total=dict(value=0, relation="eq"), hits=[]),
                ),
            ),
            (409, dict(error={"type": "generic_conflict"})),
        ]
        with self.assertRaisesRegex(Problem, "unsupported"):
            projection.publish(marker, [rehearsal.FIRST], [], stale=True)
        self.assertTrue(client.json.call_args.args[1].endswith("?if_seq_no=9&if_primary_term=2"))
