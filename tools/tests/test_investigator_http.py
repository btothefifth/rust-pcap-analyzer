"""Loopback workspace requests, shared ownership, bounded inputs and native pagination."""

import http.client
import io
import json
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.product_fixtures import packet, pcap
from tools.desktop.investigation import case_operations, drilldown, recorder
from tools.desktop.investigation import http as routes
from tools.desktop.investigation.common import Problem
from tools.desktop.server import Manager, Server
from tools.desktop.storage import census
from tools.desktop.workspace import Workspace
from tools.research.contract import canonical
from tools.tests.captures import Plant
from tools.tests.native import require_binary
from tools.tests.test_rotation_store import recorded


class WorkspaceHttpTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.captures = self.root / "captures"
        self.captures.mkdir()
        self.engine = require_binary(
            self, "pcap-product.exe" if os.name == "nt" else "pcap-product"
        )
        self.manager = Manager(self.captures, self.root / "workspace", engine=self.engine)
        self.addCleanup(self.manager.close)
        self.server = Server(("127.0.0.1", 0), self.manager)
        self.addCleanup(self.server.server_close)
        connect = socket.socket.connect
        denied = []

        def local_only(client, address):
            if address != self.server.server_address:
                denied.append(address)
                raise PermissionError("unexpected connection")
            return connect(client, address)

        self.addCleanup(self.assertEqual, denied, [])
        self.enterContext(patch.object(socket.socket, "connect", local_only))
        thread = threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)

    def request(self, operation, body=None, *, headers=None, auth=True, method="POST"):
        target = operation if operation.startswith("/") else routes.PREFIX + operation
        data = body if isinstance(body, bytes) else json.dumps(body or {}).encode()
        h = {"Origin": self.server.origin, "Content-Type": "application/json"}
        if auth:
            h["Authorization"] = "Bearer " + self.server.token
        h.update(headers or {})
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=20)
        try:
            conn.request(method, target, data if method == "POST" else None, h)
            reply = conn.getresponse()
            self.assertEqual(reply.getheader("Cache-Control"), "no-store")
            self.assertEqual(reply.getheader("Content-Type"), "application/json")
            return reply.status, json.loads(reply.read())
        finally:
            conn.close()

    def ok(self, operation, body=None, **kwargs):
        code, result = self.request(operation, body, **kwargs)
        self.assertEqual(code, 200, result)
        return result

    def refused(self, operation, body=None, *, status=400, error=None, **kwargs):
        code, result = self.request(operation, body, **kwargs)
        self.assertEqual(code, status)
        self.assertTrue(result["error"])
        self.assertTrue(result["artifact"])
        self.assertTrue(result["action"])
        if error is not None:
            self.assertEqual(result["error"], error)
        return result

    def test_only_an_operator_configured_engine_directory_enables_workspace(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        with self.assertRaisesRegex(ValueError, "loopback"):
            Server(("0.0.0.0", 0), self.manager)
        self.assertTrue(self.ok("/api/config", method="GET")["workspace_available"])
        legacy = Manager(self.captures, self.root / "legacy")
        self.addCleanup(legacy.close)
        with patch.object(self.server, "manager", legacy):
            self.assertFalse(self.ok("/api/config", method="GET")["workspace_available"])
            self.refused(
                "init", {"bin_dir": str(self.engine.parent)}, error="workspace_unavailable"
            )
        with patch.object(routes, "Workspace") as service:
            service.return_value.call.return_value = {}
            self.ok("init")
            self.ok("status")
            service.assert_called_once_with(
                self.manager.workspace,
                self.captures,
                self.engine.parent,
                max_bytes=(30 << 30) // 4,
                budget=self.manager.budget,
                session_provider="sqlite",
                shared=None,
                decoders=1,
            )
        # A small budget has nothing to share.
        small = Manager(self.captures, self.root / "small", engine=self.engine, disk_budget=1 << 30)
        self.addCleanup(small.close)
        with (
            patch.object(self.server, "manager", small),
            patch.object(routes, "Workspace") as service,
        ):
            service.return_value.call.return_value = {}
            self.ok("status")
            self.assertEqual(service.call_args.kwargs["max_bytes"], 1 << 30)

    def test_token_host_origin_and_json_guards_precede_dispatch_without_logging_inputs(self):
        private = "private-capture-marker"
        output = io.StringIO()
        with (
            redirect_stderr(output),
            redirect_stdout(output),
            patch.object(routes, "Workspace") as service,
        ):
            for options in (
                {"auth": False},
                {"headers": {"Authorization": "Bearer " + private}},
                {"headers": {"Host": "outside.invalid"}},
                {"headers": {"Origin": "https://outside.invalid"}},
                {"headers": {"Origin": "null"}},
            ):
                self.refused(
                    "import", {"path": private}, status=403, error="access_denied", **options
                )
            self.refused("status", method="GET")
            self.refused("status?path=" + private)
            self.refused("import", headers={"Content-Type": "text/plain"})
            self.refused("unknown", error="invalid_operation")
            for raw in (b"[]", b'{"path":"a","path":"b"}', b"{" + private.encode(), b"[" * 100):
                self.refused("import", raw, error="invalid_request")
            service.assert_not_called()
        self.assertNotIn(private, output.getvalue())
        self.assertNotIn(self.server.token, output.getvalue())

    def test_browser_publication_bounds_and_case_scope(self):
        snapshot = "d" * 64
        with patch.object(routes, "Workspace") as service:
            call = service.return_value.call
            call.return_value = {"sha256": "b" * 64}
            for operation in ("baseline-run", "evidence-export"):
                self.ok(operation, {"snapshot": snapshot})
                self.assertEqual(call.call_args.args[1]["limits"]["output_bytes"], 8 << 20)
                self.ok(operation, {"snapshot": snapshot, "limits": {"output_bytes": 11}})
                self.assertEqual(call.call_args.args[1]["limits"]["output_bytes"], 11)
            self.refused("baseline-run", {"limits": {"output_bytes": False}})
            self.assertEqual(
                self.ok("evidence-export", {"snapshot": snapshot})["snapshot"], snapshot
            )
            for kind in ("baseline", "correlation"):
                item = {"link": {}, "bundle_sha256": "c" * 64, kind: {}}
                shown = {
                    "snapshot": snapshot,
                    "selections": [item],
                    "mode": "self_contained",
                    "annotations": "related",
                }
                case = dict(shown, contents_sha256="e" * 64, include_raw_bytes=True)
                self.ok("case-preview", shown)
                self.assertEqual(self.ok("case-export", case)["snapshot"], snapshot)
            for operation, body in (("case-preview", shown), ("case-export", case)):
                self.ok(operation, dict(body, selections=[item | {"query": {}}]))
            call.reset_mock()
            # A preview has no part in a consent. A case from the page needs the contents that
            # were shown, and says each choice.
            self.refused("case-preview", dict(shown, include_raw_bytes=True))
            for operation, body in (("case-preview", shown), ("case-export", case)):
                for name in body.keys() - {"include_raw_bytes"}:
                    kept = {key: value for key, value in body.items() if key != name}
                    with self.subTest(operation=operation, missing=name):
                        self.refused(operation, kept)
            for extra in (
                {"attachments": {}},
                {"analysis_key": "a" * 64},
                {"baseline": {}},
                {"query": []},
            ):
                self.refused("case-preview", dict(shown, selections=[item | extra]))
                self.refused("case-export", dict(case, selections=[item | extra]))
            self.refused("case-export", dict(case, selections=[item, item]))
            self.refused("case-export", dict(case, full_sources=True))
            for wrong in ({}, {"link": {}}, {"link": {}, "query": {}}, [item]):
                self.refused("case-export", dict(case, selections=[wrong]))
            for operation, request in (
                ("case-import", {"path": "a.zip", "sources": {}}),
                ("case-list", {"path": "/"}),
                ("case-revise", {"manifest_sha256": "a" * 64, "answer": {}}),
                ("case-revise", {"manifest_sha256": "a" * 64, "answer": {}, "note": "x"}),
                ("case-verify", {"manifest_sha256": "a" * 64, "sources": {}}),
                ("case-verify", {"path": "a.zip"}),
            ):
                self.refused(operation, request)
            for route in ("baseline-evict", "delete-sensor-correlation", "release"):
                self.refused(route, error="invalid_operation")
            call.assert_not_called()

    def test_a_transaction_becomes_a_case_that_another_workspace_checks(self):
        plant = Plant().connect("a").read("a", 100, 7).read("a", 100, 8)
        (self.captures / "polls.pcap").write_bytes(plant.pcap())
        self.ok("import", dict(path="polls.pcap", capture_point="tap"))
        pin = self.ok("refresh")["snapshot"]
        self.assertEqual(self.ok("case-list", {}), dict(cases=[], total=0, next_offset=None))
        (row,) = self.ok("search-sessions", dict(snapshot=pin))["rows"]
        first, second = self.ok("open", dict(snapshot=pin, link=row["link"]))["bundles"]
        found = self.ok(
            "search-transactions", dict(snapshot=pin, mode="complete", selector=dict(port=502))
        )
        # A search row names the second transaction by its digest in the result of a replay.
        hit = next(r for r in found["rows"] if int(r["transaction"]) == int(second["transaction"]))
        self.assertNotEqual(hit["bundle_sha256"], second["bundle_sha256"])
        key = hit["analysis_key"]
        saved = []
        for sha, more in (
            (first["bundle_sha256"], {}),
            (hit["bundle_sha256"], dict(analysis_key=key)),
        ):
            item = dict(link=row["link"], bundle_sha256=sha, **more)
            case = dict(
                snapshot=pin, selections=[item], mode="self_contained", annotations="related"
            )
            shown = self.ok("case-preview", case)
            (contents,) = shown["findings"]
            self.assertEqual(contents["transactions"], dict(selected=1, others=1))
            case |= dict(contents_sha256=shown["contents_sha256"], note="Two reads")
            for refused in ({}, dict(include_raw_bytes=False)):
                self.refused("case-export", case | refused)
            case["include_raw_bytes"] = True
            self.refused("case-export", dict(case, contents_sha256="0" * 64), error="case_changed")
            saved.append(self.ok("case-export", case))
            self.assertEqual(saved[-1]["contents"]["findings"], shown["findings"])
        revised = self.ok(
            "case-revise", dict(manifest_sha256=saved[0]["manifest_sha256"], note="x" * 20500)
        )
        page = self.ok("case-list", {})
        self.assertEqual((page["total"], page["next_offset"]), (3, None))
        cases = {case["manifest_sha256"]: case for case in page["cases"]}
        self.assertEqual(page["cases"][0]["manifest_sha256"], revised["manifest_sha256"])
        for case, bundle in zip(saved, (first, second), strict=True):
            listed = cases[case["manifest_sha256"]]
            self.assertEqual(listed["note"], "Two reads")
            self.assertEqual((listed["file"], listed["pin"]), (case["file"], case["pin"]))
            self.assertEqual((listed["snapshot"], listed["snapshot_kept"]), (pin, True))
            (finding,) = listed["findings"]
            self.assertEqual(finding["link"], row["link"])
            self.assertEqual(finding["bundle_sha256"], bundle["bundle_sha256"])
        latest = cases[revised["manifest_sha256"]]
        self.assertEqual(latest["previous"], saved[0]["manifest_sha256"])
        self.assertEqual((len(latest["note"]), latest["note_cut"]), (20000, True))
        with patch.object(case_operations, "LISTED", 2):
            self.assertEqual(self.ok("case-list", {})["next_offset"], 2)
            rest = self.ok("case-list", dict(offset=2))
            self.assertEqual((len(rest["cases"]), rest["next_offset"]), (1, None))
        digests = {k: saved[1][k] for k in ("manifest_sha256", "pin")}
        checked = self.ok("case-verify", digests)
        (finding,) = checked["findings"]
        self.assertEqual(finding["reproduction"], "reproduced")
        # The answer has the number of packets that were checked, and not each of them.
        self.assertEqual((finding["packets"], "coordinates" in finding), (7, False))
        self.assertEqual(checked["workspace"]["outcome"], "available")

        # The other person has the package and the digest, and nothing else.
        package = self.manager.workspace / saved[1]["file"]
        inbox = self.root / "inbox"
        inbox.mkdir()
        shutil.copy(package, inbox / "received.zip")
        receiver = Workspace(self.root / "receiver", inbox, self.engine.parent)
        self.addCleanup(receiver.close)
        request = dict(path="received.zip", expected_manifest_sha256=saved[1]["manifest_sha256"])
        result = receiver.call("case-import", request)
        self.assertEqual(result["manifest"], "expected_digest_matched")
        self.assertEqual(result["findings"][0]["reproduction"], "reproduced")
        (listed,) = receiver.call("case-list", {})["cases"]
        self.assertEqual((listed["note"], listed["snapshot_kept"]), ("Two reads", False))
        self.assertIsNone(listed["pin"])

        damaged = bytearray(package.read_bytes())
        damaged[damaged.index(b"Two reads")] ^= 1
        package.write_bytes(damaged)
        # The other cases can still be used.
        rows = {case["manifest_sha256"]: case for case in self.ok("case-list", {})["cases"]}
        broken = rows.pop(saved[1]["manifest_sha256"])
        self.assertEqual((broken["damaged"], broken["pin"]), ("invalid_case", saved[1]["pin"]))
        self.assertEqual({"damaged" in case for case in rows.values()}, {False})
        self.assertEqual(len(rows), 2)

    def test_a_session_is_read_in_pages(self):
        plant = Plant().connect("a")
        for n in range(9):
            plant.at(1 + n).read("a", 100, 1000 + n)
        (self.captures / "polls.pcap").write_bytes(plant.pcap())
        self.ok("import", dict(path="polls.pcap", capture_point="tap"))
        pin = self.ok("refresh")["snapshot"]
        (row,) = self.ok("query", dict(snapshot=pin))["sessions"]
        request = dict(snapshot=pin, link=row["link"])
        whole = self.manager.investigation.service.call("open", request)
        self.assertEqual(len(whole["bundles"]), 9)
        self.assertNotIn("next_offset", whole)
        everything = self.ok("open", request)
        self.assertEqual(everything["bundles"], whole["bundles"])
        self.assertIsNone(everything["next_offset"])
        size = 4 * max(len(canonical(bundle)) for bundle in whole["bundles"])
        for limit, lengths in ((size, [4, 4, 1]), (1, [1] * 9)):
            with patch.object(drilldown, "PAGE_BYTES", limit):
                found, offset, seen = [], 0, []
                while offset is not None:
                    page = self.ok("open", dict(request, offset=offset))
                    self.assertEqual(
                        [item["bundle_sha256"] for item in page["transactions"]],
                        [bundle["bundle_sha256"] for bundle in whole["bundles"]],
                    )
                    seen.append(len(page["bundles"]))
                    found += page["bundles"]
                    offset = page["next_offset"]
            self.assertEqual((found, seen), (whole["bundles"], lengths))
        for bad in (-1, 10, "0", True, None):
            self.refused("open", dict(request, offset=bad), error="invalid_request")
            if bad != 10:
                self.refused("session-parts", dict(request, offset=bad), error="invalid_request")
                self.refused("session-packets", dict(request, offset=bad), error="invalid_request")
        self.assertEqual(self.ok("session-parts", request)["parts"][0]["link"], row["link"])
        self.assertEqual(self.ok("session-packets", request)["link"], row["link"])
        self.refused("replay", dict(request, offset=0), error="invalid_request")

    def test_a_damaged_capture_is_named_and_repaired(self):
        plant = Plant().connect("a")
        plant.read("a", 100, 1)
        (self.captures / "a.pcap").write_bytes(plant.pcap())
        self.ok("init")
        key = self.ok("import", dict(path="a.pcap", capture_point="tap"))["input"]
        pin = self.ok("refresh")["snapshot"]
        (path,) = self.root.glob("workspace/investigation/work/*/sources/0.pcap")
        path.unlink()
        self.assertEqual(self.ok("query", dict(snapshot=pin))["damaged_inputs"][0]["input"], key)
        found = self.refused("quality", dict(snapshot=pin, input=key), error="input_damaged")
        self.assertEqual(found["action"], "repair_input")
        self.assertEqual(found["damaged_inputs"][0]["files"][0]["file"], "sources/0.pcap")
        self.assertEqual(self.ok("repair-input", dict(input=key))["state"], "intact")
        self.assertNotIn("damaged_inputs", self.ok("query", dict(snapshot=pin)))

    def test_request_and_response_byte_limits_are_inclusive(self):
        limit = 8 << 20
        # Whitespace exercises the HTTP byte limit without hitting a JSON string limit.
        with patch.object(routes, "Workspace") as service:
            call = service.return_value.call
            call.return_value = {"inputs": []}
            self.ok("status", b"{}".ljust(limit))
            # Declare the oversized body without requiring the server to drain it.
            self.refused(
                "status", b"", headers={"Content-Length": str(limit + 1)}, error="request_too_large"
            )
            call.assert_called_once_with("status", {})
            # Respect the independent per-string cap while filling a whole reply.
            rows = ["x" * 65536] * 127 + [""]
            call.return_value = {"rows": rows}
            rows[-1] = "x" * (limit - len(canonical(call.return_value)))
            self.assertEqual(len(canonical(self.ok("status"))), limit)
            rows[-1] += "x"
            self.refused("status", error="response_too_large")
            # Evidence has many small values. Only its bytes count.
            call.return_value = {"rows": [[1] * 1000] * 500}
            self.assertEqual(self.ok("status"), call.return_value)

    def test_requests_share_the_twelve_slot_gate_with_legacy_routes(self):
        with patch.object(routes, "Workspace") as service, ExitStack() as slots:
            service.return_value.call.return_value = {}
            for _ in range(11):
                slots.enter_context(self.server.requests_gate)
            self.ok("status")
            slots.enter_context(self.server.requests_gate)
            self.refused("status", status=429, error="request_concurrency_limit")
            service.return_value.call.assert_called_once_with("status", {})
        self.ok("/api/config", method="GET")

    def test_cancellation_reaches_the_active_service_before_owner_release(self):
        started = threading.Event()
        cancelled = threading.Event()

        def operation(name, _):
            if name == "import":
                started.set()
                if not cancelled.wait(5):
                    raise TimeoutError("cancel did not reach active call")
                return {"cancelled": True}
            if name == "cancel":
                self.assertTrue(self.manager.owner.path.exists())
                cancelled.set()
                return {"requested": True}
            raise AssertionError(name)

        with patch.object(routes, "Workspace") as service, ThreadPoolExecutor(1) as caller:
            service.return_value.call.side_effect = operation
            service.return_value.shutdown.side_effect = cancelled.set
            for closing in (False, True):
                started.clear()
                cancelled.clear()
                pending = caller.submit(self.ok, "import", {"path": "capture.pcap"})
                self.assertTrue(started.wait(5))
                if closing:
                    self.manager.close()
                    self.assertFalse(self.manager.owner.path.exists())
                    self.refused("status", error="workspace_closing")
                else:
                    self.assertTrue(self.ok("cancel")["requested"])
                self.assertTrue(pending.result(timeout=5)["cancelled"])
            service.assert_called_once()
            service.return_value.shutdown.assert_called_once()

    def test_shutdown_during_reader_only_query(self):
        self._check_shared_shutdown("access_denied")

    def test_shutdown_during_database_outage(self):
        self._check_shared_shutdown("provider_unavailable")

    def _check_shared_shutdown(self, code):
        with ThreadPoolExecutor(2) as pool:
            manager = self.manager
            shared = manager.shared = Mock()
            endpoint = manager.investigation
            endpoint.call("status", {})
            service = endpoint.service
            entered = threading.Event()
            finish = threading.Event()

            def read(*_):
                entered.set()
                self.assertTrue(finish.wait(5))
                self.assertTrue(manager.owner.path.exists())
                return {}

            with patch.object(service, "_run", read):
                pending = pool.submit(endpoint.call, "query", {})
                try:
                    self.assertTrue(entered.wait(5))
                    shared.authorize.side_effect = Problem(code, "workspace", "check_membership")
                    with self.assertRaisesRegex(Problem, code):
                        endpoint.call("cancel", {})
                    shared.authorize.assert_called_with("editor")
                    self.assertFalse(service.native.flag.is_set())
                    closing = pool.submit(manager.close)
                    self.assertTrue(service.native.flag.wait(2))
                    self.assertFalse(closing.done())
                    self.assertTrue(manager.owner.path.exists())
                finally:
                    finish.set()
                    shared.authorize.side_effect = None
                pending.result(timeout=5)
                closing.result(timeout=5)
                self.assertEqual(shared.authorize.call_count, 3)
                self.assertFalse(manager.owner.path.exists())

    def test_shutdown_fences_reader_waiting_for_authorization(self):
        shared = self.manager.shared = Mock()
        endpoint = self.manager.investigation
        endpoint.call("status", {})
        service = endpoint.service
        entered = threading.Event()

        def authorize(role):
            self.assertEqual(role, "reader")
            entered.set()
            self.assertTrue(service.native.flag.wait(3))

        shared.authorize.side_effect = authorize
        with patch.object(service, "_run") as read, ThreadPoolExecutor(1) as pool:
            pending = pool.submit(endpoint.call, "status", {})
            self.assertTrue(entered.wait(5))
            self.manager.close()
            with self.assertRaisesRegex(Problem, "workspace_closing"):
                pending.result(timeout=5)
            read.assert_not_called()
            self.assertFalse(self.manager.owner.path.exists())

    def test_capture_root_rejects_absolute_parent_and_symlink_paths(self):
        self.ok("init")
        outside = self.root / "private.pcap"
        outside.write_bytes(pcap([packet(b"control", "udp")]))
        (self.captures / "alias.pcap").symlink_to(outside)
        before = self.ok("status")
        self.assertEqual(self.ok("storage")["bytes"], census(self.manager.workspace).bytes)
        for path in (str(outside), "../private.pcap", "alias.pcap"):
            problem = self.refused("import", {"path": path}, error="path_outside_root")
            self.assertEqual(problem["action"], "choose_path_inside_root")
            self.assertEqual(self.ok("status"), before)

    def test_native_query_accepts_one_hundred_continues_and_rejects_one_more(self):
        source = self.captures / "small.pcap"
        source.write_bytes(pcap([packet(b"test", "udp", src_port=40000 + i) for i in range(101)]))
        self.ok("init")
        self.ok("import", {"path": source.name})
        snap = self.ok("refresh")["snapshot"]
        query = {"snapshot": snap, "limit": 100, "transport": "udp"}
        first = self.ok("query", query)
        self.assertEqual(len(first["sessions"]), 100)
        self.assertTrue(first["next_cursor"])
        self.refused("query", {**query, "limit": 101})
        second = self.ok("query", {**query, "cursor": first["next_cursor"]})
        self.assertEqual(len(second["sessions"]), 1)
        self.assertIsNone(second["next_cursor"])
        rows = first["sessions"] + second["sessions"]
        self.assertEqual(len({row["identity"] for row in rows}), 101)
        self.assertEqual({row["link"]["snapshot"] for row in rows}, {snap})
        request = dict(snapshot=snap, where=dict(transport="udp"))
        start = self.ok("search-sessions", request)
        end = self.ok("search-sessions", dict(request, cursor=start["next_cursor"]))
        self.assertEqual(
            [r["session"] for r in start["rows"] + end["rows"]], sorted(r["identity"] for r in rows)
        )
        self.assertEqual(
            self.ok("search-sessions", dict(request, group_by="transport"))["rows"],
            [dict(value="udp", sessions=101)],
        )
        self.assertFalse(self.manager.budget.reservations)

    def recorders(self, ready):
        """Ask until every recorder has a report that is ready."""
        for _ in range(600):
            found = {row["path"]: row["report"] for row in self.ok("recorders")["recorders"]}
            if all(report and ready(report) for report in found.values()):
                return found
            time.sleep(0.05)
        self.fail(found)

    def test_the_server_follows_recorders_while_it_answers(self):
        self.assertEqual(self.ok("/api/config", method="GET")["recorders"], 0)
        self.assertEqual(self.ok("recorders"), dict(recorders=[], snapshot=None, error=None))
        raw = recorded(3)
        for name in ("one", "two"):
            folder = self.captures / name
            folder.mkdir()
            described = dict(
                schema=recorder.SCHEMA,
                capture_point=name,
                recording="run",
                files="{n}.pcap",
                sealed="renamed",
            )
            (folder / "recorder.json").write_bytes(canonical(described))
            (folder / "1.pcap").write_bytes(raw[0])
        follow = self.manager.investigation.follow
        for path in ("one/recorder.json", "two/recorder.json", "one/recorder.json"):
            follow(path)
        self.assertEqual(self.ok("/api/config", method="GET")["recorders"], 2)
        found = self.recorders(lambda report: report["searchable_through"] == 1)
        self.assertEqual({r["condition"] for r in found.values()}, {"current"})
        self.assertNotIn("done", found["one/recorder.json"])
        (self.captures / "one" / "2.pcap").write_bytes(raw[1])
        # One that a person imports takes its turn, and every snapshot has everything so far.
        (self.captures / "mine.pcap").write_bytes(pcap([packet(b"test", "udp")]))
        self.ok("import", {"path": "mine.pcap"})
        files = dict(one=2, two=1)
        self.recorders(lambda report: report["files"] == files[report["capture_point"]])
        pin = self.ok("refresh")["snapshot"]
        rows = self.ok("search-sessions", dict(snapshot=pin))["rows"]
        self.assertEqual(len({row["input"] for row in rows}), 3)
        # Which snapshot is current does not depend on what a recorder reported last.
        found = self.ok("recorders")
        self.assertEqual((found["snapshot"], found["error"]), (pin, None))
        # While a step runs, the last report gets older, and the page can say so.
        started, go_on = threading.Event(), threading.Event()
        step = self.manager.investigation._run

        def slow(operation, request, **options):
            if operation == "follow" and request["path"].startswith("one"):
                started.set()
                go_on.wait(30)
            return step(operation, request, **options)

        with patch.object(self.manager.investigation, "_run", slow):
            self.assertTrue(started.wait(30))
            time.sleep(0.2)
            (row,) = (
                row for row in self.ok("recorders")["recorders"] if row["path"].startswith("one")
            )
            go_on.set()
        self.assertGreaterEqual(row["seconds_in_step"], 0.2)
        self.assertGreaterEqual(row["seconds_since_report"], row["seconds_in_step"])
        self.assertEqual(row["report"]["condition"], "current")
        # A description that is wrong or gone says so and is tried again.
        (self.captures / "two" / "recorder.json").unlink()
        broken = self.recorders(
            lambda report: report["condition"] == "failing" or report["files"] == 2
        )
        self.assertEqual(broken["two/recorder.json"]["error"]["error"], "recorder_missing")
        self.manager.close()
        self.assertFalse(any(thread.is_alive() for _, thread in self.manager.investigation.loops))
        endpoint = self.manager.investigation
        current = endpoint.service.repo.load()["current_snapshot"]
        self.assertEqual(endpoint.call("recorders", {})["snapshot"], current)
        # The reports stay visible when the workspace cannot say what its state is.
        endpoint.service.repo.pointer.write_bytes(b"{")
        found = endpoint.call("recorders", {})
        self.assertEqual((found["snapshot"], len(found["recorders"])), (None, 2))
        self.assertEqual(found["error"]["error"], "identity_mismatch")
