"""Local HTTP, container worker and native transaction-to-DOM integration tests."""

import copy
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.product_fixtures import packet, pcap
from tools.desktop import transactions
from tools.desktop.server import (
    STATIC,
    WEB,
    Manager,
    Server,
    WorkspaceStateUnavailable,
    read_workspace_state,
)
from tools.evidence import citations
from tools.research.adapters import container_normalize, execute
from tools.research.bundle import verify
from tools.research.contract import read_json
from tools.tests import ROOT
from tools.tests.captures import START, Plant
from tools.tests.external import conn, json_log
from tools.tests.native import require_binary

# Only replace the binary launch prefix. Exercise the owned-process cap and the
# actual temporary request file on all platforms.
BUNDLE_STUB = """
import hashlib, json, pathlib, sys
args = sys.argv[1:]
def fail(code, field):
    print(json.dumps({"error":{"code":code,"field":field,"detail":args[1]}}), file=sys.stderr)
    sys.exit(2)
actual = hashlib.sha256(pathlib.Path(args[1]).read_bytes()).hexdigest()
if actual != args[args.index("--source-sha256")+1]:
    fail("source_mismatch","source_sha256")
if "--register-map" in args:
    path = pathlib.Path(args[args.index("--register-map")+1])
    pin = args[args.index("--register-map-sha256")+1]
    assert args[args.index("--capture-point")+1] == "tap"
    if hashlib.sha256(path.read_bytes()).hexdigest() != pin:
        fail("source_mismatch", "register_map_sha256")
if args[0] == "build":
    print(json.dumps({"bundles":[{
        "schema":"pcap-evidence.transaction-evidence.v1", "bundle_sha256":"a"*64,
        "payload_bytes_omitted":"--omit-payload" in args, "packets":[]
    }]}))
else:
    row = json.loads(pathlib.Path(args[args.index("--request")+1]).read_bytes())
    assert set(row) == {"bundle_sha256","bases","references","claims"}
    claim = row["claims"][0]
    assert claim["asserted_value"] == 0xabcd
    assert row["references"] == [claim["reference"]]
    print(json.dumps({"results":[{
        "reference":claim["reference"], "basis":row["bases"][0],
        "outcome":"verified", "reason":"match"
    }]}))
    if row["bundle_sha256"] == "f"*64:
        fail("limit_exceeded","references_per_request")
"""


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.captures = self.root / "captures"
        self.captures.mkdir()
        self.source = self.captures / "test.pcap"
        self.source.write_bytes(pcap([packet(b"test", "udp")]))
        self.manager = Manager(self.captures, self.root / "workspace")
        self.server = Server(("127.0.0.1", 0), self.manager)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.manager.close()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def request(self, path, data=None, auth=True, headers=None, raw=False):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        h = {}
        if auth:
            h["Authorization"] = "Bearer " + self.server.token
        if data is not None:
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        conn.request(
            "POST" if data is not None else "GET",
            path,
            None if data is None else json.dumps(data),
            h,
        )
        r = conn.getresponse()
        value = r.read()
        result = (r.status, value if raw else json.loads(value))
        conn.close()
        return result

    def test_offline_questions_enforce_workspace_boundary(self):
        endpoint = self.manager.investigation
        endpoint.bin_dir = require_binary(self).parent
        for op in ("question", "question-preview", "annotate", "endpoints"):
            path = "/api/workspace/" + op
            for kwargs in (
                {"auth": False},
                {"headers": {"Host": "other.example"}},
                {"headers": {"Origin": "https://other.example"}},
            ):
                self.assertEqual(self.request(path, {}, **kwargs)[0], 403)
            _, error = self.request(path, {}, headers={"Content-Length": str((8 << 20) + 1)})
            self.assertEqual(error["error"], "request_too_large")
        stem = "modbus_setpoint_timeline"
        for name in (stem + ".pcap", stem + ".map.json"):
            (self.captures / name).write_bytes((ROOT / "fixtures/semantics" / name).read_bytes())
        endpoint.call("import", dict(path=stem + ".pcap", capture_point="local"))
        pin = endpoint.call("refresh", dict(register_map=stem + ".map.json"))["snapshot"]
        status, view = self.request("/api/workspace/endpoints", dict(snapshot=pin))
        self.assertEqual(status, 200, view)
        server = next(e["endpoint"] for e in view["endpoints"] if e["address"] == "192.0.2.2")
        label = dict(endpoint=server, name="pressure controller", aliases=[], roles=[])
        status, named = self.request(
            "/api/workspace/annotate", dict(snapshot=pin, labels=[label], assets=[])
        )
        self.assertEqual(status, 200, named)
        pin = named["snapshot"]
        args = dict(
            snapshot=pin,
            provider="builtin",
            unit_id=1,
            shutdown_ns="1700000015000000000",
            question="Writes to the pressure controller before the shutdown",
        )
        status, preview = self.request("/api/workspace/question-preview", args)
        self.assertEqual(status, 200, preview)
        status, result = self.request("/api/workspace/question", args)
        self.assertEqual(status, 200, result)
        self.assertEqual(result["snapshot"], preview["snapshot"])
        self.assertEqual(
            result["context_sha256"], hashlib.sha256(preview["context"].encode()).hexdigest()
        )
        self.assertEqual(result["coverage"]["counts"]["pending"], 9)

    def test_timeline_matches_local_export(self):
        self.manager.investigation.bin_dir = require_binary(
            self, "pcap-history.exe" if os.name == "nt" else "pcap-history"
        ).parent
        path = "/api/workspace/timeline"
        for kwargs in (
            {"auth": False},
            {"headers": {"Host": "other.example"}},
            {"headers": {"Origin": "https://other.example"}},
        ):
            self.assertEqual(self.request(path, {}, **kwargs)[0], 403)
        stem = "modbus_setpoint_timeline"
        for name in (stem + ".pcap", stem + ".map.json"):
            (self.captures / name).write_bytes((ROOT / "fixtures/semantics" / name).read_bytes())
        self.assertEqual(
            self.request("/api/workspace/import", dict(path=stem + ".pcap", capture_point="local"))[
                0
            ],
            200,
        )
        pin = self.request("/api/workspace/refresh", dict(register_map=stem + ".map.json"))[1][
            "snapshot"
        ]
        req = dict(snapshot=pin)
        status, report = self.request(path, req)
        self.assertEqual(status, 200, report)
        self.assertEqual(len(report["rows"]), 56)
        self.assertEqual(report, self.manager.investigation.service.call("timeline", req))
        status, page = self.request(path + "-page", dict(req, page_size=1))
        self.assertEqual(status, 200, page)
        self.assertEqual(
            self.request(path + "-point", dict(req, point=page["points"][0]))[1]["row"],
            report["rows"][0],
        )

    def test_baseline_routes_need_authorization_and_return_the_local_run(self):
        self.manager.investigation.bin_dir = require_binary(
            self, "pcap-history.exe" if os.name == "nt" else "pcap-history"
        ).parent
        path = "/api/workspace/baseline-"
        for route in ("run", "open", "diff", "review"):
            self.assertEqual(self.request(path + route, {}, auth=False)[0], 403)
        for name in ("Host", "Origin"):
            other = {name: "other.example"}
            self.assertEqual(self.request(path + "run", {}, headers=other)[0], 403)
        for file in (ROOT / "fixtures/semantics").glob("modbus_baseline*"):
            (self.captures / file.name).write_bytes(file.read_bytes())
        for day in ("day1", "day2"):
            request = dict(path=f"modbus_baseline_{day}.pcap", capture_point="plant")
            self.assertEqual(self.request("/api/workspace/import", request)[0], 200)
        request = dict(register_map="modbus_baseline.map.json")
        pin = self.request("/api/workspace/refresh", request)[1]["snapshot"]
        request = dict(
            snapshot=pin,
            rules=read_json(self.captures / "modbus_baseline.rules.json"),
            limits=dict(output_bytes=1 << 20),
        )
        status, run = self.request(path + "run", request)
        self.assertEqual(status, 200, run)
        self.assertEqual(sum("alert" in b for row in run["results"] for b in row["bins"]), 5)
        self.assertEqual(run, self.manager.investigation.service.call("baseline-run", request))
        self.assertEqual(self.request(path + "open", dict(run=run["run"])), (200, run))
        status, diff = self.request(path + "diff", dict(old=run["run"], new=run["run"]))
        self.assertEqual((status, diff["changes"]), (200, []))
        request["rules"]["rules"][0]["bin_ns"] += 1
        status, problem = self.request(path + "run", request)
        self.assertEqual((status, problem["artifact"]), (400, "bin_alignment"))

    def test_topology_requires_local_authorization_and_matches_export(self):
        import shutil

        self.manager.investigation.bin_dir = require_binary(
            self, "pcap-history.exe" if os.name == "nt" else "pcap-history"
        ).parent
        path = "/api/workspace/topology"
        for kwargs in (
            {"auth": False},
            {"headers": {"Host": "other.example"}},
            {"headers": {"Origin": "https://other.example"}},
        ):
            self.assertEqual(self.request(path, {}, **kwargs)[0], 403)
        for name in ("1.pcap", "alpha.json", "bravo.json"):
            shutil.copyfile(ROOT / "fixtures/topology" / name, self.captures / name)
        for item in ("alpha.json", "bravo.json"):
            self.assertEqual(self.request("/api/workspace/import", dict(path=item))[0], 200)
        pin = self.request("/api/workspace/refresh", {})[1]["snapshot"]
        req = dict(snapshot=pin)
        status, view = self.request(path, req)
        self.assertEqual(status, 200, view)
        self.assertEqual(len(view["quality"]), 2)
        self.assertEqual(view, self.manager.investigation.service.call("topology", req))
        self.assertTrue(view["edges"])
        edge = view["edges"][0]
        self.assertEqual(
            len(self.request(path, dict(req, edge=edge["link"]))[1]["sessions"]), edge["sessions"]
        )

    def test_quality_pages_use_the_workspace_route(self):
        self.manager.investigation.bin_dir = require_binary(
            self, "pcap-session.exe" if os.name == "nt" else "pcap-session"
        ).parent
        url = "/api/workspace/"
        self.assertEqual(self.request(url + "quality", {}, auth=False)[0], 403)
        self.assertEqual(
            self.request(url + "import", dict(path="test.pcap", capture_point="local"))[0], 200
        )
        pin = self.request(url + "refresh", {})[1]["snapshot"]
        selection = dict(snapshot=pin, page_size=2)
        status, page = self.request(url + "quality", selection)
        self.assertEqual(status, 200, page)
        self.assertEqual(page, self.manager.investigation.service.call("quality", selection))
        self.assertEqual(len(page["rows"]), 2)
        self.assertNotIn('"test"', json.dumps(page))

    def test_sensor_comparison_is_listed_reopened_and_cited(self):
        self.manager.investigation.bin_dir = require_binary(
            self, "pcap-session.exe" if os.name == "nt" else "pcap-session"
        ).parent
        url = "/api/workspace/"
        for op in ("correlate-sensors", "sensor-correlation", "sensor-correlations"):
            self.assertEqual(self.request(url + op, {}, auth=False)[0], 403)
        inputs, clocks = [], []
        for name, lost in (("A", ()), ("B", (1,))):
            plant = Plant().connect("c")
            for value, missing in ((7, ()), (8, lost), (9, ())):
                plant.read("c", 100, value, lost=missing)
            (self.captures / f"{name}.pcap").write_bytes(plant.pcap())
            _, row = self.request(url + "import", dict(path=f"{name}.pcap", capture_point=name))
            inputs.append(dict(input=row["input"], capture_point=name))
            interval = dict(start_ns="0", end_ns=str(2 * START), offset_ns="0", uncertainty_ns="0")
            clocks.append(
                dict(
                    schema="pcap-evidence.clock-model.v1",
                    capture_point=name,
                    reference="A",
                    intervals=[dict(interval, basis="synthetic")],
                )
            )
        pin = self.request(url + "refresh", {})[1]["snapshot"]
        profile = dict(
            schema="pcap-evidence.correlation-profile.v1",
            inputs=[row["input"] for row in inputs],
            reference="A",
            basis="modbus_message",
            window_ns="1000",
            candidates=16,
            scope_equivalences=[],
        )
        replies = {}

        def send(operation, **args):
            status, reply = self.request(url + operation, args)
            self.assertEqual(status, 200, reply)
            replies.setdefault(operation, []).append(reply)
            return reply

        result = send("correlate-sensors", snapshot=pin, profile=profile, clocks=clocks)
        self.assertEqual(result["statuses"], {"candidate": 5, "partial_visibility": 1})
        (group,) = result["groups"]
        (member,) = group["members"]
        link = dict(input=inputs[0]["input"], session=member["session"], snapshot=pin)
        opened = send("open", snapshot=pin, link=link)
        (bundle,) = (
            row
            for row in opened["bundles"]
            if (row["flow"], row["transaction"]) == (member["flow"], member["transaction"])
        )
        citation = dict(version=result["version"], page=1, group=group["id"])
        selection = dict(link=link, bundle_sha256=bundle["bundle_sha256"], correlation=citation)
        wanted = dict(
            snapshot=pin, selections=[selection], mode="self_contained", annotations="related"
        )
        shown = send("case-preview", **wanted)
        export = dict(
            wanted, contents_sha256=shown["contents_sha256"], include_raw_bytes=True, note=""
        )
        self.assertTrue(send("case-export", **export)["file"].endswith(".zip"))
        (saved,) = send("sensor-correlations", snapshot=pin)["correlations"]
        reopened = send("sensor-correlation", version=saved["version"], page=1)
        self.assertEqual(reopened, result)
        # The panel must ask the same things of the same replies.
        rendered = subprocess.run(
            ["node", "desktop/web/sensors-dom.test.mjs", "workspace"],
            cwd=ROOT,
            input=json.dumps(dict(snapshot=pin, inputs=inputs, replies=replies)).encode(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=15,
            check=False,
        )
        self.assertEqual(rendered.returncode, 0, rendered.stderr[-2000:])
        sent = dict(json.loads(rendered.stderr))
        self.assertEqual(sent["open"], dict(snapshot=pin, link=link))
        self.assertEqual(sent["case-preview"], wanted)
        self.assertEqual(sent["case-export"], export)
        self.assertEqual(sent["sensor-correlation"], dict(version=result["version"]))

    def test_saved_observations_and_evidence_links_stay_inside_the_workspace(self):
        self.manager.investigation.bin_dir = require_binary(
            self, "pcap-session.exe" if os.name == "nt" else "pcap-session"
        ).parent
        url = "/api/workspace/"
        operations = ("import-observations", "list-observations", "read-observations")
        for operation in (*operations, "resolve-evidence-link", "evidence-export"):
            for kwargs in (
                {"auth": False},
                {"headers": {"Host": "other.example"}},
                {"headers": {"Origin": "https://other.example"}},
            ):
                self.assertEqual(self.request(url + operation, {}, **kwargs)[0], 403, operation)

        def call(operation, **request):
            status, result = self.request(url + operation, request)
            self.assertEqual(status, 200, result)
            return result

        (self.captures / "plant.pcap").write_bytes(
            Plant().connect("a", port=41000).read("a").pcap()
        )
        rows = [conn("C1", 41000, 0, "0.004", (3, 2)), {"uid": "C2"}]
        (self.captures / "conn.log").write_bytes(json_log(rows))
        call("import", path="plant.pcap", capture_point="tap")
        request = dict(path="conn.log", system="zeek", capture_point="tap")
        request["snapshot"] = pin = call("refresh")["snapshot"]
        page = call("import-observations", **request)
        self.assertEqual(page["counts"], dict(matched=1, not_comparable=1))
        (saved,) = call("list-observations")["saved"]
        reopened = call("read-observations", sha256=saved["sha256"], status="matched")
        self.assertEqual(reopened["observations"], page["observations"][:1])
        link = page["observations"][0]["candidates"][0]["link"]
        opened = call("resolve-evidence-link", snapshot=pin, link=link)
        self.assertEqual(len(opened["export"]["packets"]), 5)
        for operation, wrong, error in (
            ("resolve-evidence-link", dict(link, workspace="0" * 64), "identity_mismatch"),
            ("resolve-evidence-link", "file:///etc/passwd", "invalid_request"),
        ):
            status, result = self.request(url + operation, dict(snapshot=pin, link=wrong))
            self.assertEqual((status, result["error"]), (400, error))
        status, result = self.request(url + "import-observations", request | {"path": "../x"})
        self.assertEqual((status, result["error"]), (400, "path_outside_root"))

    def test_transaction_search_and_pinned_result_share_workspace_checks(self):
        self.manager.investigation.bin_dir = require_binary(
            self, "pcap-session.exe" if os.name == "nt" else "pcap-session"
        ).parent
        prefix = "/api/workspace/"
        search = prefix + "search-transactions"
        for kwargs in (
            {"auth": False},
            {"headers": {"Host": "other.example"}},
            {"headers": {"Origin": "https://other.example"}},
        ):
            self.assertEqual(self.request(search, {}, **kwargs)[0], 403)
        self.source.write_bytes((ROOT / "fixtures/semantics/modbus_fc23_split.pcap").read_bytes())
        self.assertEqual(
            self.request(prefix + "import", dict(path="test.pcap", capture_point="local"))[0], 200
        )
        pin = self.request(prefix + "refresh", {})[1]["snapshot"]
        status, result = self.request(
            search, dict(snapshot=pin, mode="complete", where={"address": 43981})
        )
        self.assertEqual(status, 200, result)
        (hit,) = result["rows"]
        status, analysis = self.request(
            prefix + "open-job", dict(snapshot=pin, key=hit["analysis_key"])
        )
        self.assertEqual(status, 200, analysis)
        self.assertEqual(analysis["digests"], "digests_consistent")
        self.assertIn(hit["value_reference"], json.dumps(analysis["bundles"]))
        # The page opens the one exchange behind a row, without the rest of its session.
        status, result = self.request(
            search, dict(snapshot=pin, relation="exchanges", where={"operation": "read_write"})
        )
        self.assertEqual(status, 200, result)
        (exchange,) = result["rows"]
        status, one = self.request(
            prefix + "open-job",
            dict(snapshot=pin, key=exchange["analysis_key"], bundle_sha256=hit["bundle_sha256"]),
        )
        self.assertEqual(status, 200, one)
        self.assertEqual([b["bundle_sha256"] for b in one["bundles"]], [exchange["bundle_sha256"]])

    def job(self, capture="test.pcap"):
        status, data = self.request(
            "/api/start", dict(capture=capture, mode="container", profile="ics-full")
        )
        self.assertEqual(status, 200)
        job = data["id"]
        # Windows process creation can be delayed by endpoint scanning; keep
        # this a bounded functional timeout without turning startup latency
        # into a flaky correctness failure.
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            status, data = self.request("/api/status?job=" + job)
            self.assertEqual(status, 200, f"status endpoint returned {data!r}")
            self.assertIsInstance(data, dict, f"status endpoint returned {data!r}")
            self.assertIn("state", data, f"status response has no state: {data!r}")
            if data["state"] not in {"queued", "running"}:
                break
            time.sleep(0.02)
        self.assertEqual(data["state"], "complete")
        return job

    def test_packet_page_from_container_run(self):
        url = "/api/frames?job=" + self.job()
        status, data = self.request(url)
        self.assertEqual(status, 200, data)
        (row,) = data["rows"]
        self.assertEqual((row["frame"], row["network"], row["messages"]), ("1", None, []))
        self.assertEqual(self.request(url + "&filter=udp")[1]["rows"], [])
        self.assertEqual(self.request(url + "&filter=port:70000")[0], 400)
        self.assertEqual(self.request(url, auth=False)[0], 403)

    def test_register_map_settings_pin_only_the_chosen_file_and_capture_point(self):
        mapping = self.root / "private.json"
        mapping.write_bytes(b"{}\n")
        pin = transactions.configure_map(mapping, None)
        self.assertEqual(pin.capture_point, "local")
        self.assertEqual(pin.sha256, hashlib.sha256(mapping.read_bytes()).hexdigest())
        self.assertEqual(transactions.configure_map(mapping, "tap").capture_point, "tap")
        for path, point in [(None, "tap"), (mapping, ""), (mapping, "é" * 2049), (self.root, None)]:
            with self.assertRaises(ValueError):
                transactions.configure_map(path, point)
        with patch("tools.desktop.transactions.MAP_BYTES", 2), self.assertRaises(ValueError):
            transactions.configure_map(mapping, None)

    def test_register_map_cannot_be_supplied_or_overridden_by_the_browser(self):
        job = self.bundle_job()
        mapping = self.root / "private.json"
        mapping.write_bytes(b"{}")
        pin = transactions.configure_map(mapping, "tap")
        data = dict(job=job, register_map_sha256=pin.sha256)
        with patch("tools.desktop.transactions.execute") as launch:
            self.assertEqual(self.request("/api/bundles", data)[0], 400)
            self.manager.register_map = pin
            self.assertEqual(
                self.request("/api/config")[1]["register_map"],
                {"sha256": pin.sha256, "capture_point": "tap"},
            )
            for key, value in (
                ("register_map", str(mapping)),
                ("capture_point", "other"),
                ("register_map_sha256", None),
                ("register_map_sha256", True),
                ("register_map_sha256", "0" * 64),
            ):
                options = {**data, key: value}
                self.assertEqual(self.request("/api/bundles", options)[0], 400)
                check = dict(options, bundle_sha256="a" * 64)
                self.assertEqual(self.request("/api/bundles/check", check)[0], 400)
            launch.assert_not_called()

    def test_bundle_engine_uses_explicit_path_or_sibling_only(self):
        engine = self.root / "pcap-evidence"
        self.assertIsNone(transactions.configure(None, None))
        self.assertIsNone(transactions.configure(engine, None))
        sibling = engine.with_name("pcap-bundle.exe" if os.name == "nt" else "pcap-bundle")
        sibling.touch(mode=0o700)
        self.assertEqual(transactions.configure(engine, None), sibling)
        self.assertEqual(
            transactions.configure(engine, sys.executable), Path(sys.executable).resolve()
        )

    def bundle_job(self, capture="test.pcap", binary=None):
        self.manager.disk_budget = 4 << 20
        self.manager.budget.limit = self.manager.disk_budget
        job = self.job(capture)
        self.manager.bundle_engine = binary or Path(sys.executable)
        return job

    def render_dom(self, mode, reply):
        # Feed the exact authenticated HTTP response into the workbench's
        # DOM harness. No replacement field names or synthetic spans.
        rendered = subprocess.run(
            ["node", "desktop/web/transaction-dom.test.mjs", mode],
            cwd=ROOT,
            input=reply,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=15,
            check=False,
        )
        self.assertEqual(rendered.returncode, 0, rendered.stdout[-2000:])

    def test_register_map_native_overlay_is_opt_in_and_bound_through_replay(self):
        engine = require_binary(self, "pcap-bundle.exe" if os.name == "nt" else "pcap-bundle")
        model = ROOT / "crates" / "bundle" / "tests" / "fixtures" / "fc23-map.json"
        local_map = self.root / "operator.json"
        local_map.write_bytes(model.read_bytes())
        self.manager.close()
        self.manager = Manager(
            self.captures,
            self.root / "workspace",
            disk_budget=4 << 20,
            bundle_engine=engine,
            register_map=local_map,
        )
        self.server.manager = self.manager
        self.source.write_bytes(
            (ROOT / "fixtures" / "semantics" / "modbus_fc23_split.pcap").read_bytes()
        )
        job = self.job()
        config = self.request("/api/config")[1]["register_map"]
        self.assertEqual(
            config,
            {"sha256": hashlib.sha256(model.read_bytes()).hexdigest(), "capture_point": "local"},
        )
        selected = dict(job=job, register_map_sha256=config["sha256"])
        status, plain = self.request("/api/bundles", {"job": job})
        self.assertEqual(status, 200, plain)
        status, mapped = self.request("/api/bundles", selected)
        self.assertEqual(status, 200, mapped)
        before, after = plain["bundles"][0], mapped["bundles"][0]
        self.assertFalse(before["interpretations"])
        self.assertTrue(after["interpretations"])
        self.assertEqual(before["fields"], after["fields"])
        self.assertNotEqual(before["bundle_sha256"], after["bundle_sha256"])
        dom = {"register_map": config, "plain": plain, "mapped": mapped}
        self.render_dom("mapped", json.dumps(dom).encode())
        check = dict(
            selected,
            bundle_sha256=after["bundle_sha256"],
            references=[after["interpretations"][0]["reference"]],
            bases=["reproduced_derivation"],
        )
        status, answer = self.request("/api/bundles/check", check)
        self.assertEqual(status, 200, answer)
        self.assertEqual([r["outcome"] for r in answer["results"]], ["verified"])
        # Whitespace alone changes the identity of the operator-supplied file.
        local_map.write_bytes(model.read_bytes() + b"\n")
        for route, body in (("/api/bundles", selected), ("/api/bundles/check", check)):
            status, answer = self.request(route, body)
            self.assertEqual(status, 400)
            self.assertEqual(set(answer), {"error"})
            self.assertIn("register_map_sha256", answer["error"])
        self.assertEqual(self.request("/api/bundles", {"job": job}), (200, plain))

    def test_bundle_native_split_fields_conflict_and_claim_verification(self):
        engine = require_binary(self, "pcap-bundle.exe" if os.name == "nt" else "pcap-bundle")

        def inspect(job, mode):
            options = dict(job=job, payload_bytes_omitted=mode == "omitted")
            status, reply = self.request("/api/bundles", options, raw=True)
            self.assertEqual(status, 200, reply[:320])
            self.render_dom(mode, reply)
            (bundle,) = json.loads(reply)["bundles"]
            return bundle

        def load(name, mode):
            capture = name + ".pcap"
            fixture = ROOT / "fixtures" / "semantics" / capture
            (self.captures / capture).write_bytes(fixture.read_bytes())
            job = self.bundle_job(capture, engine)
            return job, inspect(job, mode)

        def highlights(bundle, item):
            spans = {ref["sha256"]: ref for ref in bundle["references"]}
            packets = {p["frame"]: bytes.fromhex(p["hex"]) for p in bundle["packets"]}
            selected = []
            for digest in item["witnesses"]:
                ref = spans[digest]
                self.assertEqual((ref["type"], ref["member"]), ("span", 0))
                frame, start = ref["frame"], ref["packet_offset"]
                selected.append((frame, start, packets[frame][start : start + ref["length"]].hex()))
            return selected

        job, bundle = load("modbus_fc23_split", "modbus")
        omitted = inspect(job, "omitted")
        self.assertTrue(all(p["hex"] is None for p in omitted["packets"]))
        fields = {f["value"]: f for f in bundle["fields"]}
        self.assertEqual(highlights(bundle, fields[0xABCD]), [("4", 62, "ab"), ("5", 54, "cd")])
        self.assertEqual(highlights(bundle, fields[0x1234]), [("6", 63, "12"), ("7", 54, "34")])
        summary = {
            "claims": [
                {"text": "The start address is zero.", "references": [fields[0xABCD]["reference"]]}
            ]
        }
        cited = citations.resolve(bundle, summary)
        self.assertTrue(cited["citations_resolved"])
        self.assertNotIn("verified", json.dumps(cited))
        # Packet bytes are absent but a complete two-byte field remains invertible.
        for captured in bundle["packets"]:
            self.assertNotIn(captured["hex"][108:], json.dumps(omitted))
        (span_id,) = fields[0x5678]["witnesses"]
        span = next(r for r in omitted["references"] if r["sha256"] == span_id)
        matches = [
            n
            for n in range(65536)
            if hashlib.sha256(n.to_bytes(2, "big")).hexdigest() == span["bytes_sha256"]
        ]
        self.assertEqual(matches, [0x5678])
        bases = ["stored_bundle", "source_records", "reproduced_derivation"]
        claim = dict(reference=fields[0xABCD]["reference"], asserted_status="observed")
        for value, expected in [(0xABCD, "verified"), (0xABCE, "contradicted")]:
            check = dict(
                job=job,
                bundle_sha256=bundle["bundle_sha256"],
                bases=bases,
                claims=[dict(claim, asserted_value=value)],
            )
            status, answer = self.request("/api/bundles/check", check)
            self.assertEqual(status, 200, answer)
            self.assertCountEqual(
                [(row["basis"], row["outcome"]) for row in answer["results"]],
                [(basis, expected) for basis in bases],
            )

        _, conflict = load("dnp3_split_conflict", "conflict")
        (region,) = [r for r in conflict["observations"] if r["status"] == "conflicting"]
        self.assertEqual(highlights(conflict, region), [("6", 62, "b7"), ("7", 62, "b6")])
        self.assertFalse(any(f["role"] == "response" for f in conflict["fields"]))
        self.assertEqual(conflict["undecoded"][0]["reason"], "conflicting_capture_bytes")
        load("dnp3_split_gap", "gap")
        job, duplicate = load("dnp3_split_valid", "duplicate")
        check = dict(
            job=job,
            bundle_sha256=duplicate["bundle_sha256"],
            bases=bases,
            references=[duplicate["pairing"]["reference"]],
        )
        status, answer = self.request("/api/bundles/check", check)
        self.assertEqual(status, 200, answer)
        self.assertCountEqual(
            [(row["basis"], row["outcome"]) for row in answer["results"]],
            [(basis, "verified") for basis in bases],
        )
        check["references"].append("e" * 64)
        status, answer = self.request("/api/bundles/check", check)
        self.assertEqual(status, 400)
        self.assertEqual(set(answer), {"error"})

    def test_bundle_and_typed_check_use_the_completed_jobs_bound_source(self):
        job = self.bundle_job()
        self.assertTrue(self.request("/api/config")[1]["bundle_available"])
        stub = self.root / "stub.py"
        stub.write_text(BUNDLE_STUB, encoding="utf-8")
        commands = []

        def launch(command, **kwargs):
            commands.append(command)
            return execute([command[0], "-B", str(stub), *command[1:]], **kwargs)

        mapping = self.root / "operator.json"
        mapping.write_bytes(b"{}")
        pin = transactions.configure_map(mapping, "tap")
        self.manager.register_map = pin
        claim = {"reference": "c" * 64, "asserted_value": 0xABCD, "asserted_status": "observed"}
        with patch("tools.desktop.transactions.execute", side_effect=launch):
            for omit, mapped in ((True, False), (False, True), (False, False)):
                data = {"job": job, "payload_bytes_omitted": omit}
                if mapped:
                    data["register_map_sha256"] = pin.sha256
                status, result = self.request("/api/bundles", data)
                self.assertEqual(status, 200, result)
                row = result["bundles"][0]
                self.assertIs(row["payload_bytes_omitted"], omit)
                self.assertEqual(commands[-1][2], str(self.source.resolve()))
                self.assertEqual("--omit-payload" in commands[-1], omit)
                self.assertEqual("--register-map" in commands[-1], mapped)
                checks = dict(
                    data,
                    bundle_sha256=row["bundle_sha256"],
                    bases=["source_records"],
                    claims=[claim],
                    references=[claim["reference"]],
                )
                status, result = self.request("/api/bundles/check", checks)
                self.assertEqual(status, 200, result)
                self.assertEqual(result["results"][0]["outcome"], "verified")
                self.assertEqual("--omit-payload" in commands[-1], omit)
                self.assertEqual("--register-map" in commands[-1], mapped)
                request_path = Path(commands[-1][-1])
                self.assertEqual(request_path.parent, self.manager.path(job))
                self.assertFalse(request_path.exists())
            mapping.write_bytes(b"[]")
            for route, body in (("/api/bundles", data), ("/api/bundles/check", checks)):
                self.assertEqual(
                    self.request(route, dict(body, register_map_sha256=pin.sha256)),
                    (400, {"error": "source_mismatch (register_map_sha256)"}),
                )
            # A failed verifier might have emitted a prefix. Never send it to the caller.
            checks["bundle_sha256"] = "f" * 64
            self.assertEqual(
                self.request("/api/bundles/check", checks),
                (400, {"error": "limit_exceeded (references_per_request)"}),
            )
            self.assertFalse(Path(commands[-1][-1]).exists())
            self.assertFalse(self.manager.budget.reservations)
            with patch("tools.desktop.transactions.OUTPUT_BYTES", 32):
                self.assertEqual(
                    self.request("/api/bundles", data),
                    (400, {"error": "bundle engine output_limit"}),
                )
            # Same length, different bytes. The producer receives the job's original hash.
            changed = bytearray(self.source.read_bytes())
            changed[-1] ^= 1
            self.source.write_bytes(changed)
            self.assertEqual(
                self.request("/api/bundles", data),
                (400, {"error": "source_mismatch (source_sha256)"}),
            )

    def test_bundle_rejects_unbound_jobs_and_untyped_or_oversized_requests(self):
        job = self.bundle_job()
        build = "/api/bundles"
        check = build + "/check"
        data = {"job": job}
        claims = dict(data, bundle_sha256="a" * 64)
        with patch("tools.desktop.transactions.execute") as launch:
            self.assertEqual(self.request(build, data, auth=False)[0], 403)
            self.assertEqual(
                self.request(build, data, headers={"Origin": "https://other.invalid"})[0], 403
            )
            self.assertEqual(self.request(build + "?job=" + job)[0], 400)
            for path, body in [
                (build, dict(data, capture="test.pcap")),
                (build, dict(data, payload_bytes_omitted=1)),
                (check, dict(claims, request="../file")),
                (check, dict(claims, bases=["other"])),
                (check, dict(claims, references=["invalid"])),
                (check, dict(claims, claims=["free text"])),
                (
                    check,
                    dict(
                        claims,
                        claims=[
                            {
                                "reference": "c" * 64,
                                "asserted_value": [],
                                "asserted_status": "observed",
                            }
                        ],
                    ),
                ),
            ]:
                self.assertEqual(self.request(path, body)[0], 400, body)
            self.assertEqual(
                self.request(check, claims, headers={"Content-Length": str((1 << 20) + 1)}),
                (400, {"error": "request body budget"}),
            )
            with patch.object(self.manager, "status", return_value={"state": "running"}):
                self.assertEqual(self.request(build, data)[0], 400)
            with patch("tools.desktop.transactions.SOURCE_BYTES", 1):
                self.assertEqual(
                    self.request(build, data), (400, {"error": "bundle source byte budget"})
                )
            with self.manager.research_lock:
                self.assertEqual(self.request(build, data)[0], 400)
            with patch.object(self.manager.budget, "limit", 1):
                self.assertEqual(self.request(check, claims)[0], 400)
            self.assertFalse(list(self.manager.path(job).glob("check-*.json")))
            self.manager.bundle_engine = None
            self.assertEqual(self.request(build, data)[0], 400)
            launch.assert_not_called()
        self.assertFalse(self.manager.budget.reservations)

    def test_missing_token_denied(self):
        self.assertEqual(self.request("/api/config", auth=False)[0], 403)

    def test_non_ascii_token_denied_and_valid_request_still_works(self):
        status, data = self.request("/api/config", headers={"Authorization": "Bearer \xff"})
        self.assertEqual(status, 403)
        self.assertEqual(data, {"error": "session authorization required"})
        self.assertEqual(self.request("/api/config")[0], 200)

    def test_malformed_interpretation_returns_400_before_valid_import(self):
        job = self.job()
        valid = container_normalize(self.source)
        malformed = copy.deepcopy(valid)
        malformed["source"] = None
        status, data = self.request("/api/research/import", dict(job=job, interpretation=malformed))
        self.assertEqual(status, 400)
        self.assertEqual(data, {"error": "source identity required"})
        status, data = self.request("/api/research/import", dict(job=job, interpretation=valid))
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "IMPORTED_UNTRUSTED_INTERPRETATION")

    def test_wrong_host_denied(self):
        self.assertEqual(self.request("/api/config", headers={"Host": "attacker.invalid"})[0], 403)

    def test_cross_origin_denied(self):
        self.assertEqual(
            self.request("/api/config", headers={"Origin": "https://attacker.invalid"})[0], 403
        )

    def test_local_config(self):
        status, v = self.request("/api/config")
        self.assertEqual(status, 200)
        self.assertFalse(v["engine_available"])
        self.assertFalse(v["bundle_available"])
        self.assertIsNone(v["register_map"])

    def test_traversal_rejected(self):
        self.assertEqual(
            self.request(
                "/api/start", dict(capture="../secret", mode="container", profile="ics-full")
            )[0],
            400,
        )

    def test_no_implicit_native_fallback(self):
        self.assertEqual(
            self.request("/api/start", dict(capture="test.pcap", mode="rust", profile="ics-full"))[
                0
            ],
            400,
        )

    def test_status_retries_transient_state_file_permission_error(self):
        job = self.job()
        calls = []

        def transient_denial(path, limit):
            if not calls:
                calls.append(path)
                raise PermissionError("simulated Windows sharing violation")
            return read_json(path, limit)

        with patch("tools.desktop.server.read_json", side_effect=transient_denial):
            status, data = self.request("/api/status?job=" + job)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["id"], job)
        self.assertEqual(len(calls), 1)

    def test_jobs_retries_transient_state_file_permission_error(self):
        job = self.job()
        calls = []

        def transient_denial(path, limit):
            if not calls:
                calls.append(path)
                raise PermissionError("simulated Windows sharing violation")
            return read_json(path, limit)

        with patch("tools.desktop.server.read_json", side_effect=transient_denial):
            status, data = self.request("/api/jobs")
        self.assertEqual(status, 200, data)
        self.assertIn(job, [item["id"] for item in data["jobs"]])
        self.assertEqual(len(calls), 1)

    def test_internal_state_permission_is_redacted_503_not_authorization_403(self):
        job = self.job()
        with patch(
            "tools.desktop.server.read_workspace_state",
            side_effect=WorkspaceStateUnavailable(r"C:\private\state.json"),
        ):
            status, data = self.request("/api/status?job=" + job)
        self.assertEqual(status, 503)
        self.assertEqual(data, {"error": "workspace state temporarily unavailable"})

    def test_workspace_state_permission_retry_exhaustion_is_bounded(self):
        attempted = []

        def denied(path, limit):
            attempted.append(path)
            raise PermissionError(r"C:\private\state.json")

        with (
            patch("tools.desktop.server.read_json", side_effect=denied),
            patch("tools.desktop.server.time.sleep") as sleep,
        ):
            with self.assertRaises(WorkspaceStateUnavailable) as raised:
                read_workspace_state("unavailable-state.json", attempts=4, retry_delay=0.01)
        self.assertEqual(len(attempted), 4)
        self.assertEqual(sleep.call_count, 3)
        self.assertEqual(str(raised.exception), "workspace state temporarily unavailable")
        self.assertNotIn("private", str(raised.exception))

    def test_real_worker_query_and_hex(self):
        job = self.job()
        status, d = self.request("/api/query?job=" + job + "&kind=packet.observed")
        self.assertEqual(status, 200)
        self.assertEqual(len(d["rows"]), 1)
        status, p = self.request("/api/packet?job=" + job + "&frame=1")
        self.assertEqual(status, 200)
        self.assertTrue(p["packet_hash_checked"])

    def test_catalog_and_audit(self):
        self.assertEqual(self.request("/api/audit")[1]["maintenance_status"], "PASS")

    def test_catalog_is_announced_and_served(self):
        self.assertIs(self.request("/api/config")[1]["research_catalog_available"], True)
        status, catalog = self.request("/api/catalog")
        self.assertEqual(status, 200)
        self.assertEqual(catalog["schema"], "pcap-evidence.research-catalog.v1")
        self.assertEqual(len(catalog["cases"]), self.request("/api/audit")[1]["case_count"])

    def test_server_runs_without_the_research_catalog(self):
        manager = Manager(self.captures, self.root / "second-workspace")
        server = Server(("127.0.0.1", 0), manager, research_root=self.root / "no-checkout")
        server.server_close()
        manager.close()
        self.assertIsNone(server.research_catalog())

        self.server.research_root = self.root / "no-checkout"
        self.assertIs(self.request("/api/config")[1]["research_catalog_available"], False)
        for path in ("/api/catalog", "/api/audit"):
            status, reply = self.request(path)
            self.assertEqual(status, 400)
            self.assertEqual(reply, {"error": "research catalog is not part of this installation"})
        # Everything that does not read the catalog still works, the comparison adapters included.
        job = self.job()
        self.assertEqual(self.request("/api/overview?job=" + job)[0], 200)
        status, run = self.request("/api/research/run", dict(job=job, adapter="container"))
        self.assertEqual((status, run["status"]), (200, "PASS"))
        status, page = self.request("/api/research/list?job=" + job)
        self.assertEqual((status, len(page["interpretations"])), (200, 1))

    def fetch(self, path):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        conn.request("GET", path)
        reply = conn.getresponse()
        result = (reply.status, reply.getheader("Content-Type"), reply.read())
        conn.close()
        return result

    def test_page_files_are_served_without_a_token_and_nothing_else_is(self):
        checked_in = {p.name for p in WEB.iterdir() if not p.name.endswith(".test.mjs")}
        self.assertEqual(set(STATIC.values()), checked_in)
        types = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
            ".mjs": "text/javascript; charset=utf-8",
        }
        for path, name in STATIC.items():
            with self.subTest(path=path):
                status, content_type, body = self.fetch(path)
                self.assertEqual(status, 200)
                self.assertEqual(content_type, types[Path(name).suffix])
                self.assertEqual(body, (WEB / name).read_bytes())
        for path in (
            "/app.test.mjs",
            "/model.test.mjs",
            "/index.html",
            "/missing.mjs",
            "/web/app.js",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.fetch(path)[0], 400)

    def test_every_file_the_page_refers_to_is_served(self):
        page = (WEB / "index.html").read_text(encoding="utf-8")
        referenced = set(re.findall(r'(?:src|href)="([^"]+)"', page))
        self.assertEqual(
            referenced,
            {
                "/app.js",
                "/style.css",
                "/transactions.css",
                "/investigator.css",
                "/workbench.css",
                "/display.css",
                "/decoded-fields.css",
            },
        )
        for name in STATIC.values():
            if name.endswith((".js", ".mjs")):
                source = (WEB / name).read_text(encoding="utf-8")
                imports = re.findall(r"^import [^;]*? from '([^']+)';$", source, flags=re.M | re.S)
                self.assertTrue(imports or name != "app.js")
                referenced.update("/" + target.removeprefix("./") for target in imports)
        self.assertEqual(referenced - set(STATIC), set())
        self.assertEqual(set(STATIC) - referenced, {"/"})

    def test_research_compare_export_verified(self):
        job = self.job()
        _, a = self.request("/api/research/run", dict(job=job, adapter="container"))
        self.assertEqual(a["status"], "PASS")
        b = container_normalize(self.source)
        b["producer"]["id"] = "deliberately-altered-test"
        b["producer"]["origin"] = "manual_research"
        b["observations"][1]["value"]["sha256"] = "f" * 64
        _, r = self.request("/api/research/import", dict(job=job, interpretation=b))
        self.assertEqual(r["status"], "IMPORTED_UNTRUSTED_INTERPRETATION")
        _, diff = self.request("/api/research/compare", dict(job=job, left=a["id"], right=r["id"]))
        self.assertEqual(diff["first_semantic_divergence"]["layer"], "packet_bytes")
        self.assertEqual(
            self.request("/api/research/export", dict(job=job, left=a["id"], right=r["id"]))[0], 400
        )
        _, e = self.request(
            "/api/research/export",
            dict(job=job, left=a["id"], right=r["id"], include_raw_capture=True),
        )
        code, data = self.request(
            "/api/research/download?job=" + job + "&name=" + e["name"], raw=True
        )
        self.assertEqual(code, 200)
        out = self.root / "export.zip"
        out.write_bytes(data)
        self.assertEqual(verify(out)["status"], "PASS")

    def test_workspace_exclusive(self):
        with self.assertRaises(FileExistsError):
            Manager(self.captures, self.root / "workspace")

    @unittest.skipUnless(os.name == "posix", "process-group cancellation tested on POSIX")
    def test_cancel_owns_worker_group_and_keeps_source(self):
        self.source.write_bytes(pcap([packet(b"test", "udp") for _ in range(20000)]))
        before = self.source.read_bytes()
        _, j = self.request(
            "/api/start", dict(capture="test.pcap", mode="container", profile="ics-full")
        )
        code, s = self.request("/api/cancel", dict(job=j["id"]))
        self.assertEqual(code, 200)
        self.assertIn(s["state"], {"cancelled", "complete"})
        self.assertEqual(self.source.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
