"""The offline demo crosses the real CLI, guarded HTTP and the field renderer."""

import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path

from tools.tests import ROOT
from tools.tests.native import require_binary

# Python audit hooks are process-wide and cannot be removed. Run the demo in
# its own interpreter, installing this hook at startup there and in each Python
# child. Count launches too, so losing PYTHONPATH cannot silently skip a hook.
AUDIT = """
import os
import sys

log = os.path.join(os.path.dirname(__file__), "connections")

def record(event):
    with open(log, "a", encoding="ascii") as f:
        f.write(event + "\\n")

def audit(event, args):
    if event == "socket.connect":
        port = os.environ.get("DEMO_PORT")
        if not port or args[1] != ("127.0.0.1", int(port)):
            record("blocked")
            raise PermissionError("outside demo loopback")
        record("loopback")
    elif event == "subprocess.Popen":
        if os.path.basename(os.fsdecode(args[0])).startswith("python"):
            record("python")

sys.addaudithook(audit)
record("started")
"""

MODES = ("modbus", "dnp3")
LIMIT = 8 << 20


def command(*args, data=None, timeout=30, **options):
    result = subprocess.run(
        args, input=data, capture_output=True, check=False, timeout=timeout, **options
    )
    if result.returncode:
        raise AssertionError(f"{args[0]} failed ({result.returncode}): {result.stderr[-2000:]!r}")
    return result.stdout


class InvestigatorDemo(unittest.TestCase):
    def test_no_rust_socket_clients_or_listeners(self):
        sockets = re.compile(rb"\b(?:TcpStream|UdpSocket|TcpListener)\b")
        for source in (ROOT / "crates").rglob("*.rs"):
            self.assertIsNone(sockets.search(source.read_bytes()), source)

    def test_offline_demo(self):
        engine = require_binary(self, "pcap-product.exe" if os.name == "nt" else "pcap-product")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            home = root / "home"
            home.mkdir()
            outside = root / "independent cwd"
            outside.mkdir()
            for mode in MODES:
                shutil.copytree(ROOT / "fixtures/rotated" / mode, root / "captures" / mode)
            (root / "sitecustomize.py").write_text(AUDIT, encoding="utf-8")
            # No inherited service credentials, user site packages or model configuration.
            env = {
                "HOME": str(home),
                "PATH": os.environ["PATH"],
                "TMPDIR": str(root),
                "PYTHONPATH": os.pathsep.join((str(root), str(ROOT))),
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONNOUSERSITE": "1",
            }
            command(
                sys.executable, "-m", __name__, engine.resolve(), cwd=outside, env=env, timeout=110
            )
            events = (root / "connections").read_text(encoding="ascii").splitlines()
            self.assertNotIn("blocked", events)
            self.assertIn("loopback", events)
            self.assertGreater(events.count("python"), 0)
            self.assertEqual(events.count("started"), 1 + events.count("python"))

    def exercise(self, engine):
        # Import the desktop service only after the child installed its hook.
        from tools.desktop.server import Manager, Server

        root = Path.cwd().parent
        self.assertNotIn(ROOT, Path.cwd().parents)
        self.assertEqual(list(Path.home().iterdir()), [])
        captures = root / "captures"
        workspace = root / "workspace"
        self.cli = [
            sys.executable,
            "-m",
            "tools.desktop.workspace",
            "--workspace",
            workspace,
            "--capture-root",
            captures,
            "--bin-dir",
            engine.parent,
        ]
        self.run_cli("init")
        for mode in MODES:
            self.run_cli("import", {"path": f"{mode}/chain.json"})
        view = self.run_cli("refresh")
        self.assertEqual(len(view["inputs"]), 2)
        self.assertEqual({entry["head"] for entry in view["inputs"]}, {2})
        self.snapshot = view["snapshot"]
        self.assertRegex(self.snapshot, "^[a-f0-9]{64}$")
        first = {mode: self.inspect_session(mode, self.run_cli) for mode in MODES}

        # The previous CLI has released exclusive ownership before this restart.
        with (
            closing(Manager(captures, workspace, engine=engine, disk_budget=1 << 30)) as manager,
            Server(("127.0.0.1", 0), manager) as server,
        ):
            self.server = server
            os.environ["DEMO_PORT"] = str(server.server_address[1])
            thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
            thread.start()
            try:
                status = self.request("status")
                self.assertEqual(status["snapshot"], self.snapshot)
                for mode in MODES:
                    second = self.inspect_session(mode, self.request)
                    self.assertEqual(first[mode], second)
            finally:
                server.shutdown()
                thread.join(5)
                del os.environ["DEMO_PORT"]

    def run_cli(self, operation, body=None):
        return json.loads(command(*self.cli, operation, json.dumps(body or {})))

    def request(self, operation, body=None):
        headers = {
            "Authorization": "Bearer " + self.server.token,
            "Origin": self.server.origin,
            "Content-Type": "application/json",
        }
        with closing(http.client.HTTPConnection(*self.server.server_address, timeout=20)) as client:
            client.request("POST", "/api/workspace/" + operation, json.dumps(body or {}), headers)
            response = client.getresponse()
            raw = response.read(LIMIT + 1)
            self.assertLessEqual(len(raw), LIMIT)
            self.assertEqual(response.status, 200, raw[:500])
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
        if operation == "open":
            command("node", ROOT / "desktop/web/workspace-dom.test.mjs", self.mode, data=raw)
        return json.loads(raw)

    def inspect_session(self, mode, invoke):
        self.mode = mode
        oracle = Path.cwd().parent / "captures" / mode / "expected.json"
        target = json.loads(oracle.read_bytes())["sessions"]["target"]
        query = {
            "snapshot": self.snapshot,
            "scope": target["scope"],
            "time_ns": ["1700000000000000000", "1700000001000000000"],
            "tuple": [
                f"{target[role]['address']}:{target[role]['port']}"
                for role in ("initiator", "responder")
            ],
            "transport": "tcp",
        }
        page = invoke("query", query)
        self.assertEqual(page["snapshot"], self.snapshot)
        self.assertEqual(page["pending"], [])
        self.assertIsNone(page["next_cursor"])
        (row,) = page["sessions"]
        self.assertEqual(row["identity"], target["identity"])
        self.assertEqual(row["members"], [1, 2])
        self.assertEqual(int(row["frame_count"]), len(target["packets"]))
        link = row["link"]
        self.assertEqual(
            link, dict(snapshot=self.snapshot, input=row["input"], session=row["identity"])
        )
        selection = dict(snapshot=self.snapshot, link=link)
        opened = invoke("open", selection)
        self.assertEqual(opened["link"], link)
        self.assertEqual(opened["snapshot"], self.snapshot)
        self.assertEqual(opened["verification"], "record_verified")
        (bundle,) = opened["bundles"]
        self.assertEqual(bundle["snapshot_sha256"], self.snapshot)
        name = "read_start_zero_based" if mode == "modbus" else "iin"
        (field,) = [f for f in bundle["fields"] if f["name"] == name]
        self.assertEqual(field["value"], 0xABCD if mode == "modbus" else 0x0890)
        self.assertEqual(len(field["witnesses"]), 2)
        check = {
            **selection,
            "bundle_sha256": bundle["bundle_sha256"],
            "references": [field["reference"]],
            "bases": ["stored_bundle", "source_records", "reproduced_derivation"],
        }
        verified = invoke("evidence", check)
        self.assertEqual(verified["snapshot"], self.snapshot)
        self.assertCountEqual(
            [(r["reference"], r["basis"], r["outcome"]) for r in verified["results"]],
            [(field["reference"], basis, "verified") for basis in check["bases"]],
        )
        return (check, sorted(ref["sha256"] for ref in bundle["references"]), verified)


if __name__ == "__main__":
    InvestigatorDemo().exercise(Path(sys.argv[1]))
