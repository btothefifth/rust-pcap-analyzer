"""A moved desktop tree can replay a rotated capture without the build checkout."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts import demo, stage_desktop
from tools.desktop.investigation.common import Problem
from tools.tests import ROOT
from tools.tests.native import binary


class DesktopStage(unittest.TestCase):
    def test_native_binary_names_and_portable_preflight(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for windows, suffix in ((False, ""), (True, ".exe")):
                programs = {
                    name: path
                    for name, path in stage_desktop.sources(ROOT, root, windows=windows)
                    if name.startswith("bin/")
                }
                self.assertEqual(
                    programs["bin/pcap-product" + suffix], root / ("pcap-product" + suffix)
                )
                self.assertEqual(
                    set(programs), {"bin/" + n + suffix for n in stage_desktop.PROGRAMS}
                )
            (root / "subdir").mkdir()
            (root / "subdir" / "capture").write_bytes(bytes(8193))
            self.assertGreaterEqual(demo.portable_usage([root]), 8193)

    def test_relocated_installation_and_tampering(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stage = root / "new"
            receipt = stage_desktop.stage(ROOT, binary().parent, stage)
            with self.assertRaises(FileExistsError):
                stage_desktop.stage(ROOT, binary().parent, stage)
            moved = stage.rename(root / "offline investigation")
            pin = receipt["manifest_sha256"]
            self.assertEqual(stage_desktop.verify(moved, pin), receipt)
            with self.assertRaisesRegex(Problem, "package_pin"):
                stage_desktop.verify(moved, "0" * 64)
            self.assertFalse((moved / "tools/tests").exists())
            self.assertTrue((moved / "desktop/web/index.html").is_file())
            home = root / "home"
            home.mkdir()
            source = root / "captures"
            shutil.copytree(ROOT / "fixtures/rotated/modbus", source)
            expected = json.loads((source / "expected.json").read_bytes())["sessions"]["target"]

            def run(module, *args):
                return subprocess.run(
                    [sys.executable, "-EBS", "-m", module, *args],
                    cwd=moved,
                    env={"HOME": str(home), "PATH": "/usr/bin:/bin", "TMPDIR": folder},
                    stdout=subprocess.PIPE,
                    check=True,
                    timeout=40,
                ).stdout

            run("tools.desktop.server", "--help")

            def call(op, **request):
                return json.loads(
                    run(
                        "tools.desktop.workspace",
                        "--bin-dir",
                        "bin",
                        "--workspace",
                        root / "ws",
                        "--capture-root",
                        source,
                        "--disk-bytes",
                        "536870912",
                        op,
                        json.dumps(request),
                    )
                )

            call("init")
            call("import", path="chain.json")
            snapshot = call("refresh")["snapshot"]
            rows = call("query", snapshot=snapshot)["sessions"]
            (target,) = [r for r in rows if r["identity"] == expected["identity"]]
            job = call("run-job", snapshot=snapshot, link=target["link"])
            self.assertEqual(job["state"], "complete")
            self.assertEqual(
                call("verify-job", snapshot=snapshot, key=job["key"])["reproduction"], "reproduced"
            )
            copied = json.loads(
                run("tools.desktop.backup", root / "ws", root / "copy", "--bin-dir", "bin")
            )
            self.assertEqual(copied["current_snapshot"], snapshot)
            self.assertEqual(stage_desktop.verify(moved, pin), receipt)
            script = moved / "desktop/web/app.js"
            script.write_bytes(script.read_bytes() + b" ")
            with self.assertRaisesRegex(Problem, "package_mismatch"):
                stage_desktop.verify(moved, pin)
            script.unlink()
            script.symlink_to(ROOT / "desktop/web/app.js")
            with self.assertRaisesRegex(Problem, "package_file"):
                stage_desktop.verify(moved, pin)
