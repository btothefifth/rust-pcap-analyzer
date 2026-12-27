"""A network whose devices listen on other ports than usual."""

import json
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tools.desktop.investigation import service_ports
from tools.desktop.investigation.common import Problem, digest
from tools.tests import stations, test_baseline
from tools.tests.captures import Plant, Site, register_map
from tools.tests.native import binary
from tools.tests.test_parts import pages, small

PORTS = dict(modbus=[502, 5020], dnp3=[20000, 20100])


def plant(service=5020, polls=30):
    built = Plant().connect("a", service=service)
    for n in range(polls):
        built.at(1 + n).read("a", n, 1000 + n)
    return built.close("a")


class ServicePorts(unittest.TestCase):
    def test_what_a_request_can_ask_for(self):
        self.assertIsNone(service_ports.checked({}))
        self.assertIsNone(service_ports.checked(dict(modbus=[502])))
        ports = service_ports.checked(dict(modbus=[5020, 502, 502]))
        self.assertEqual(ports, dict(dnp3=[20000], iec104=[2404], modbus=[502, 5020]))
        self.assertEqual(service_ports.options(None), [])
        self.assertIn("502,5020", service_ports.options(ports))
        for wrong in (
            [],
            dict(http=[80]),
            dict(modbus=502),
            dict(modbus="502"),
            dict(modbus=[]),
            dict(modbus=[0]),
            dict(modbus=[65536]),
            dict(modbus=[True]),
            dict(modbus=[2404]),
            dict(modbus=list(range(1, 128))),
        ):
            with self.subTest(wrong=wrong), self.assertRaises(Problem) as caught:
                service_ports.checked(wrong)
            self.assertEqual(caught.exception.code, "invalid_request")

    def test_a_search_names_the_values_of_a_device_on_another_port(self):
        site = Site(self, {("x.pcap", "x"): plant()})
        before = site.pin
        self.assertEqual(
            {row["association"] for row in pages(site, relation="items")} - {"none"}, set()
        )
        site.pin = site.call("refresh", dict(ports=PORTS))["snapshot"]
        self.assertNotEqual(site.pin, before)
        for size in (20, 500):
            with self.subTest(size=size), small(size):
                rows = pages(site, relation="items")
                self.assertEqual(
                    [(row["address"], row["value"], row["association"]) for row in rows],
                    [(n, 1000 + n, "verified") for n in range(30)],
                )
        # They stay, and going back is a snapshot like any other.
        self.assertEqual(site.call("refresh", {})["snapshot"], site.pin)
        for wrong in ([], 0, False, ""):
            with self.subTest(wrong=wrong), self.assertRaises(Problem):
                site.call("refresh", dict(ports=wrong))
        self.assertEqual(site.call("refresh", dict(ports=None))["snapshot"], before)
        self.assertEqual(site.call("status", {})["ports"], service_ports.USUAL)
        # The status can still be asked for if the snapshot is damaged.
        snapshots = site.workspace.repo.path / "snapshots"
        (snapshots / before).write_text("{}")
        self.assertEqual(site.call("status", {})["ports"], service_ports.USUAL)
        # Nothing but its own record tells of other ports.
        self.assertEqual(site.call("refresh", dict(ports=PORTS))["snapshot"], site.pin)
        (snapshots / site.pin).write_text("{}")
        self.assertIsNone(site.call("status", {})["ports"])

    def test_stations_on_other_ports_have_points(self):
        built = Plant().connect("a", service=20100).connect("b", service=2500)
        point, at = stations.points(30, 2, 7, b"\1\2\0"), stations.at(9) + b"\5\0\0"
        for n in range(20):
            built.at(1 + n).send("a", 1, stations.dnp3(129, point))
            built.send("b", 1, stations.iec104(n, 0, 11, 3, at))
        site = Site(self, {("x.pcap", "x"): built.close("a").close("b")})
        for ports in (None, dict(dnp3=[20100], iec104=[2404, 2500])):
            site.pin = site.call("refresh", dict(ports=ports))["snapshot"]
            for size in (10, 500):
                with self.subTest(ports=ports, size=size), small(size):
                    self.assertEqual(len(pages(site, relation="points")), 40)

    def test_a_case_and_a_link_keep_the_ports(self):
        site = Site(self, {("x.pcap", "x"): plant()})
        site.pin = site.call("refresh", dict(ports=PORTS))["snapshot"]
        with small(20):
            row = site.search(where=dict(value=1015))["rows"][0]
        named = dict(bundle_sha256=row["bundle_sha256"])
        opened = site.call("open-job", dict(snapshot=site.pin, key=row["analysis_key"], **named))
        link = opened["link"]
        self.assertGreater(int(link["part"]["first"]), 1)
        # A session is told as its capture says it.
        receipt = site.call("evidence-export", dict(snapshot=site.pin, format="json"))
        read = dict(sha256=receipt["sha256"], format="json")
        told = site.call("read-evidence-export", read)["rows"]
        (session,) = (row for row in told if row["kind"] == "session")
        self.assertNotIn("ports", session["record"])
        self.assertEqual(session["link"]["record_sha256"], digest(session["record"]))
        token = dict(snapshot=site.pin, link=session["link"])
        self.assertNotIn("ports", site.call("resolve-evidence-link", token)["session"])
        chosen = dict(link=link, analysis_key=row["analysis_key"], **named)
        case = site.call(
            "case-export", dict(snapshot=site.pin, include_raw_bytes=True, selections=[chosen])
        )
        proof = site.call(
            "case-verify", dict(pin=case["pin"], manifest_sha256=case["manifest_sha256"])
        )
        self.assertEqual(proof["findings"][0]["reproduction"], "reproduced")
        self.assertEqual(proof["findings"][0]["declared_ports"], service_ports.checked(PORTS))

    def test_a_case_cannot_name_ports_that_no_program_takes(self):
        whole = service_ports.checked(PORTS)
        self.assertTrue(service_ports.sound({}))
        self.assertTrue(service_ports.sound(dict(ports=whole)))
        for wrong in (None, "x", {}, PORTS, service_ports.USUAL, whole | dict(iec104=[502])):
            with self.subTest(wrong=wrong):
                self.assertFalse(service_ports.sound(dict(ports=wrong)))
        site = Site(self, {("x.pcap", "x"): plant()})
        site.pin = site.call("refresh", dict(ports=PORTS))["snapshot"]
        row = site.search(relation="items")["rows"][0]
        named = dict(bundle_sha256=row["bundle_sha256"])
        opened = site.call("open-job", dict(snapshot=site.pin, key=row["analysis_key"], **named))
        chosen = dict(link=opened["link"], analysis_key=row["analysis_key"], **named)
        request = dict(snapshot=site.pin, include_raw_bytes=True, selections=[chosen])
        case = site.call("case-export", request)
        known = dict(pin=case["pin"], manifest_sha256=case["manifest_sha256"])
        site.call("case-verify", known)
        with patch.object(service_ports, "sound", return_value=False):
            with self.assertRaises(Problem) as caught:
                site.call("case-verify", known)
        self.assertEqual(caught.exception.artifact, "snapshot.json")

    def test_the_program_refuses_a_port_of_two_protocols(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        source = folder / "x.pcap"
        source.write_bytes(plant().pcap())
        named = ["--object-key", "x", "--object-version", "1"]
        subprocess.run(
            [binary("pcap-index"), "build", source, folder / "i", *named],
            check=True,
            capture_output=True,
        )
        (run,) = (folder / "i/runs").iterdir()
        with (run / "sessions.ndjson").open() as lines:
            session = json.loads(next(lines))["identity"]
        for ports, code in (("502,5020", 0), ("502,2404", 2)):
            with self.subTest(ports=ports):
                argv = [binary("pcap-session"), "parts", run, source, session]
                done = subprocess.run([*argv, "--modbus-port", ports], capture_output=True)
                self.assertEqual(done.returncode, code, done.stderr)

    def test_a_recorder_can_name_too_many(self):
        more = dict(modbus=list(range(3000, 3128)))
        with self.assertRaises(Problem) as caught:
            service_ports.joined(service_ports.USUAL, more)
        self.assertEqual(caught.exception.code, "too_many_ports")
        with self.assertRaises(Problem) as caught:
            service_ports.joined(service_ports.USUAL, dict(dnp3=[502]))
        self.assertEqual(caught.exception.code, "port_of_two_protocols")

    def test_a_timeline_and_a_baseline_know_the_device(self):
        model = register_map()
        model["maps"][0]["server"]["port"] = 5020
        built = test_baseline.polling(service=5020)
        site = Site(self, {("x.pcap", "local"): test_baseline.in_order(built)}, model=model)
        rules = test_baseline.rule_set()
        run = site.call("baseline-run", dict(snapshot=site.pin, rules=rules))
        self.assertIn("message_role_unknown", str(run))
        site.pin = site.call("refresh", dict(ports=PORTS))["snapshot"]
        run = site.call("baseline-run", dict(snapshot=site.pin, rules=rules))
        self.assertNotIn("message_role_unknown", str(run))
        self.assertIn("'port': 5020", str(run))
        report = site.call("timeline", dict(snapshot=site.pin))
        self.assertIn("change_observed", {row["status"] for row in report["rows"]})


if __name__ == "__main__":
    unittest.main()
