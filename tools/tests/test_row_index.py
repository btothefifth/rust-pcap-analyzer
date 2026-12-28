"""The rows that one native program makes are those of the full evidence.

A search keeps rows without evidence. So there are two readings of the same packets: this
program, and the replay with its bundles, which the Python side checks and makes rows from."""

import json
import random
import struct
import tempfile
import unittest
from contextlib import contextmanager
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts.fixture_builder import ethernet, ipv4, modbus_adu
from tools.desktop.investigation import (
    case_writer,
    drilldown,
    helpers,
    integrity,
    job_key,
    quality_evidence,
    row_index,
    semantic_search,
    transaction_store,
)
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.tests import ROOT, stations
from tools.tests.captures import ACK, CLIENT, RST, SERVER, Plant, Site, register, register_map
from tools.tests.test_helpers import plant as devices
from tools.tests.test_long_views import damaged
from tools.tests.test_parts import late, small
from tools.tests.test_parts import plant as polls

SEEDS = range(6)


def pdu(rng):
    """A request and its reply. Some are wrong, and some are not Modbus at all."""
    at, count = rng.choice([0, 98, 100, 101, 65535]), rng.choice([1, 2, 3, 7, 8, 9, 16])
    values = [rng.choice([0, 1, 1000, 40000, 65535]) for _ in range(count)]
    words = struct.pack(f">{count}H", *values)
    bits = bytes(rng.randrange(256) for _ in range((count + 7) // 8))
    spare = count % 8
    if spare and rng.random() < 0.8:
        bits = bits[:-1] + bytes([bits[-1] & (1 << spare) - 1])
    head, one = struct.pack(">HH", at, count), struct.pack(">HH", at, rng.randrange(65536))
    ask, tell = rng.choice(
        [
            (b"\1" + head, bytes([1, len(bits)]) + bits),
            (b"\2" + head, bytes([2, len(bits)]) + bits),
            (b"\3" + head, bytes([3, len(words)]) + words),
            (b"\4" + head, bytes([4, len(words)]) + words),
            (b"\5" + one[:2] + rng.choice([b"\xff\0", b"\0\0", b"\1\1"]),) * 2,
            (b"\6" + one,) * 2,
            (b"\x0f" + head + bytes([len(bits)]) + bits, b"\x0f" + head),
            (b"\x10" + head + bytes([len(words)]) + words, b"\x10" + head),
            (b"\x16" + one + b"\0\xff",) * 2,
            (b"\x17" + head + head + bytes([len(words)]) + words, bytes([23, len(words)]) + words),
            (b"\x18" + one[:2], b"\x18" + struct.pack(">HH", len(words) + 2, count) + words),
            (b"\x2b\x0e\1\0", b"\x2b\x0e\1\1\0\0\1\0\4demo"),
            (b"\x08\0\0ab", b"\x08\0\0ab"),
            (b"\x07", b"\x07\x55"),
            (b"\x41xyz", b"\x41"),
        ]
    )
    if rng.random() < 0.15:
        tell = bytes([ask[0] | 0x80, rng.choice([1, 2, 3, 4, 11, 200])])
    if rng.random() < 0.08:
        tell = tell[: rng.randrange(1, len(tell) + 1)] + rng.choice([b"", b"\0"])
    if rng.random() < 0.05:
        ask += b"\7"
    return ask, tell


def wild(seed, exchanges=60):
    """Connections of all kinds, with much that is lost, repeated, late, wrong or cut."""
    rng = random.Random(seed)
    built = Plant(vlans=rng.choice([(), (20,), (5, 6)]))
    built.connect("a", handshake=rng.random() < 0.7)
    built.connect("b", client="2001:db8::5", server="2001:db8::9")
    built.connect("c", client="192.0.2.7", service=rng.choice([502, 4000]))
    owed = []
    for n in range(exchanges):
        built.at(n * rng.choice([1, 1, 1, 0]) if n else 1)
        name, unit = rng.choice("aabc"), rng.choice([1, 1, 1, 9, 255])
        ask, tell = pdu(rng)
        number = rng.choice([n, n, n % 3, 0])
        lost = [rng.random() < 0.05 for _ in range(2)]
        built.send(name, 0, modbus_adu(ask, number, unit), lost=lost[0])
        if rng.random() < 0.06:
            # The same bytes again, or others in their place.
            raw = modbus_adu(ask, number, unit)
            built.send(name, 0, raw if rng.random() < 0.5 else bytes(len(raw)), repeat=True)
        reply = modbus_adu(tell, number, rng.choice([unit] * 9 + [3]))
        if rng.random() < 0.05:
            continue
        if rng.random() < 0.1:
            owed.append((name, reply))
            continue
        half = rng.randrange(len(reply)) if rng.random() < 0.2 else 0
        for piece in (reply[:half], reply[half:]):
            if piece:
                snap = 60 if rng.random() < 0.02 else 65535
                built.send(name, 1, piece, lost=lost[1], snap=snap)
        if owed and rng.random() < 0.3:
            built.send(*(late := owed.pop(0))[:1], 1, late[1])
        if rng.random() < 0.03:
            built.send(name, rng.randrange(2), rng.randbytes(9))
        if rng.random() < 0.1:
            built.send(name, 1, flags=ACK)
    # What nobody can read, with the length of a message or without.
    built.connect("d", client="192.0.2.8")
    for side in (0, 1, 0):
        built.send("d", side, rng.choice([rng.randbytes(9), b"\0\1\0\0\0\2\1"]))
    if rng.random() < 0.3:
        built.send("a", 1, flags=RST)
        built.connect("a2", port=42000, sequence=(90000, 1)).read("a2", 100, 7)
    for name in rng.sample("bc", rng.randrange(3)):
        built.close(name)
    return built


def ending(rng):
    """One short connection of each protocol, which a side closes or breaks off."""
    built = Plant()
    ports = dict(modbus=502, dnp3=stations.DNP3, iec104=stations.IEC104)
    for name, port in ports.items():
        built.connect(name, service=port)
    for n in range(4):
        ask, tell = pdu(rng)
        for side, message in enumerate((ask, tell)):
            if side == 0 or rng.random() < 0.5:
                built.send("modbus", side, modbus_adu(message, n), lost=rng.random() < 0.05)
    stations.wild_dnp3(rng, built, "dnp3", 3, 1)
    stations.wild_iec104(rng, built, "iec104", 3, 1)
    for name in ports:
        if rng.random() < 0.6:
            built.close(name)
        else:
            built.send(name, rng.randrange(2), b"\0", lost=rng.random() < 0.7)
            built.send(name, rng.randrange(2), flags=rng.choice([RST, RST | ACK]))
    return built


def first(built, packets):
    """The recording of a recorder that stopped after so many packets."""
    cut = Plant()
    cut.records = built.records[:packets]
    return cut


def stray():
    """A long connection, and between its packets some that could belong to others too."""
    built = Plant().connect("a")
    ends = [ip_address(name).packed for name in (CLIENT, SERVER)]
    for n in range(60):
        built.at(1 + n).read("a", 100, n)
        if n % 7 == 3:
            built.frame(ethernet(ipv4(bytes(16), 6, *ends, fragment=2)))
    built.send("a", 1, flags=RST)
    return built.connect("again", port=42000, sequence=(90_000, 1)).read("again", 100, 7)


def changed():
    """A long connection in which old segments come again with other bytes, ten polls later. The
    part before can show the first of the two packets and not the second."""
    built = Plant().connect("a")
    sequence = built.connections["a"]["sequence"]
    sent = []
    for n in range(120):
        sent.append(tuple(sequence))
        built.at(1 + n).read("a", 100, n)
        if n > 10 and n % 4 < 2:
            now, sequence[:] = tuple(sequence), sent[n - 10]
            built.send("a", 0, b"\xff" * 12)
            sequence[:] = now
    return built


def quiet():
    """A client that waits, says nothing for long, and then writes."""
    built = Plant().connect("a", handshake=False)
    for n in range(12):
        built.at(1 + n).read("a", 100, n)
    for n in range(130):
        built.at(20 + n).send("a", n % 2, flags=ACK)
    built.at(200).write("a", 100, 5, lost=(1,))
    for n in range(30):
        built.at(201 + n).read("a", 100, n)
    return built


MODEL = register_map(
    register("setpoint", 100),
    dict(register("total", 101), type="u32", word_order=["1", "0"], swap_bytes_in_word=True),
    dict(register("flow", 98), type="i16", scale_numerator="-3", offset_numerator="7"),
)


def differ(one, other, path=""):
    """Where two documents differ first, or None."""
    if type(one) is type(other) and isinstance(one, dict) and one.keys() == other.keys():
        inside = ((one[key], other[key], f"{path}.{key}") for key in one)
    elif type(one) is type(other) and isinstance(one, list) and len(one) == len(other):
        inside = ((a, b, f"{path}[{n}]") for n, (a, b) in enumerate(zip(one, other, strict=True)))
    else:
        return None if canonical(one) == canonical(other) else f"{path}: {one!r} != {other!r}"[:400]
    return next(filter(None, (differ(*item) for item in inside)), None)


def jobs(site):
    """Everything that a search would replay."""
    workspace = site.workspace
    snapshot, inputs = workspace.repo.open_snapshot(workspace.repo.load(), site.pin)
    for data in inputs.values():
        rows = semantic_search.sessions(data)
        long = [name for name, row in rows.items() if not semantic_search.parts.fits(row)]
        divided = dict(zip(long, workspace.parts.plan(data, long), strict=True))
        for name in rows:
            for part in divided.get(name, [None]):
                part = part and part.inputs()
                yield job_key.envelope(snapshot, data, name, part=part)


class Rows(unittest.TestCase):
    def compare(self, site):
        """Read every connection in both ways. Return how many rows there are."""
        found = 0
        service = site.workspace.replays
        for job in list(jobs(site)):
            with self.subTest(session=job["inputs"]["session"], part=job["inputs"].get("part")):
                with tempfile.TemporaryDirectory(dir=site.workspace.repo.path) as folder:
                    try:
                        source, made = row_index.make(
                            service, job, Path(folder), lambda _=None: None
                        )
                    except Problem as problem:
                        self.assertEqual(service.jobs.run(job).get("error"), problem.code)
                        continue
                self.assertEqual(service.jobs.run(job)["state"], "complete")
                manifest, result = service.read_verified(job)
                self.assertEqual(source, digest(manifest))
                folder = service.jobs.results / job["key"]
                expected = helpers.rows(service, job, result, folder)
                for name, one, other in zip(
                    ("projection", "findings", "outline"), made, expected, strict=True
                ):
                    self.assertIsNone(differ(json.loads(canonical(other)), one, name))
                found += sum(len(expected[0][name]) for name in ("rows", "exchanges", "points"))
        return found

    def site(self, captures, **options):
        site = Site(self, captures, **options)
        # A search makes the service that both ways need.
        site.search("available")
        return site

    def test_rows_of_connections_with_everything_wrong(self):
        found = 0
        for seed in SEEDS:
            with self.subTest(seed=seed):
                found += self.compare(self.site({("x.pcap", "roof"): wild(seed)}, model=MODEL))
        self.assertGreater(found, 50 * len(SEEDS))

    def test_rows_of_a_recording_that_stops_after_any_packet(self):
        found = dict.fromkeys(("answered", "candidate", "open", "unanswered", "unresolved"), 0)
        for seed in SEEDS[:2]:
            whole = ending(random.Random(seed))
            packets = len(whole.records)
            captures = {
                (f"{n}.pcap", str(n)): first(whole, n) for n in range(packets - 24, packets + 1)
            }
            with self.subTest(seed=seed):
                site = self.site(captures)
                self.assertGreater(self.compare(site), 200)
                for relation in ("exchanges", "points"):
                    for outcome in found:
                        search = site.search(relation=relation, where=dict(outcome=outcome))
                        found[outcome] += search["counts"]["matched"]
        self.assertNotIn(0, found.values(), found)

    def test_rows_of_parts(self):
        captures = dict(
            {f"wild {seed}": wild(seed) for seed in SEEDS},
            polls=polls(),
            late=late(40),
            lost=damaged(3),
            stray=stray(),
            changed=changed(),
            quiet=quiet(),
        )
        for name, built in captures.items():
            with self.subTest(name), small(40 if name in ("polls", "lost") else 30):
                site = self.site({("x.pcap", "local"): built}, model=MODEL)
                self.assertGreater(self.compare(site), 80)

    def test_rows_of_the_fixtures(self):
        captures = {
            (path.name, "local"): path.read_bytes()
            for path in sorted((ROOT / "fixtures/semantics").glob("*.pcap*"))
        }
        self.assertGreater(self.compare(self.site(captures)), 60)

    def test_rows_of_a_rotation_without_one_of_its_files(self):
        site = Site(self, {})
        for name in ("chain.json", "1.pcap", "3.pcap"):
            raw = (ROOT / "fixtures/rotated/boundary" / name).read_bytes()
            (site.sources / name).write_bytes(raw)
        site.call("import", dict(path="chain.json", gaps=[2]))
        site.pin = site.call("refresh", {})["snapshot"]
        site.search("available")
        self.assertGreater(self.compare(site), 3)


def value(found):
    for row in found.projection["rows"]:
        row["value"] ^= 1


def source(found):
    found.source = "0" * 64


def bundle(found):
    for name in ("rows", "exchanges"):
        for row in found.projection[name]:
            row["bundle_sha256"] = "1" * 64


def outcome(found):
    for row in found.projection["exchanges"]:
        row["outcome"] = "unanswered"


def missing(found):
    del found.projection["rows"][1:]


def undecoded(found):
    found.projection["undecoded"] = ["protocol_ambiguous"]


def findings(found):
    found.findings = dict(found.findings, observed=[], units=[], modbus=False)


def outline(found):
    found.outline = dict(found.outline, rows=[], exchanges=[])


# What the native program could tell wrongly. The first four concern each row.
WRONG = (value, source, bundle, outcome, missing, undecoded, findings, outline)


@contextmanager
def telling(wrong, only=None):
    """The native program makes a mistake, for all connections or only for one key."""
    make = row_index.make

    def mistaken(service, job, *args):
        found = SimpleNamespace()
        found.source, rows = make(service, job, *args)
        found.projection, found.findings, found.outline = rows
        if only in (None, job["key"]):
            wrong(found)
        return found.source, (found.projection, found.findings, found.outline)

    with patch.object(row_index, "make", mistaken):
        yield


class Trust(unittest.TestCase):
    """What rests on a row is compared with the evidence."""

    def setUp(self):
        self.make(value)

    def make(self, wrong):
        self.site = Site(self, {("x.pcap", "local"): devices(2, 9)})
        with telling(wrong):
            self.found = self.site.search(page_size=200)
        self.row = self.found["rows"][0]
        self.place = dict(snapshot=self.site.pin, key=self.row["analysis_key"])
        self.one = dict(self.place, bundle_sha256=self.row["bundle_sha256"])

    def case(self):
        (name,) = self.site.workspace.repo.load()["inputs"]
        link = dict(snapshot=self.site.pin, input=name, session=self.row["session"])
        chosen = dict(
            link=link,
            analysis_key=self.row["analysis_key"],
            bundle_sha256=self.row["bundle_sha256"],
        )
        return dict(snapshot=self.site.pin, selections=[chosen], include_raw_bytes=True)

    def kept(self):
        """The results and their digests that the workspace has."""
        root = self.site.workspace.repo.path
        return [*root.glob("results/*"), *root.glob("replay-jobs/*/analysis-sha256")]

    def refused(self, operation, request):
        with self.assertRaises(Problem) as caught:
            self.site.call(operation, request)
        self.assertEqual(caught.exception.code, "reproduction_mismatch")

    def test_a_wrong_row_does_not_open(self):
        for request in (self.place, self.one):
            self.refused("open-job", request)
        self.refused("verify-job", self.place)
        self.refused("diff-jobs", dict(old=self.place, new=self.place))

    def test_nothing_that_the_program_tells_is_taken_for_granted(self):
        for wrong in WRONG:
            with self.subTest(wrong.__name__):
                self.make(wrong)
                found = self.site.call("verify-workspace", {})
                self.assertEqual(
                    {item["error"] for item in found["items"]}, {"reproduction_mismatch"}
                )
                if wrong in WRONG[:4]:
                    self.refused("open-job", self.one)
                    # A case names what the list showed, or there is no case.
                    self.refused("case-preview", self.case())
                    self.refused("case-export", self.case())
                self.refused("open-job", self.place)
                self.refused("verify-job", self.place)

    def test_a_row_that_does_not_open_leaves_the_others_as_they_are(self):
        site = Site(
            self, {("x.pcap", "a"): devices(3, 5), ("y.pcap", "b"): devices(2, 5)}, model=MODEL
        )
        site.search("available")
        bad = min(job["key"] for job in jobs(site))
        with telling(source, only=bad):
            before = site.search(page_size=200)
            self.assertEqual((before["coverage"], len(before["rows"])), ("complete", 50))
            self.site = site
            for _ in range(2):
                self.refused("open-job", dict(snapshot=site.pin, key=bad))
                self.assertEqual(self.kept(), [])
                self.assertEqual(canonical(site.search(page_size=200)), canonical(before))
                self.assertEqual(
                    canonical(site.search("available", page_size=200)["rows"]),
                    canonical(before["rows"]),
                )
            good = next(row["analysis_key"] for row in before["rows"] if row["analysis_key"] != bad)
            opened = site.call("open-job", dict(snapshot=site.pin, key=good))
            self.assertEqual(opened["state"], "complete")
        # The rows of another program run would have the right digest. Until then it stays so.
        self.refused("open-job", dict(snapshot=site.pin, key=bad))

    def test_evidence_that_was_wrong_once_is_not_kept(self):
        self.site = Site(self, {("x.pcap", "local"): devices(2, 9)})
        before = self.site.search(page_size=200)
        request = dict(snapshot=self.site.pin, key=before["rows"][0]["analysis_key"])
        native = drilldown.replay
        with patch.object(drilldown, "replay", lambda *args: dict(native(*args), note="other")):
            self.refused("open-job", request)
        self.assertEqual(self.kept(), [])
        self.assertEqual(canonical(self.site.search(page_size=200)), canonical(before))
        self.assertEqual(self.site.call("open-job", request)["state"], "complete")

    def test_two_readings_that_differ_hide_only_their_own_connection(self):
        """The evidence was there first, for example from an earlier version of this program."""
        site = Site(self, {("x.pcap", "local"): devices(3, 5)})
        site.search("available")
        every = list(jobs(site))
        site.workspace.replays.jobs.run(every[0])
        with telling(source):
            found = site.search(page_size=200)
            self.assertEqual((found["coverage"], len(found["rows"])), ("complete", 30))
        path = site.workspace.repo.path / "replay-jobs" / every[0]["key"] / "analysis-sha256"
        site.call("evict-job", dict(key=every[0]["key"]))
        path.write_bytes(canonical(dict(sha256="1" * 64)))
        for name in ("state.json", "analysis-noted"):
            (path.parent / name).unlink()  # They would contradict that.
        found = site.search(page_size=200)
        self.assertEqual((found["coverage"], len(found["rows"])), ("incomplete", 20))

    def test_a_timeline_does_not_rest_on_what_was_told_about_lost_packets(self):
        built = Plant().connect("a")
        for n in range(12):
            built.at(1 + n).write("a", 100, n, lost=(n % 2,) if n in (4, 9) else ())
        for wrong in (findings, value, undecoded):
            with self.subTest(wrong.__name__):
                self.site = Site(self, {("x.pcap", "local"): built}, model=MODEL)
                with telling(wrong):
                    self.site.search()
                for operation in ("timeline", "timeline-case"):
                    self.refused(operation, dict(snapshot=self.site.pin))

    def test_an_update_that_drops_the_findings_gets_them_again(self):
        site = Site(self, {("x.pcap", "local"): devices(3, 5)})
        rows = site.search(page_size=200)["rows"]
        quality = site.call("quality", dict(snapshot=site.pin))
        self.assertEqual(quality["replay"]["not_replayed"], 0)
        with patch.object(quality_evidence, "builder", lambda: "7" * 64):
            left = site.call("quality", dict(snapshot=site.pin))["replay"]["not_replayed"]
            self.assertEqual(left, 3)
            for where in ({}, dict(address=9999)):
                found = site.search(page_size=200, where=where, limits=dict(replay_jobs=2))
                self.assertEqual(found["coverage"], "complete")
                self.assertEqual(found["rows"], [] if where else rows)
            view = site.call("quality", dict(snapshot=site.pin))
            self.assertEqual(view["replay"]["not_replayed"], 0)
            self.assertEqual(view["rows"], quality["rows"])

    def test_a_check_of_the_workspace_finds_wrong_rows(self):
        found = self.site.call("verify-workspace", {})
        keys = {row["analysis_key"] for row in self.found["sessions"]}
        self.assertEqual((found["intact"], found["rows_compared"]), (False, len(keys)))
        self.assertEqual(found["rows_skipped"], 0)
        self.assertEqual(
            {(item["item"], item["error"]) for item in found["items"]},
            {(f"{transaction_store.NAME}/{key}", "reproduction_mismatch") for key in keys},
        )

    def test_a_check_of_the_workspace_takes_some_rows(self):
        site = Site(self, {("x.pcap", "local"): devices(5, 2)})
        self.assertEqual(site.call("verify-workspace", {})["rows_compared"], 0)
        site.search()
        for most, compared in ((integrity.ROWS, 5), (2, 2)):
            with patch.object(integrity, "ROWS", most):
                found = site.call("verify-workspace", {})
            self.assertEqual((found["intact"], found["rows_compared"]), (True, compared))
        for code, intact in (("native_timeout", True), ("native_failure", False)):
            with patch.object(drilldown, "replay", side_effect=Problem(code, "", "")):
                found = site.call("verify-workspace", {})
            skipped = 5 if intact else 0
            self.assertEqual((found["intact"], found["rows_skipped"]), (intact, skipped))
            self.assertEqual({row["error"] for row in found["items"]}, set() if intact else {code})

    def test_the_evidence_gives_the_rows_if_the_program_does_not(self):
        expected = canonical(Site(self, {("x.pcap", "local"): devices(2, 9)}).search())
        native = case_writer.rows

        def other(*args):
            return dict(native(*args), manifest_sha256="0" * 64)

        for broken in (dict(side_effect=Problem("native_failure", "", "")), dict(new=other)):
            site = Site(self, {("x.pcap", "local"): devices(2, 9)})
            with patch.object(case_writer, "rows", **broken):
                self.assertEqual(canonical(site.search()), expected)
            # It leaves no result either.
            self.assertEqual(list((site.workspace.repo.path / "results").glob("*")), [])


if __name__ == "__main__":
    unittest.main()
