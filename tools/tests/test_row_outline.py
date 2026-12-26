"""A search that leaves out results by their outline answers like one that reads all rows."""

import random
import unittest
from contextlib import closing
from unittest.mock import patch

from tools.desktop.investigation import (
    point_predicate,
    predicate,
    row_index,
    row_outline,
    semantic_search,
    transaction_rows,
    transaction_store,
)
from tools.desktop.investigation.common import canonical
from tools.tests import stations
from tools.tests.captures import SECOND, START, Plant, Site, register, register_map
from tools.tests.test_parts import small

STORE = transaction_store.Store
BATCH = transaction_store._Batch
SEEDS, FILTERS = (1,), 30
NOTHING = dict(rows=[], exchanges=[], undecoded=[], points=[], unread=[])


def plant(seed, exchanges=90):
    """Three devices with requests of many kinds, some without a reply or with lost packets."""
    rng = random.Random(seed)
    built = Plant()
    for n in range(3):
        built.connect(n, client=f"192.0.2.{20 + n}", server=f"192.0.2.{2 + n % 2}")
    for second in range(exchanges):
        name, start = rng.randrange(3), rng.choice([10, 100, 101, 400])
        built.at(1 + second)
        options = dict(
            unit=rng.choice([1, 1, 2]),
            tid=rng.choice([None, None, 7]),
            lost=rng.choice([()] * 12 + [(0,), (1,)]),
        )
        words = [rng.choice([0, 7, 2500, rng.randrange(65536)]) for _ in range(rng.randint(1, 3))]
        kind = rng.randrange(9)
        if kind < 4:
            built.read(name, start, *words, function=rng.choice([3, 3, 4]), **options)
        elif kind == 4:
            built.write(name, start, *words, **options)
        else:
            request, response = rng.choice(
                [
                    (f"05{start:04x}ff00", f"05{start:04x}ff00"),
                    (f"01{start:04x}0003", "010105"),
                    (f"03{start:04x}0001", rng.choice(["8302", "8306"])),
                    (f"06{start:04x}0007", None),
                    (f"16{start:04x}00f20025", f"16{start:04x}00f20025"),
                    (f"17{start:04x}0001012c0001020009", "17020007"),
                    ("07", "0755"),
                ]
            )
            built.exchange(name, request, response, **options)
    for n in range(3):
        built.close(n)
    return built


def condition(rng, rows):
    """A condition on a field, with a value that is there or close to one."""
    row = rng.choice(rows)
    endpoint = rng.choice([name for name in ("server", "client") if name in row])
    scope = rng.choice([*row["scope"], "vlan"])
    exact = {
        "scope": row["scope"],
        "device": {k: row[k] for k in ("capture_point", "scope", "server", "unit_id")},
        endpoint: rng.choice([row[endpoint]["address"], "198.51.100.1"]),
        scope: 7 if scope == "vlan" else row["scope"][scope],
    }
    if "covers" not in row and "read" in row:
        exact["covers"] = rng.choice([10, 11, 100, 102, 300, 401])
    for name in ("operation", "space", "outcome", "session"):
        exact[name] = row[name]
    for name in ("association", "framing", "pairing_status", "pairing_reason"):
        exact[name] = row[name]
    for name in ("analysis_key", "epoch", "capture_point", "address_basis"):
        if name in row:
            exact[name] = row[name]
    ordered = {endpoint + "_port": row[endpoint]["port"]}
    for name in ("value", "address", "starting_address", "ordinal", "unit_id", "flow", "member"):
        if name in row:
            ordered[name] = row[name]
    for name in ("source_function", "exception_code", "transaction", "transaction_id"):
        ordered[name] = row[name]
    decimal = {
        name: row[name] for name in ("request_time_ns", "response_time_ns", "first_frame")
    } | dict(revision=row["revision"], time_ns=row[predicate.message_time(row)])
    choice = rng.randrange(5)
    if choice < 2:
        name = rng.choice([k for k, v in exact.items() if v is not None])
        return {name + rng.choice(["", "_ne"] if name != "covers" else [""]): exact[name]}
    if choice == 2 and "value" in row:
        return rng.choice([{"map_value_gt": 20}, {"map_name": "setpoint"}, {"map_id_ne": "pump"}])
    pool, text = (ordered, False) if choice == 3 else (decimal, True)
    name = rng.choice([k for k, v in pool.items() if v is not None] or ["none"])
    if name == "none":
        return {}
    number = max(1 if text else 0, int(pool[name]) + rng.choice([-1, 0, 0, 1]))
    if name in ("unit_id", "source_function", "exception_code"):
        number = min(number, 255)
    number = min(number, 65535) if not text else str(number)
    return {name + "_" + rng.choice(["eq", "ne", "lt", "le", "gt", "ge"]): number}


def point_condition(rng, rows):
    """The same for the rows of DNP3 and IEC 104."""
    row = rng.choice(rows)
    end, scope = rng.choice(("source", "destination")), row["scope"]
    exact = {name: row[name] for name in _POINT_EXACT} | scope
    exact |= {end: row[end]["address"], "endpoint": row[end]["address"]}
    exact["flagged"] = rng.random() < 0.5
    exact["quality"] = rng.choice(row["quality"] or point_predicate.ENUM["quality"])
    exact["indication"] = rng.choice(point_predicate.ENUM["indication"])
    exact["device_time_basis"] = row["device_time"] and row["device_time"]["basis"]
    exact["device_time_invalid"] = True
    exact["covers"] = row["point"] and row["point"] + rng.choice([0, 0, 1, 5])
    ordered = {name: row[name] for name in _POINT_ORDERED} | {end + "_port": row[end]["port"]}
    decimal = {name: row[name] for name in _POINT_DECIMAL}
    choice = rng.randrange(6)
    if choice == 5 and row["value"] is not None:
        # A whole number can also be one, and not only its text.
        value = row["value"]
        if "." not in value and len(value) < 19 and rng.random() < 0.5:
            value = int(value) + rng.choice([-1, 0, 1])
        return {"value_" + rng.choice(["eq", "ne", "lt", "le", "gt", "ge"]): value}
    if choice < 3:
        name = rng.choice([k for k, v in exact.items() if v is not None])
        return {name + rng.choice(["", "_ne"]): exact[name]}
    pool = ordered if choice == 3 else decimal
    name = rng.choice([k for k, v in pool.items() if v is not None])
    number = max(0, int(pool[name]) + rng.choice([-1, 0, 0, 1]))
    if pool is decimal:
        number = str(max(1, number))
    elif name in ("function", "command_status"):
        number = min(number, 255)
    return {name + "_" + rng.choice(["eq", "ne", "lt", "le", "gt", "ge"]): number}


_POINT_EXACT = (
    *("protocol", "role", "item", "type", "kind", "operation", "value_type", "outcome"),
    *("association", "framing", "pairing_status", "pairing_reason", "epoch", "session"),
    *("analysis_key", "capture_point", "scope"),
)
_POINT_ORDERED = (
    *("station", "partner", "function", "sequence", "command_status", "point", "last_point"),
    *("offset", "ordinal", "flow", "transaction", "member"),
)
_POINT_DECIMAL = (
    *("time_ns", "request_time_ns", "response_time_ns", "revision", "frame", "first_frame"),
)


def expression(rng, rows, depth=2):
    kind = rng.randrange(5) if depth else 0
    if kind < 2:
        return (point_condition if "station" in rows[0] else condition)(rng, rows)
    if kind == 2:
        return {"not": expression(rng, rows, depth - 1)}
    terms = [expression(rng, rows, depth - 1) for _ in range(rng.randint(2, 3))]
    return {"and" if kind == 3 else "or": terms}


class Searches(unittest.TestCase):
    def site(self, seed=1, packets=60):
        limit = small(packets)
        limit.start()
        self.addCleanup(limit.stop)
        site = Site(
            self,
            {("x.pcap", "local"): plant(seed)},
            model=register_map(register("setpoint", 100)),
        )
        site.search()
        return site

    def points(self, seed):
        """A site for the relation that is about other protocols."""
        built = stations.wild(random.Random(seed), exchanges=20)
        site = Site(self, {("x.pcap", "local"): built})
        site.search(relation="points")
        return dict(points=site)

    def rows(self, site, relation):
        rows, cursor = [], {}
        while cursor is not None:
            page = site.search("available", relation=relation, page_size=200, **cursor)
            rows += page["rows"]
            cursor = page["next_cursor"] and dict(cursor=page["next_cursor"])
        return rows

    def test_the_answer_is_the_same_as_with_all_rows(self):
        skipped = 0
        original = BATCH.without_match

        def counted(*args):
            nonlocal skipped
            found = original(*args)
            skipped += found is not None
            return found

        for seed in SEEDS:
            rng = random.Random(seed)
            sites = dict.fromkeys(("items", "exchanges"), self.site(seed)) | self.points(seed)
            for relation, site in sites.items():
                rows = self.rows(site, relation)
                self.assertGreater(len(rows), 60)
                for number in range(FILTERS):
                    where = expression(rng, rows)
                    with self.subTest(seed=seed, relation=relation, number=number, where=where):
                        request = dict(relation=relation, where=where, page_size=5)
                        with patch.object(BATCH, "without_match", counted):
                            short = site.search("available", **request)
                        with patch.object(BATCH, "without_match", return_value=None):
                            full = site.search("available", **request)
                        self.assertEqual(canonical(short), canonical(full))
                        match = semantic_search.Filter(where, relation).match
                        if relation == "points":
                            found = sum(match(row, None) is True for row in rows)
                            self.assertEqual(found, full["counts"]["matched"])
        self.assertGreater(skipped, 20)

    def test_an_outline_allows_whatever_a_row_gives(self):
        rng = random.Random(5)
        sites = dict.fromkeys(("items", "exchanges"), self.site()) | self.points(1)
        for relation, site in sites.items():
            rows, kind = self.rows(site, relation), row_outline.RELATIONS[relation].rows
            for limit in (row_outline.MAX_GROUPS, 20, 6):
                with patch.object(row_outline, "MAX_GROUPS", limit):
                    for _ in range(150):
                        some = rng.sample(rows, rng.randint(1, 6))
                        where = expression(rng, rows)
                        outline = row_outline.build(NOTHING | {kind: some})
                        wanted = semantic_search.Filter(where, relation)
                        options, match = wanted.options, wanted.match
                        possible = set()
                        for group in outline[kind]:
                            known = {k: some[0][k] for k in ("capture_point", "epoch")}
                            possible |= options(known | group["exact"], group["spans"])
                        if "map_" not in str(where):
                            given = {match(row, None) for row in some}
                            self.assertLessEqual(given, possible, where)

    def test_one_write_is_found_without_reading_the_other_parts(self):
        built = Plant().connect("a")
        for n in range(200):
            built.at(1 + n).read("a", 100, 1000 + n)
            if n == 120:
                built.write("a", 100, 9000)
        with small(40):
            site = Site(self, {("x.pcap", "local"): built.close("a")})
            site.search()
            for relation, where in (
                ("items", dict(address=100, value_gt=5000)),
                ("items", dict(operation="write")),
                ("exchanges", dict(operation="write", covers=100)),
                ("exchanges", dict(time_ns_ge=str(START + 200 * SECOND))),
                ("items", dict(time_ns_ge=str(START + 200 * SECOND))),
            ):
                with (
                    self.subTest(where=where),
                    patch.object(BATCH, "get", autospec=True, side_effect=BATCH.get) as get,
                ):
                    page = site.search("available", relation=relation, where=where)
                    self.assertEqual((page["counts"]["matched"], page["coverage"]), (1, "complete"))
                    self.assertGreater(page["counts"]["parts"], 8)
                    self.assertLessEqual(get.call_count, 2)
            # Only the ends of a span are known, not what lies between them.
            for where, matched in ((dict(value=1050), 1), ({"not": dict(value_ne=1050)}, 1)):
                page = site.search("available", where=where)
                self.assertEqual(page["counts"]["matched"], matched)
            # Who looks at every row gets every row.
            seen = []
            with patch.object(BATCH, "without_match", side_effect=AssertionError):
                semantic_search.search(
                    site.workspace,
                    dict(snapshot=site.pin, where=dict(value_gt=5000)),
                    observe=lambda unit, status, reason, projection: seen.extend(
                        projection["rows"]
                    ),
                )
            self.assertGreater(len(seen), 200)

    def test_too_many_different_addresses(self):
        built = Plant().connect("a")
        for n in range(40):
            built.read("a", 3 * n, n, n, n)
        site = Site(self, {("x.pcap", "local"): built.close("a")})
        with patch.object(row_outline, "MAX_GROUPS", 30):
            site.search()
        with patch.object(BATCH, "get", autospec=True, side_effect=BATCH.get) as get:
            for where, matched, reads in (
                (dict(address=119), 1, 1),
                (dict(address=300), 0, 0),
                (dict(value=300), 0, 0),
            ):
                get.reset_mock()
                page = site.search("available", where=where)
                self.assertEqual((page["counts"]["matched"], get.call_count), (matched, reads))
        rows = self.rows(site, "items")
        with patch.object(row_outline, "MAX_GROUPS", 0):
            self.assertIsNone(row_outline.build(NOTHING | dict(rows=rows))["rows"])

    def file(self, site):
        path = site.workspace.repo.path / transaction_store.NAME
        return closing(transaction_store.sqlite3.connect(path, isolation_level=None))

    def kept(self, site):
        """How many projections and outlines there are."""
        with self.file(site) as db:
            return [
                db.execute(f"SELECT count(*) FROM {name}").fetchone()[0]
                for name in ("projections", "outlines")
            ]

    def test_without_an_outline_the_rows_are_read_and_get_one(self):
        site = self.site()
        where = dict(value=65535, operation="write")
        expected = canonical(site.search("available", where=where))
        for change in (
            "UPDATE outlines SET document=substr(document, 1, 20)",
            "UPDATE outlines SET outline_sha256=projection_sha256",
            "UPDATE outlines SET projection_sha256=outline_sha256",
            "UPDATE outlines SET builder='earlier'",
            "DELETE FROM outlines",
            "DROP TABLE outlines",
        ):
            with self.subTest(change=change):
                with self.file(site) as db:
                    db.execute(change)
                for reads in (True, False):
                    with patch.object(BATCH, "get", autospec=True, side_effect=BATCH.get) as get:
                        found = site.search("available", where=where)
                        self.assertEqual((canonical(found), get.called), (expected, reads))
                projections, outlines = self.kept(site)
                self.assertEqual(projections, outlines)

    def test_an_outline_is_not_used_for_the_rows_of_another_program(self):
        """A later program finds other rows in the same results, and then the first one is back.
        Both keep their rows, but there is one outline for each result."""
        site = self.site()
        where, first = dict(operation="write"), site.pin
        expected = site.search("available", where=where)
        self.assertGreater(expected["counts"]["matched"], 0)
        make = row_index.make

        def without_writes(*args):
            source, (made, findings, _) = make(*args)
            made["rows"] = [row for row in made["rows"] if row["operation"] != "write"]
            left = {row["id"] for row in made["rows"]}
            made["maps"] = [item for item in made["maps"] if item["row_id"] in left]
            return source, (made, findings, row_outline.build(made))

        other = dict(schema_version=1, builder_sha256="a" * 64)
        with (
            patch.object(transaction_rows, "identity", return_value=other),
            patch.object(row_index, "make", without_writes),
        ):
            site.pin = site.call("refresh", dict(register_map="map.json"))["snapshot"]
            self.assertNotEqual(site.pin, first)
            self.assertEqual(site.search(where=where)["counts"]["matched"], 0)
        site.pin = first
        self.assertEqual(canonical(site.search("available", where=where)), canonical(expected))

    def test_outlines_go_with_their_rows(self):
        site = self.site()
        before = self.kept(site)
        self.assertEqual(before[0], before[1])
        self.assertGreater(before[0], 3)
        snapshot, _ = site.workspace.repo.open_snapshot(site.workspace.repo.load(), site.pin)
        store = STORE(site.workspace.repo.path, snapshot, semantic_search.OPTIONS)
        with store.batch() as tx:
            tx.db.execute("DELETE FROM coverage")
            tx.dirty = False
            store._prune(tx.db, 0, everything=True)
        self.assertEqual(self.kept(site), [0, 0])


if __name__ == "__main__":
    unittest.main()
