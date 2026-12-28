"""Measure ways to store decoded messages, sessions and the state after each file, on Linux.

    python3 -B -m scripts.storage_benchmark rows     --bin target/release --scratch DIR
    python3 -B -m scripts.storage_benchmark tail     --bin target/release --scratch DIR
    python3 -B -m scripts.storage_benchmark sessions --bin target/release --scratch DIR
    python3 -B -m scripts.storage_benchmark state    --bin target/release --scratch DIR

The numbers of docs/adr/0009-storage-that-grows.md come from here. What is stored is made up, but
each row is a copy of one that the program decoded from a small capture, with other numbers in it.
The typed layouts are a sketch for that decision and no part of the product. Each question is asked
in new processes, first with nothing of the store in memory and then again. Print one JSON document.
"""

import argparse
import hashlib
import heapq
import itertools
import json
import os
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import zlib
from contextlib import closing
from pathlib import Path

from scripts.bench_replay import _machine
from tools.desktop.investigation import (
    ingest,
    predicate,
    row_outline,
    semantic_search,
    session_index,
    transaction_store,
)
from tools.desktop.investigation.common import canonical
from tools.desktop.investigation.session_query import project
from tools.desktop.workspace import Workspace
from tools.tests.captures import START, Plant

ROOT = Path(__file__).resolve().parents[1]
FREE = 12 << 30
MILLISECOND = 10**6
FOREVER = 2**62


def spread(samples, digits=2):
    """The middle one, the lowest and the highest."""
    found = statistics.median(samples), min(samples), max(samples)
    return [round(one, digits) for one in found]


def size(folder):
    return sum(path.stat().st_size for path in Path(folder).rglob("*") if path.is_file())


def forget(folder):
    """Let the system drop the files from memory, as after a start of the computer."""
    for path in Path(folder).rglob("*"):
        if path.is_file():
            with path.open("rb") as file:
                os.fsync(file.fileno())
                os.posix_fadvise(file.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)


def peak():
    """The most memory of this process so far, in MiB. It does not count what its parent had."""
    lines = Path("/proc/self/status").read_text().splitlines()
    return int(next(line for line in lines if line.startswith("VmHWM")).split()[1]) / 1024


def timed(work, *given):
    started = time.perf_counter()
    found = work(*given)
    return found, 1000 * (time.perf_counter() - started)


# --- Rows: the traffic ---------------------------------------------------------------------------

PART = 600  # requests in one result, as the planner divides a connection
CONNECTIONS = 200
GAP = 2 * MILLISECOND  # 500 requests a second in all
POLLS = ((100, 10), (400, 2), (1000, 1), (2000, 1))
WIDE = tuple((start, 125) for start, _ in POLLS)
RARE = dict(address=4321, value=60_000)


def examples(binaries, scratch, polls=POLLS):
    """One real row of each kind."""
    plant = Plant().connect(0)
    for start, count in polls:
        plant.read(0, start, *range(count))
    plant.write(0, 100, 7)
    plant.exchange(0, "0300640001", "8302")
    plant.exchange(0, "0300640001", None)
    plant.close(0)
    with tempfile.TemporaryDirectory(dir=scratch) as folder:
        root = Path(folder).resolve()
        (root / "captures").mkdir()
        (root / "captures/one.pcap").write_bytes(plant.pcap())
        workspace = Workspace(root / "work", root / "captures", binaries, max_bytes=4 << 30)
        with closing(workspace):
            workspace.call("import", dict(path="one.pcap", capture_point="line"))
            request = dict(snapshot=workspace.call("refresh", {})["snapshot"], mode="complete")

            def search(relation, **where):
                question = dict(request, relation=relation, where=where)
                return workspace.call("search-transactions", question)["rows"]

            exchanges = sorted(search("exchanges"), key=lambda row: int(row["request_time_ns"]))
            items = [search("items", operation=name, address=100)[0] for name in ("read", "write")]
    return dict(exchanges=exchanges, items=items)


def projections(count, example, part=PART):
    """What the decoder gives for each part of each connection, in the order in which they end."""
    *reads, write, refused, silent = example["exchanges"]
    read_item, write_item = example["items"]
    references = [name for name in reads[0] if name.endswith(("_reference", "_sha256"))]
    item_references = [name for name in read_item if name.endswith(("_reference", "_sha256"))]
    rare = count * 37 // 100
    for first in range(0, count, CONNECTIONS * part):
        for connection in range(min(CONNECTIONS, count - first)):
            number = first // part + connection
            session = hashlib.sha256(b"%d" % connection).hexdigest()
            key = hashlib.sha256(b"key %d" % number).hexdigest()
            client = dict(
                address=f"192.0.2.{1 + connection % 8}",
                port=1024 + (number if part < PART else connection) % 60_000,
            )
            server = dict(address=f"198.51.100.{1 + connection}", port=502)
            alike = dict(session=session, analysis_key=key, server=server)
            exchanges, rows = [], []
            for i in range(first + connection, min(first + CONNECTIONS * part, count), CONNECTIONS):
                turn = i // CONNECTIONS
                source, words = reads[turn % 4], None
                if i == rare:
                    source, words = write, [RARE["value"]]
                elif i % 50 == 7:
                    source, words = write, [i & 0x3FFF]
                elif i % 500 == 9:
                    source = refused
                elif i % 1000 == 21:
                    source = silent
                else:
                    span = source["read"]
                    words = [(i * 31 + n * 977) & 0x3FFF for n in range(span["quantity"])]
                frame, asked = 1 + 2 * i, START + i * GAP
                told = asked + MILLISECOND + i * 7919 % 400_000
                same = dict(
                    alike,
                    transaction_id=turn & 0xFFFF,
                    transaction=turn % part,
                    request_time_ns=str(asked),
                    response_time_ns=None if source is silent else str(told),
                    first_frame=str(4 + 2 * turn),
                )
                noise = hashlib.shake_256(b"%d" % i).hexdigest(32 * len(references))
                row = dict(source, **same, client=client, id=noise[:64])
                row |= {name: noise[64 * n : 64 * n + 64] for n, name in enumerate(references)}
                # Where its first byte is. Today only the name of the row has this in it.
                row["place"] = [1 + i // 30_000, frame, 54]
                if i == rare:
                    row["write"] = dict(start=RARE["address"], quantity=1)
                exchanges.append(row)
                if words is None:
                    continue
                writing = source is write
                item = write_item if writing else read_item
                span = row["write" if writing else "read"]
                noise = hashlib.shake_256(b"item %d" % i).hexdigest(32 * len(item_references))
                refs = {name: noise[64 * n : 64 * n + 64] for n, name in enumerate(item_references)}
                for n, value in enumerate(words):
                    name = f"{n:04x}"
                    more = dict(id=name + noise[4:64], value_reference=name + noise[8:68])
                    rows.append(
                        dict(
                            dict(item, **same, **refs) | more,
                            address=span["start"] + n,
                            starting_address=span["start"],
                            ordinal=n,
                            value=value,
                            member=1 + i // 30_000,
                            frame=str(frame if writing else frame + 1),
                            place=[1 + i // 30_000, frame if writing else frame + 1, 54],
                        )
                    )
            yield (
                number,
                dict.fromkeys(transaction_store._LISTS, ())
                | dict(exchanges=exchanges, rows=rows, undecoded=[], unread=[]),
            )


# --- Rows: today's documents ---------------------------------------------------------------------


class Documents:
    """One compressed document for each result, and its outline, as `transaction_store` has them."""

    def __init__(self, folder, segment=None):
        self.path = Path(folder) / "search.v1"
        self.db = sqlite3.connect(self.path, isolation_level=None)

    def begin(self):
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(transaction_store._BEGIN)

    def put(self, number, projection):
        raw = transaction_store._document(projection, {})
        sha = hashlib.sha256(raw).hexdigest()
        key = projection["exchanges"][0]["analysis_key"]
        session = projection["exchanges"][0]["session"]
        self.db.execute(
            "INSERT INTO projections VALUES (?,?,?,?,?,?,?,?)",
            (key, "b", "c", session, str(number), sha, sha, zlib.compress(raw, 1)),
        )
        outline = canonical(row_outline.build(projection))
        sha = hashlib.sha256(outline).hexdigest()
        self.db.execute(
            "INSERT INTO outlines VALUES (?,?,?,?,?)",
            (key, "b", sha, sha, zlib.compress(outline, 1)),
        )

    def commit(self):
        self.db.execute("COMMIT")

    def close(self):
        self.db.close()

    def page(self, relation, where, limit, after=None):
        """As `semantic_search.search` does it, without its limits: every page looks at all. The
        rows that can not be on the page go at once, so memory stays small."""
        after, walked = after or (None, 0)
        keep = walked + limit
        wanted = semantic_search.Filter(where, relation)
        hits = []
        rows = self.db.execute(
            "SELECT p.document,p.projection_sha256,o.document,o.outline_sha256 "
            "FROM projections p JOIN outlines o USING (analysis_key)"
        )
        unpack = transaction_store._Batch._unpack
        for document, sha, outline, outline_sha in rows:
            known = unpack(outline, outline_sha)
            if row_outline.rules_out(known, relation, wanted.options, {}):
                continue
            found = unpack(document, sha)
            found = {
                k: list(transaction_store._restore(found[k])) for k in transaction_store._LISTS
            }
            hits += wanted.hits(found)[0]
            if len(hits) > 2 * keep:
                hits.sort(key=lambda hit: self._order(hit[0]))
                del hits[keep:]
        hits.sort(key=lambda hit: self._order(hit[0]))
        del hits[keep:]
        start = 0
        if after:
            start = 1 + next(n for n, (row, _) in enumerate(hits) if row["id"] == after)
        page = [row for row, _ in hits[start : start + limit]]
        return page, (page[-1]["id"], start + limit) if page else None

    @staticmethod
    def _order(row):
        time = int(row[predicate.message_time(row)])
        return -time, *(-n for n in row["place"]), row.get("ordinal", -1)

    def walk(self, relation, pages):
        """The mark after so many pages. Each page costs the same, so this makes one long one."""
        return self.page(relation, {}, 100 * pages)[1]

    def remove_tenth(self):
        self.db.execute("BEGIN IMMEDIATE")
        (most,) = self.db.execute("SELECT max(rowid) FROM projections").fetchone()
        for table in ("outlines", "projections"):
            self.db.execute(f"DELETE FROM {table} WHERE rowid<=?", (most // 10,))
        self.db.execute("COMMIT")


# --- Rows: typed ---------------------------------------------------------------------------------

# What most messages of a connection have in common. One row for each combination in a segment.
KIND = (
    *("role", "unit_id", "operation", "space", "source_function", "read", "write", "outcome"),
    *("exception_code", "association", "framing", "pairing_status", "pairing_reason"),
)
ITEM_KIND = (
    *("unit_id", "operation", "space", "source_function", "starting_address", "address_basis"),
    *("outcome", "exception_code", "association", "framing", "pairing_status", "pairing_reason"),
)
ENDS = ("flow", "scope", "client", "server")
_PLACE = "time INTEGER, member INTEGER, frame INTEGER, offset INTEGER"
_KEYS = dict(
    # The rows of one result follow each other, in their order.
    result=("result,time,member,frame,offset", ""),
    # The rows of all connections follow each other. One index finds those of one kind, and one
    # those of one connection.
    time=(
        "time,member,frame,offset",
        "CREATE INDEX {0}_kind ON {0}(kind,time,member,frame,offset);"
        "CREATE INDEX {0}_ends ON {0}(ends,time,member,frame,offset)",
    ),
)


def _tables(cluster):
    key, index = _KEYS[cluster]
    yield "CREATE TABLE ends(id INTEGER PRIMARY KEY, document TEXT UNIQUE)"
    yield "CREATE TABLE kinds(id INTEGER PRIMARY KEY, document TEXT UNIQUE)"
    # The outline of a result: for each kind how many rows, from when to when, and which values.
    yield (
        "CREATE TABLE groups(result INTEGER, relation INTEGER, kind INTEGER, ends INTEGER,"
        "rows INTEGER, first INTEGER, last INTEGER, low INTEGER, high INTEGER,"
        "PRIMARY KEY(result,relation,kind,ends)) WITHOUT ROWID"
    )
    more = "kind INTEGER, ends INTEGER, number INTEGER, evidence INTEGER, packet INTEGER, refs BLOB"
    for name, own in (("exchanges", "reply INTEGER"), ("items", "request INTEGER, words BLOB")):
        yield (
            f"CREATE TABLE {name}(result INTEGER, {_PLACE}, {more}, {own}, "
            f"PRIMARY KEY({key})) WITHOUT ROWID"
        )
        yield from index.format(name).split(";") if index else ()


class _Ends(dict):
    """The connections of a file by their number, each read when it is first needed."""

    def __init__(self, db):
        self.db = db

    def __missing__(self, key):
        (document,) = self.db.execute("SELECT document FROM ends WHERE id=?", (key,)).fetchone()
        (flow, client, server), scope = json.loads(document)
        found = self[key] = dict(flow=flow, scope=json.loads(scope), server=dict(server))
        if client:
            found["client"] = dict(client)
        return found


class Typed:
    """Typed rows in SQLite files that end after so many requests, and a catalog of them. The
    catalog says which results a step of the recording has."""

    def __init__(self, folder, segment=FOREVER, cluster="result", references=False):
        self.folder, self.segment, self.cluster = Path(folder), segment, cluster
        self.catalog = sqlite3.connect(self.folder / "catalog", isolation_level=None)
        self.references = references
        self.db, self.rows, self.number = None, 0, 0
        self.open = {}
        self.plans = {}
        self.step = None

    def begin(self):
        if self.db is None:
            self.catalog.execute("PRAGMA journal_mode=WAL")
            self.catalog.executescript(
                "CREATE TABLE IF NOT EXISTS segments(id INTEGER PRIMARY KEY, first INTEGER,"
                "last INTEGER, rows INTEGER, sha256 TEXT);"
                "CREATE TABLE IF NOT EXISTS results(id INTEGER PRIMARY KEY, segment INTEGER,"
                "session BLOB, part INTEGER, replay BLOB, digest BLOB, since INTEGER,"
                "until INTEGER, first INTEGER, last INTEGER);"
                "CREATE INDEX IF NOT EXISTS of_segment ON results(segment)"
            )
        self.catalog.execute("BEGIN IMMEDIATE")
        if self.db is None:
            self.number += 1
            self.db = sqlite3.connect(self.folder / f"{self.number:06}", isolation_level=None)
            self.db.execute("PRAGMA journal_mode=WAL")
            for statement in _tables(self.cluster):
                self.db.execute(statement)
            self.catalog.execute("INSERT INTO segments(id,rows) VALUES (?,0)", (self.number,))
            self.words = dict(ends={}, kinds={})
        self.db.execute("BEGIN IMMEDIATE")

    def _word(self, table, value):
        known = self.words[table]
        found = known.get(value)
        if found is None:
            found = known[value] = len(known) + 1
            document = json.dumps(value, separators=(",", ":"))
            self.db.execute(f"INSERT INTO {table} VALUES (?,?)", (found, document))
        return found

    def _common(self, row, names):
        """The number of what a row shares with others. The generator reuses the objects."""
        return tuple(
            tuple(v.items()) if isinstance(v := row.get(name), dict) and name != "scope" else v
            for name in names
        )

    def _references(self, row):
        """The digests of the parts of the evidence. They come back from the result when needed."""
        if not self.references:
            return None
        names = (name for name in row if name.endswith(("_reference", "_sha256")))
        return bytes.fromhex("".join(row[name] for name in names if row[name]))

    def put(self, number, projection, since=1):
        result = number + 1
        groups, exchanges, items = {}, [], []
        scope = canonical(projection["exchanges"][0]["scope"]).decode()

        def group(relation, row, time, low, high):
            kind = self._word("kinds", self._common(row, (KIND, ITEM_KIND)[relation]))
            ends = self._common(row, ("flow", "client", "server")), scope
            place = relation, kind, self._word("ends", ends)
            one = groups.get(place)
            if one is None:
                groups[place] = [1, time, time, low, high]
            else:
                one[0] += 1
                one[1], one[2] = min(one[1], time), max(one[2], time)
                if low is not None:
                    one[3], one[4] = min(one[3], low), max(one[4], high)
            return place[1:]

        for row in projection["exchanges"]:
            asked, told = row["request_time_ns"], row["response_time_ns"]
            time = int(asked)
            shared = group(0, row, time, None, None)
            numbers = (
                row["transaction_id"],
                row["transaction"],
                int(row["first_frame"]),
                self._references(row),
            )
            reply = None if told is None else int(told) - time
            exchanges.append((result, time, *row["place"], *shared, *numbers, reply))
        words, last = [], None
        for row in (*projection["rows"], None):
            if last is not None and (row is None or row["ordinal"] == 0):
                own, other = last["response_time_ns"], last["request_time_ns"]
                if last["operation"] == "write":
                    own, other = other, own
                time = int(own)
                shared = group(1, last, time, min(words), max(words))
                numbers = (
                    last["transaction_id"],
                    last["transaction"],
                    int(last["first_frame"]),
                    self._references(last),
                )
                packed = b"".join(n.to_bytes(2) for n in words)
                values = result, time, *last["place"], *shared, *numbers, int(other) - time, packed
                items.append(values)
                words = []
            if row is not None:
                words.append(row["value"])
                last = row
        # The key can have the time first. Then the columns keep their order all the same.
        self.db.executemany(f"INSERT INTO exchanges VALUES ({'?,' * 11}?)", exchanges)
        self.db.executemany(f"INSERT INTO items VALUES ({'?,' * 12}?)", items)
        self.db.executemany(
            f"INSERT INTO groups VALUES ({'?,' * 8}?)",
            [(result, *place, *one) for place, one in groups.items()],
        )
        times = [one[1] for one in groups.values()], [one[2] for one in groups.values()]
        row = projection["exchanges"][0]
        names = bytes.fromhex(row["session"]), number, bytes.fromhex(row["analysis_key"])
        extent = min(times[0]), max(times[1])
        self.catalog.execute(
            f"INSERT INTO results VALUES ({'?,' * 9}?)",
            (result, self.number, *names, names[2], since, FOREVER, *extent),
        )
        first, last = extent
        self.catalog.execute(
            "UPDATE segments SET rows=rows+?, first=min(ifnull(first,?),?),"
            "last=max(ifnull(last,?),?) WHERE id=?",
            (len(exchanges), first, first, last, last, self.number),
        )
        self.rows += len(exchanges)

    def commit(self):
        """First the rows, then the catalog. Only the second makes them visible."""
        self.db.execute("COMMIT")
        self.catalog.execute("COMMIT")
        if self.rows >= self.segment:
            self.seal()

    def seal(self):
        """The segment never changes again, and is one file without a journal. It says for each
        kind which values there are, so a search can leave out the whole file."""
        self.db.execute(
            "CREATE TABLE summary AS SELECT relation,kind,min(low) AS low,max(high) AS high "
            "FROM groups GROUP BY relation,kind"
        )
        # A copy in one piece. Whoever still reads the open file is not in the way.
        path = self.folder / f"{self.number:06}"
        packed = path.with_suffix(".new")
        self.db.execute("VACUUM INTO ?", (str(packed),))
        self.db.close()
        with packed.open("rb") as file:
            os.fsync(file.fileno())
            sha = hashlib.file_digest(file, "sha256").hexdigest()
        packed.replace(path)
        self.catalog.execute("UPDATE segments SET sha256=? WHERE id=?", (sha, self.number))
        self.db, self.rows = None, 0

    def close(self):
        if self.db is not None:
            self.seal()
        self.catalog.close()

    # Reading.

    def _segment(self, number):
        if number not in self.open:
            query = "SELECT sha256 IS NOT NULL FROM segments WHERE id=?"
            (closed,) = self.catalog.execute(query, (number,)).fetchone()
            uri = (self.folder / f"{number:06}").absolute().as_uri() + "?mode=ro"
            uri += "&immutable=1" if closed else ""
            self.open[number] = sqlite3.connect(uri, uri=True, isolation_level=None)
        return self.open[number]

    def _plan(self, number, relation, where, step):
        """Which kinds and connections of a segment can have a match, and which of its results do.
        The same rules as for an outline decide it, so nothing that matches is left out."""
        name = number, relation, canonical(where), step
        if name in self.plans:
            return self.plans[name]
        db, options = self._segment(number), predicate.compile_options(where)
        kinds, ends = {}, _Ends(db)
        query = "SELECT kind,low,high FROM summary WHERE relation=?"
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='summary'").fetchone():
            query = "SELECT kind,min(low),max(high) FROM groups WHERE relation=? GROUP BY kind"
        used = db.execute(query, (relation,)).fetchall()
        documents = dict(db.execute("SELECT id,document FROM kinds"))
        fields = (KIND, ITEM_KIND)[relation]
        for kind, low, high in used:
            row = dict(zip(fields, json.loads(documents[kind]), strict=True))
            if not relation:
                row["read"], row["write"] = (row[k] and dict(row[k]) for k in ("read", "write"))
            kinds[kind] = row, low, high

        def possible(kind, sides, low, high):
            spans = {}
            if relation:
                spans["value"] = low, high, False
                if kind["starting_address"] is not None:
                    # The most that one message of this protocol can carry.
                    spans["address"] = (
                        kind["starting_address"],
                        kind["starting_address"] + 124,
                        False,
                    )
            return options(kind | sides, spans) != predicate.FAILS

        some = {k for k, (row, low, high) in kinds.items() if possible(row, {}, low, high)}
        if not some:
            found = self.plans[name] = kinds, ends, {}
            return found
        visible = {
            result
            for (result,) in self.catalog.execute(
                "SELECT id FROM results WHERE segment=? AND since<=? AND until>?",
                (number, step, step),
            )
        }
        places, groups = {}, ()
        if not where:
            extents = (
                "SELECT result,min(first),max(last) FROM groups WHERE relation=? GROUP BY result"
            )
            rows = db.execute(extents, (relation,))
            places = {row[0]: [*row[1:], some, set()] for row in rows if row[0] in visible}
        else:
            groups = db.execute(
                "SELECT result,kind,ends,first,last,low,high FROM groups "
                f"WHERE relation=? AND kind IN ({','.join(map(str, some))})",
                (relation,),
            )
        for result, kind, side, first, last, low, high in groups:
            if result not in visible or not possible(kinds[kind][0], ends[side], low, high):
                continue
            place = places.setdefault(result, [first, last, set(), set()])
            place[0], place[1] = min(place[0], first), max(place[1], last)
            place[2].add(kind)
            place[3].add(side)
        found = self.plans[name] = kinds, ends, places
        return found

    @staticmethod
    def _having(where):
        """Leave out in SQLite the messages that do not have one of these bytes anywhere."""
        value = where.get("value")
        return f" AND instr(words,X'{value:04x}')>0" if type(value) is int else ""

    def _rows(self, number, relation, result, chosen, before, where):
        """The rows of one result before a place, the newest first."""
        table, db = ("exchanges", "items")[relation], self._segment(number)
        some, limit = f"kind IN ({','.join(map(str, sorted(chosen)))}){self._having(where)}", 4
        while True:
            rows = db.execute(
                f"SELECT * FROM {table} WHERE result=? AND (time,member,frame,offset)<(?,?,?,?) "
                f"AND {some} ORDER BY time DESC,member DESC,frame DESC,offset DESC LIMIT {limit}",
                (result, *before),
            ).fetchall()
            yield from rows
            if len(rows) < limit:
                return
            before, limit = rows[-1][1:5], min(256, limit * 4)

    def _by_time(self, number, relation, places, before, where):
        """The same for a segment in which the rows of all connections are together."""
        kinds = set().union(*(place[2] for place in places.values())) if places else set()
        if not kinds:
            return
        table, limit = ("exchanges", "items")[relation], 128
        sides, name = set().union(*(place[3] for place in places.values())), "kind"
        if len(sides) == 1:
            table, name, kinds = f"{table} INDEXED BY {table}_ends", "ends", sides
        while True:
            rows = (
                self._segment(number)
                .execute(
                    f"SELECT * FROM {table} WHERE (time,member,frame,offset)<(?,?,?,?) "
                    f"AND {name} IN ({','.join(map(str, sorted(kinds)))}){self._having(where)} "
                    f"ORDER BY time DESC,member DESC,frame DESC,offset DESC LIMIT {limit}",
                    before,
                )
                .fetchall()
            )
            yield from (row for row in rows if row[0] in places)
            if len(rows) < limit:
                return
            before, limit = rows[-1][1:5], 1024

    def merged(self, relation, where, after, step):
        """All rows that can match, the newest first. A segment or a result is opened only once the
        walk has come to its newest row."""
        before = (FOREVER, 0, 0, 0) if after is None else after
        heap = [
            (-last, 0, (segment,), None)
            for segment, first, last in self.catalog.execute("SELECT id,first,last FROM segments")
            if first <= before[0]
        ]
        heapq.heapify(heap)

        def push(segment, rows):
            for row in rows:
                time, *place = row[1:5]
                name = tuple(-n for n in place)
                heapq.heappush(heap, (-time, 2, (*name, segment), (segment, row, rows)))
                return

        while heap:
            _, what, (*_, segment), held = heapq.heappop(heap)
            if what == 0:
                places = self._plan(segment, relation, where, step)[2]
                if self.cluster == "time":
                    push(segment, self._by_time(segment, relation, places, before, where))
                    continue
                for result, (first, last, chosen, _) in places.items():
                    if first <= before[0]:
                        held = result, chosen
                        heapq.heappush(heap, (-min(last, before[0]), 1, (result, segment), held))
            elif what == 1:
                push(segment, self._rows(segment, relation, *held, before, where))
            else:
                segment, row, rows = held
                yield segment, row
                push(segment, rows)

    def newest(self):
        """The mark that sees what was written last."""
        if self.step is None:
            (self.step,) = self.catalog.execute("SELECT max(since) FROM results").fetchone()
        return self.step

    def page(self, relation, where, limit, after=None):
        """The product's own test decides about each row. Everything before it only leaves out what
        that test would leave out."""
        relation = ("exchanges", "items").index(relation)
        match = predicate.compile_query(where, ("exchanges", "items")[relation])
        after, skip = after or (None, -1)
        # With a mark inside of a message, that message is read again.
        before = after and (*after[:3], after[3] + (skip >= 0))
        page, mark = [], None
        for segment, row in self.merged(relation, where, before, self.newest()):
            kinds, ends, _ = self._plan(segment, relation, where, self.newest())
            place = row[1:5]
            for ordinal, one in enumerate(self._shown(relation, row, kinds, ends)):
                if after == place and ordinal <= skip or match(one) is not True:
                    continue
                page.append(one)
                if len(page) == limit:
                    return page, [place, ordinal if relation else -1]
        return page, mark

    @staticmethod
    def _shown(relation, row, kinds, ends):
        result, time, member, frame, offset, kind, side, number, evidence, packet, *more = row
        _, other, *words = more
        shared = kinds[kind][0] | ends[side]
        asked, told = time, None if other is None else time + other
        if relation and shared["operation"] == "read":
            asked, told = told, asked
        one = dict(
            shared,
            result=result,
            place=[member, frame, offset],
            transaction_id=number,
            transaction=evidence,
            first_frame=str(packet),
            request_time_ns=None if asked is None else str(asked),
            response_time_ns=None if told is None else str(told),
        )
        if not relation:
            yield one
            return
        (words,), start = words, shared["starting_address"]
        for n in range(len(words) // 2):
            value = int.from_bytes(words[2 * n : 2 * n + 2])
            yield dict(one, ordinal=n, address=start + n, value=value)

    def walk(self, relation, pages):
        mark = None
        for _ in range(pages):
            mark = self.page(relation, {}, 100, mark)[1]
        return mark

    def total(self, relation, where):
        """How many rows match, if the kinds alone decide it. None if rows have to be read."""
        number = ("exchanges", "items").index(relation)
        options, found = predicate.compile_options(where), 0
        for (segment,) in self.catalog.execute("SELECT id FROM segments").fetchall():
            kinds, ends, places = self._plan(segment, number, where, self.newest())
            for result, kind, side, rows in self._segment(segment).execute(
                "SELECT result,kind,ends,rows FROM groups WHERE relation=?", (number,)
            ):
                if result in places and kind in places[result][2]:
                    answer = options(kinds[kind][0] | ends[side], {})
                    if answer != frozenset((True,)):
                        return None
                    found += rows
        return found

    def remove_tenth(self):
        """Whole files until a tenth is gone, or else the rows of those results."""
        (most,) = self.catalog.execute("SELECT max(id) FROM results").fetchone()
        last, whole = most // 10, []
        if self.segment < FOREVER:
            whole = self.catalog.execute(
                "SELECT segment FROM results GROUP BY segment HAVING min(id)<=?", (last,)
            ).fetchall()
        self.catalog.execute("BEGIN IMMEDIATE")
        for (segment,) in whole:
            self.catalog.execute("DELETE FROM segments WHERE id=?", (segment,))
            self.catalog.execute("DELETE FROM results WHERE segment=?", (segment,))
        if not whole:
            self.catalog.execute("DELETE FROM results WHERE id<=?", (last,))
        self.catalog.execute("COMMIT")
        for (segment,) in whole:
            (self.folder / f"{segment:06}").unlink()
        if not whole:
            with closing(sqlite3.connect(self.folder / "000001", isolation_level=None)) as db:
                db.execute("BEGIN IMMEDIATE")
                for table in ("groups", "exchanges", "items"):
                    db.execute(f"DELETE FROM {table} WHERE result<=?", (last,))
                db.execute("COMMIT")


class Replaced(Typed):
    """The same, but every tenth result has an end, and a second mark sees another one with the
    same rows. Those are in a file that is still written while others read it."""

    def __init__(self, folder, segment):
        super().__init__(folder, segment)
        self.again = []

    def put(self, number, projection, since=1):
        super().put(number, projection, since)
        if since == 1 and number % 10 == 3:
            self.again.append((number, projection))

    def close(self):
        if self.db is not None:
            self.seal()
        (most,) = self.catalog.execute("SELECT max(id) FROM results").fetchone()
        self.begin()
        for number, projection in self.again:
            self.catalog.execute("UPDATE results SET until=2 WHERE id=?", (number + 1,))
            self.put(most + number, projection, 2)
        self.segment = FOREVER
        self.commit()


LAYOUTS = {
    "documents": Documents,
    "one file by time": lambda folder, segment: Typed(folder, FOREVER, "time"),
    "one file by result": lambda folder, segment: Typed(folder, FOREVER, "result"),
    "segments by result": lambda folder, segment: Typed(folder, segment, "result"),
    "segments, a tenth replaced": Replaced,
    "segments with references": lambda folder, segment: Typed(folder, segment, "result", True),
}
QUESTIONS = {
    "newest, no filter": ("exchanges", {}),
    "newest values, no filter": ("items", {}),
    "common filter": ("items", dict(address=105)),
    "one device": ("exchanges", dict(server="198.51.100.77")),
    "nothing matches": ("items", dict(address=9999)),
    "one in all": ("items", dict(address=RARE["address"], value=RARE["value"])),
    # Every result has this address and values around this one. So the rows have to be read.
    "one value anywhere": ("items", dict(address=1000, value=8000)),
    "two values anywhere": ("items", dict(address=1000, value_ge=8000, value_le=8001)),
}


def ask(folder, layout, question, runs, mark):
    """In a process of its own: once with nothing in memory, and then again. To find where the
    hundredth page begins takes another process, before the files are dropped from memory."""
    if question == "find page 100":
        return LAYOUTS[layout](folder, 0).walk("exchanges", 99)
    before = peak()
    relation, where = QUESTIONS.get(question, ("exchanges", {}))
    if mark:
        mark = tuple(mark[0]) if type(mark[0]) is list else mark[0], mark[1]
    started = time.perf_counter()
    store = LAYOUTS[layout](folder, 0)
    page, _ = store.page(relation, where, 100, mark)
    cold = 1000 * (time.perf_counter() - started)
    warm = [timed(store.page, relation, where, 100, mark)[1] for _ in range(runs)]
    most = peak()
    names = [(row["request_time_ns"], row.get("ordinal"), row["transaction_id"]) for row in page]
    found = dict(cold=cold, warm=warm, rows=len(page), names=names, mib=most - before)
    if hasattr(store, "total") and question != "page 100":
        found["total"], found["count_ms"] = timed(lambda: store.total(relation, where))
    return found


def child(*arguments):
    command = [sys.executable, "-B", "-m", "scripts.storage_benchmark", "ask", *map(str, arguments)]
    made = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, check=True, timeout=1800)
    return json.loads(made.stdout)


def write(store, count, example, part):
    """Return the time for each thousand requests, one for each commit of 50 results."""
    times, spent, rows, waiting = [], 0.0, 0, 0
    for number, projection in projections(count, example, part):
        started = time.perf_counter()
        if not waiting:
            store.begin()
        store.put(number, projection)
        rows += len(projection["exchanges"])
        waiting += 1
        if waiting == 50:
            store.commit()
            waiting = 0
        spent += time.perf_counter() - started
        if not waiting:
            times.append(1e6 * spent / rows)
            spent, rows = 0.0, 0
    if waiting:
        started = time.perf_counter()
        store.commit()
        times.append(1e6 * (spent + time.perf_counter() - started) / rows)
    _, closing_ms = timed(store.close)
    return times, closing_ms


def rows(arguments):
    polls = WIDE if arguments.wide else POLLS
    example = examples(arguments.bin.resolve(), arguments.scratch, polls)
    found = []
    for count in arguments.requests:
        answers = {}
        for layout in arguments.layouts:
            if layout == "documents" and count > arguments.most_documents:
                continue
            with tempfile.TemporaryDirectory(dir=arguments.scratch) as folder:
                if shutil.disk_usage(folder).free < 2 * FREE:
                    raise SystemExit("too little free disk space")
                store = LAYOUTS[layout](folder, max(1, count // 10))
                times, closing_ms = write(store, count, example, arguments.part_size)
                one = dict(
                    requests=count,
                    requests_per_result=arguments.part_size,
                    registers=[count for _, count in polls],
                    layout=layout,
                    write_ms_per_1000=spread(times),
                    close_ms=round(closing_ms),
                    bytes_per_request=round(size(folder) / count, 1),
                    files=len(list(Path(folder).iterdir())),
                    questions={},
                )
                for question in (*QUESTIONS, "page 100"):
                    if question == "page 100" and count < 10_000:
                        continue
                    mark, tries = None, []
                    if question == "page 100":
                        mark = child(folder, layout, "find page 100", 0, "null")
                    # Reading all documents takes long, and always the same.
                    slow = layout == "documents" and count >= 10**6
                    for _ in range(1 if slow else arguments.runs):
                        forget(folder)
                        again = 1 if slow else arguments.runs
                        tries.append(child(folder, layout, question, again, json.dumps(mark)))
                    # All layouts have to find the same.
                    names = answers.setdefault(question, tries[0]["names"])
                    if any(one["names"] != names for one in tries):
                        raise SystemExit(f"{layout} has another answer to: {question}")
                    one["questions"][question] = dict(
                        rows=tries[0]["rows"],
                        cold_ms=spread([t["cold"] for t in tries], 1),
                        warm_ms=spread([ms for t in tries for ms in t["warm"]], 1),
                        memory_mib=round(max(t["mib"] for t in tries), 1),
                        total=tries[0].get("total"),
                        count_ms=spread([t.get("count_ms", 0) for t in tries], 1),
                    )
                store = LAYOUTS[layout](folder, 0)
                one["remove_tenth_ms"] = round(timed(store.remove_tenth)[1], 1)
                one["freed_share"] = round(1 - size(folder) / count / one["bytes_per_request"], 3)
                found.append(one)
                print(json.dumps(one), file=sys.stderr, flush=True)
    return found


def tail(arguments):
    """The last part of each open connection is decoded again after every file, and its rows
    replaced. Each file adds 60 requests of each connection, until the part has 600."""
    example = examples(arguments.bin.resolve(), arguments.scratch)
    parts = list(projections(CONNECTIONS * PART, example))
    with tempfile.TemporaryDirectory(dir=arguments.scratch) as folder:
        store, times, sizes = Typed(folder), [], []
        for file in range(1, 11):
            store.begin()
            started = time.perf_counter()
            for number, projection in parts:
                most = projection["exchanges"][60 * file - 1]["request_time_ns"]
                for table in ("groups", "exchanges", "items"):
                    store.db.execute(f"DELETE FROM {table} WHERE result=?", (number + 1,))
                store.catalog.execute("DELETE FROM results WHERE id=?", (number + 1,))
                shorter = {
                    k: [row for row in projection[k] if row["request_time_ns"] <= most]
                    for k in ("exchanges", "rows")
                }
                store.put(number, projection | shorter)
            store.commit()
            times.append(1000 * (time.perf_counter() - started))
            sizes.append(size(folder))
        store.close()
        return dict(
            connections=CONNECTIONS,
            new_requests_in_each_file=60 * CONNECTIONS,
            replace_ms_by_file=[round(ms) for ms in times],
            all_ms_per_1000_new_requests=round(sum(times) / (CONNECTIONS * PART / 1000), 1),
            bytes_by_file=sizes,
            bytes_after=size(folder),
        )


# --- Sessions ------------------------------------------------------------------------------------

_CATALOG = """
CREATE TABLE sessions(
    id INTEGER PRIMARY KEY, identity BLOB UNIQUE, transport INTEGER, initiator BLOB,
    initiator_port INTEGER, responder BLOB, responder_port INTEGER, scope INTEGER, first INTEGER,
    application INTEGER
);
CREATE INDEX by_first ON sessions(first);
CREATE INDEX by_initiator ON sessions(initiator, initiator_port);
CREATE INDEX by_responder ON sessions(responder, responder_port);
CREATE TABLE states(
    session INTEGER, since INTEGER, until INTEGER, last INTEGER, packets INTEGER, bytes INTEGER,
    signs INTEGER, ended INTEGER, member INTEGER, line INTEGER, PRIMARY KEY(session, since)
) WITHOUT ROWID;
CREATE INDEX newest ON states(last, session) WHERE until=4611686018427387904;
CREATE INDEX replaced ON states(until) WHERE until<4611686018427387904;
-- For an analysis: before which time all rows of this state are there.
CREATE TABLE work(
    analysis INTEGER, session INTEGER, since INTEGER, whole_before INTEGER, reason INTEGER,
    PRIMARY KEY(analysis, session, since)
) WITHOUT ROWID;
CREATE INDEX waiting ON work(analysis, since) WHERE whole_before<4611686018427387904;
CREATE TABLE results(
    id INTEGER PRIMARY KEY, analysis INTEGER, session INTEGER, first INTEGER, last INTEGER,
    replay BLOB, digest BLOB, file INTEGER, lowest INTEGER, highest INTEGER, messages INTEGER,
    left_out INTEGER, since INTEGER, until INTEGER, settled INTEGER
);
CREATE UNIQUE INDEX named ON results(analysis, replay, since);
CREATE INDEX of_session ON results(session, until);
CREATE INDEX gone ON results(until) WHERE until<4611686018427387904;
"""
_AT = "SELECT session,last,packets,bytes FROM states "


def segments(record, files, stay, come):
    """The session lines of one file after the other: some go on in all, and some are new."""
    for file in range(1, files + 1):
        lines = []
        for n in [*range(stay), *range(stay + (file - 1) * come, stay + file * come)]:
            born = 1 if n < stay else file
            last = START + file * 60_000 * MILLISECOND - (n * 7919 % 50_000) * MILLISECOND
            ends = dict(
                initiator=dict(address=f"10.{n >> 16 & 255}.{n >> 8 & 255}.{n & 255}", port=42_000),
                responder=dict(address=f"192.0.2.{n % 200}", port=502),
            )
            more = dict(
                identity=hashlib.sha256(b"%d" % n).hexdigest(),
                member=file,
                birth_member=born,
                first_timestamp_ns=str(START + (born - 1) * 60_000 * MILLISECOND + n),
                last_timestamp_ns=str(last),
                packets=dict.fromkeys(ends, str(60 * (file - born + 1))),
            )
            lines.append(canonical(dict(record, **ends, **more)))
        yield file, lines


def put_sessions(db, known, file, lines, kept):
    """Add what one file says of its sessions, in one transaction. States and results that none of
    the last snapshots has can go."""
    db.execute("BEGIN IMMEDIATE")
    for line, raw in enumerate(lines):
        row = json.loads(raw)
        name = bytes.fromhex(row["identity"])
        key = known.get(name)
        packets, size_ = (sum(map(int, row[k].values())) for k in ("packets", "payload_bytes"))
        last = int(row["last_timestamp_ns"])
        if key is None:
            key = known[name] = len(known) + 1
            ends = [
                part
                for side in ("initiator", "responder")
                for part in (row[side]["address"], row[side]["port"])
            ]
            db.execute(
                "INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?)",
                (key, name, 6, *ends, 1, int(row["first_timestamp_ns"]), key % 3),
            )
        else:
            for table in ("states", "results"):
                db.execute(
                    f"UPDATE {table} SET until=? WHERE session=? AND until={FOREVER}", (file, key)
                )
        db.execute(
            "INSERT INTO states VALUES (?,?,?,?,?,?,?,?,?,?)",
            (key, file, FOREVER, last, packets, size_, 3, 0, file, line),
        )
        db.execute("INSERT INTO work VALUES (1,?,?,?,NULL)", (key, file, last - MILLISECOND))
    if kept is not None:
        old = db.execute("SELECT session,since FROM states WHERE until<=?", (file - kept,))
        db.executemany(
            "DELETE FROM work WHERE analysis=1 AND session=? AND since=?", old.fetchall()
        )
        for table in ("results", "states"):
            db.execute(f"DELETE FROM {table} WHERE until<=?", (file - kept,))
    db.execute("COMMIT")


def finish_sessions(db, file):
    """A round of decoding has come to the end of this file, with one result for each session."""
    db.execute("BEGIN IMMEDIATE")
    waiting = db.execute(
        f"SELECT session,since,whole_before FROM work WHERE whole_before<{FOREVER} AND since<=?",
        (file,),
    ).fetchall()
    for session, since, before in waiting:
        name = hashlib.sha256(b"%d %d" % (session, since)).digest()
        times = before, before + MILLISECOND
        db.execute(
            f"INSERT INTO results VALUES (NULL,1,?,1,120,?,?,1,?,?,60,0,?,{FOREVER},NULL)",
            (session, name, name, *times, since),
        )
    db.execute(f"UPDATE work SET whole_before={FOREVER} WHERE since<=?", (file,))
    db.execute("COMMIT")


def newest_sessions(db, step, limit=100):
    """The newest sessions as a snapshot sees them. What later files replaced is few or many, but
    never more than what came since."""
    current = db.execute(
        _AT
        + "WHERE until=4611686018427387904 AND since<=? ORDER BY last DESC,session DESC LIMIT ?",
        (step, limit),
    ).fetchall()
    before = db.execute(
        _AT + "WHERE until>? AND until<4611686018427387904 AND since<=? "
        "ORDER BY last DESC,session DESC LIMIT ?",
        (step, step, limit),
    ).fetchall()
    found = sorted(current + before, key=lambda row: (-row[1], -row[0]))[:limit]
    marks = ",".join(str(row[0]) for row in found)
    names = db.execute(f"SELECT * FROM sessions WHERE id IN ({marks})").fetchall()
    return found, names


def count_work(db, step, analysis):
    """How many sessions of a snapshot have rows that are not there, and since when."""
    return db.execute(
        "SELECT count(*),min(ifnull(w.whole_before,0)) FROM states s LEFT JOIN work w "
        "ON w.analysis=? AND w.session=s.session AND w.since=s.since "
        f"WHERE s.since<=? AND s.until>? AND ifnull(w.whole_before,0)<{FOREVER}",
        (analysis, step, step),
    ).fetchall()


def other_page(db, step, where, order):
    """The first page in an order without an index, or of the sessions with one application."""
    return db.execute(
        "SELECT s.session,s.last FROM states s JOIN sessions n ON n.id=s.session "
        f"WHERE s.since<=? AND s.until>? AND {where} ORDER BY {order} DESC,s.session LIMIT 100",
        (step, step),
    ).fetchall()


def sessions(arguments):
    """Compare the index in memory, which each snapshot gets, with a catalog that grows."""
    record = example_segment(arguments.bin.resolve(), arguments.scratch)
    found = []
    with tempfile.TemporaryDirectory(dir=arguments.scratch) as folder:
        for files, kept in itertools.product(arguments.files, (None, 2)):
            path = Path(folder) / f"{files}-{kept}"
            db = sqlite3.connect(path, isolation_level=None)
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(_CATALOG)
            known, times, rounds, latest, lines_bytes = {}, [], [], {}, 0
            for file, lines in segments(record, files, arguments.stay, arguments.come):
                times.append(timed(put_sessions, db, known, file, lines, kept)[1])
                if file < files:
                    rounds.append(timed(finish_sessions, db, file)[1])
                lines_bytes += sum(map(len, lines))
                latest |= dict(enumerate(lines[: arguments.stay]))
                for line in lines[arguments.stay :]:
                    latest[len(latest)] = line
            one = dict(files=files, snapshots_kept=kept or "all", sessions=len(known))
            one["add_file_ms"] = spread(times[-20:])
            one["results_of_a_round_ms"] = spread(rounds[-20:] or [0])
            steps = dict(newest=files, one_before=files - 1, middle=files // 2, first=1)
            for name, step in steps.items():
                if step >= 1 and (kept is None or step > files - kept):
                    runs = [timed(newest_sessions, db, step)[1] for _ in range(9)]
                    one[f"page_{name}_ms"] = spread(runs)
            asked = dict(
                count_waiting=(count_work, 1),
                count_waiting_for_a_new_analysis=(count_work, 2),
                page_by_packets=(other_page, "1", "s.packets"),
                page_of_one_application=(other_page, "n.application=1", "s.last"),
            )
            for name, (question, *more) in asked.items():
                runs = [timed(question, db, files, *more)[1] for _ in range(9)]
                one[f"{name}_ms"] = spread(runs)
            finish_sessions(db, files)
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            for table in ("states", "results"):
                one[table] = db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            one |= dict(catalog_bytes=path.stat().st_size, lines_bytes=lines_bytes)
            one["bytes_per_session"] = round(one["catalog_bytes"] / len(known))
            db.close()
            if len(latest) <= session_index.MAX_ROWS:

                def build(rows=latest):
                    sorted_ = sorted(project("1" * 64, json.loads(row)) for row in rows.values())
                    with closing(sqlite3.connect(":memory:")) as memory:
                        session_index.build(memory, sorted_)

                one["index_in_memory_ms"] = spread([timed(build)[1] for _ in range(3)])
            found.append(one)
            print(json.dumps(one), file=sys.stderr, flush=True)
    return found


# --- The state after each file -------------------------------------------------------------------


class Line:
    """Captures of a line with many open connections, one file after the other."""

    def __init__(self, count):
        self.plant, self.count = Plant(), count

    def file(self, busy):
        """All connections begin in the first file. Later so many of them have a request."""
        plant = self.plant
        plant.records = []
        for n in range(busy):
            if n not in plant.connections:
                ends = f"10.{n >> 16}.{n >> 8 & 255}.{n & 255}", "192.0.2.2"
                plant.connect(n, *ends, port=1024 + n % 60_000)
                plant.now -= 3 * MILLISECOND - 3_000
            plant.read(n, 100, n & 0xFFFF, tid=1)
            # Many connections in little time, because two minutes of silence would end one.
            plant.now -= 2 * MILLISECOND - 2_000
        return plant.pcap()


def declaration(digests):
    header = dict(
        capture_point="line", epoch="11" * 32, interfaces=[dict(id=0, link_type=1, name=None)]
    )
    members = [
        dict(
            sequence=n,
            object=dict(store="local", key=f"{n}.pcap", version="v1"),
            expected_sha256=sha,
            mappings=[dict(section=0, interface=0, logical=0)],
        )
        for n, sha in enumerate(digests, 1)
    ]
    return dict(schema="pcap-evidence.capture-chain.v1", header=header, members=members)


def example_segment(binaries, scratch):
    """The line of the native index about one session."""
    with tempfile.TemporaryDirectory(dir=scratch) as folder:
        chain = Chain(binaries, Path(folder), 1)
        chain.add(1)
        return json.loads((chain.newest() / "sessions.ndjson").read_text().splitlines()[0])


class Chain:
    def __init__(self, binaries, root, count):
        self.binary, self.root, self.line = binaries / "pcap-index", root, Line(count)
        (root / "sources").mkdir()
        self.digests = []

    def add(self, busy):
        """Index one more file. Return the time in milliseconds."""
        raw = self.line.file(busy)
        self.digests.append(hashlib.sha256(raw).hexdigest())
        (self.root / f"sources/{len(self.digests)}.pcap").write_bytes(raw)
        (self.root / "chain.json").write_text(json.dumps(declaration(self.digests)))
        return self.run("chain")

    def run(self, command):
        paths = [self.root / name for name in ("chain.json", "index", "sources")]
        words = [self.binary, command, *paths, *ingest.INDEX_FLAGS]
        done = timed(lambda: subprocess.run(words, stdout=subprocess.PIPE, check=True, timeout=600))
        self.said = json.loads(done[0].stdout)
        return done[1]

    def newest(self):
        return max(
            (self.root / "index/prepared").iterdir(), key=lambda path: path.stat().st_mtime_ns
        )


def packed(state, before, scratch):
    """The size of a state, compressed, and as the difference from the one before."""
    found = dict(zlib1=len(zlib.compress(state, 1)))
    if shutil.which("zstd"):
        new, old = scratch / "new", scratch / "old"
        new.write_bytes(state)
        old.write_bytes(before)
        for name, more in dict(
            zstd3=["-3"], zstd3_difference=["-3", f"--patch-from={old}"]
        ).items():
            words = ["zstd", "-q", "-c", *more, str(new)]
            done = subprocess.run(words, stdout=subprocess.PIPE, check=True, timeout=120)
            found[name] = len(done.stdout)
    return found


def state(arguments):
    found = []
    for count in arguments.open:
        for share in (100, 1):
            busy = max(1, count * share // 100)
            files = min(arguments.files_of_state, 10 if count > 5000 else 1000)
            with tempfile.TemporaryDirectory(dir=arguments.scratch) as folder:
                root = Path(folder)
                chain = Chain(arguments.bin.resolve(), root, count)
                chain.add(count)
                times, before, after = [], b"", b""
                for _ in range(files - 1):
                    before = after
                    times.append(chain.add(busy))
                    after = (chain.newest() / "checkpoint.bin").read_bytes()
                kept = [
                    p.stat().st_size for p in (root / "index/prepared").glob("*/checkpoint.bin")
                ]
                lines = sum(
                    p.stat().st_size for p in (root / "index/prepared").glob("*/sessions.ndjson")
                )
                newest = (chain.newest() / "sessions.ndjson").read_bytes()
                one = dict(
                    open_connections=count,
                    with_traffic_in_each_file=busy,
                    files=files,
                    add_file_ms=spread(times),
                    state_bytes=len(after),
                    bytes_per_connection=round(len(after) / count, 1),
                    all_states_bytes=sum(kept),
                    every_64th_and_newest_bytes=len(after) * (1 + files // 64),
                    session_lines_bytes=lines,
                    newest_session_lines=len(newest),
                    newest_session_lines_zlib1=len(zlib.compress(newest, 1)),
                    captures_bytes=size(root / "sources"),
                    **packed(after, before, root),
                    verify_ms_per_file=round(chain.run("verify-chain") / files, 1),
                )
                found.append(one)
                print(json.dumps(one), file=sys.stderr, flush=True)
    return found


def main():
    if sys.argv[1:2] == ["ask"]:
        folder, layout, question, runs, mark = sys.argv[2:]
        print(json.dumps(ask(folder, layout, question, int(runs), json.loads(mark))))
        return
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("part", choices=("rows", "tail", "sessions", "state"))
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--requests", type=int, nargs="+", default=[10**4, 10**5, 10**6])
    parser.add_argument("--part-size", type=int, default=PART, help="requests in one result")
    parser.add_argument("--wide", action="store_true", help="each poll reads 125 registers")
    parser.add_argument("--layouts", nargs="+", choices=LAYOUTS, default=list(LAYOUTS))
    parser.add_argument("--most-documents", type=int, default=10**6)
    parser.add_argument("--files", type=int, nargs="+", default=[1, 10, 100, 1000])
    parser.add_argument("--stay", type=int, default=1000, help="sessions that go on in all files")
    parser.add_argument("--come", type=int, default=60, help="new sessions in each file")
    parser.add_argument("--open", type=int, nargs="+", default=[100, 1000, 16_384])
    parser.add_argument("--files-of-state", type=int, default=100)
    arguments = parser.parse_args()
    arguments.scratch.mkdir(parents=True, exist_ok=True)
    measure = dict(rows=rows, tail=tail, sessions=sessions, state=state)[arguments.part]
    load = os.getloadavg()
    found = measure(arguments)
    print(json.dumps(dict(machine=_machine(), load=[load, os.getloadavg()], found=found), indent=1))


if __name__ == "__main__":
    main()
