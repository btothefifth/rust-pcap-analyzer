"""Bounded undirected SQLite experiment, independent of the desktop session cap."""

import argparse
import hashlib
import json
import platform
import random
import sqlite3
import statistics
import subprocess
import sys
import time
from array import array
from pathlib import Path

from scripts.storage_cost import crossover

SEED = 82179
SCALES = (20_000, 60_000, 1_000_000)
ENTITIES = 4000
PAIRS = 20_000
STARTS = 100
# Each observation is represented once per direction. Ordinal is its implicit rowid.
JOINS = """
SELECT peer FROM {table} WHERE endpoint=?1
UNION SELECT b.peer FROM {table} a JOIN {table} b ON b.endpoint=a.peer
 WHERE a.endpoint=?1 AND b.peer<>?1"""
NARROW = """
WITH neighbors AS MATERIALIZED (SELECT DISTINCT peer FROM occurrence WHERE endpoint=?1)
SELECT peer FROM neighbors UNION SELECT b.peer FROM neighbors a JOIN occurrence b
 ON b.endpoint=a.peer WHERE b.peer<>?1"""
PLANS = dict(
    ordinary=JOINS.format(table="occurrence"),
    neighbor_first=NARROW,
    cached_pairs=JOINS.format(table="pair"),
)


def fixture():
    rng = random.Random(SEED)
    pairs = {(i, j) for i in range(4) for j in rng.sample(range(4, ENTITIES), 250)}
    while len(pairs) < PAIRS:
        pairs.add(tuple(sorted(rng.sample(range(ENTITIES), 2))))
    return sorted(pairs), rng.sample(range(ENTITIES), STARTS)


def directed(pairs, count):
    rng = random.Random(SEED + 1)
    for i in range(count):
        a, b = pairs[i] if i < len(pairs) else rng.choice(pairs)
        yield a, b
        yield b, a


def oracle(pairs, starts):
    neighbors = [set() for _ in range(ENTITIES)]
    for a, b in pairs:
        neighbors[a].add(b)
        neighbors[b].add(a)
    return {s: neighbors[s].union(*(neighbors[n] for n in neighbors[s])) - {s} for s in starts}


def adjacency(db):
    rows = [array("H") for _ in range(ENTITIES)]
    for a, b in db.execute("SELECT DISTINCT endpoint,peer FROM occurrence"):
        rows[a].append(b)
    return rows


def query(rows, s):
    result = set(rows[s])
    for n in rows[s]:
        result.update(rows[n])
    result.discard(s)
    return result


def experiment(db, count, pairs, starts, expected):
    clock = time.perf_counter_ns
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("PRAGMA max_page_count=65536")
    db.execute("PRAGMA automatic_index=OFF")
    db.execute("CREATE TABLE occurrence(endpoint INTEGER NOT NULL, peer INTEGER NOT NULL)")
    tick = clock()
    db.executemany("INSERT INTO occurrence VALUES (?,?)", directed(pairs, count))
    load_ns = clock() - tick
    tick = clock()
    db.execute("CREATE INDEX by_endpoint ON occurrence(endpoint,peer)")
    index_ns = clock() - tick
    page = db.execute("PRAGMA page_size").fetchone()[0]

    def size():
        return db.execute("PRAGMA page_count").fetchone()[0] * page

    baseline = size()
    tick = clock()
    db.execute("""CREATE TABLE pair(endpoint INTEGER, peer INTEGER,
               PRIMARY KEY(endpoint,peer)) WITHOUT ROWID""")
    db.execute("INSERT INTO pair SELECT DISTINCT endpoint,peer FROM occurrence")
    pair_ns = clock() - tick
    tick = clock()
    compact = adjacency(db)
    compact_ns = clock() - tick
    plans = {
        name: list(db.execute("EXPLAIN QUERY PLAN " + sql, (starts[0],)))
        for name, sql in PLANS.items()
    }
    samples = []
    names = [*PLANS, "adjacency"]
    for i, s in enumerate(starts):
        turn = i % len(names)
        for name in names[turn:] + names[:turn]:
            tick = clock()
            if name == "adjacency":
                answer = query(compact, s)
            else:
                answer = {row[0] for row in db.execute(PLANS[name], (s,))}
            elapsed = clock() - tick
            if answer != expected[s]:
                raise ValueError(f"oracle mismatch for {s} at {count} using {name}")
            samples.append(dict(start=s, layout=name, ns=elapsed, returned=len(answer)))
    means = {
        name: statistics.mean(t["ns"] for t in samples if t["layout"] == name) for name in names
    }
    builds = dict(cached_pairs=pair_ns, adjacency=compact_ns)
    pair_size = size() - baseline
    # Charge one complete replacement from the same immutable observations
    # as a sensitivity bound, separate from each cold build.
    tick = clock()
    db.execute("DELETE FROM pair")
    db.execute("INSERT INTO pair SELECT DISTINCT endpoint,peer FROM occurrence")
    pair_refresh_ns = clock() - tick
    tick = clock()
    refreshed = adjacency(db)
    compact_refresh_ns = clock() - tick
    if compact != refreshed:
        raise ValueError("adjacency changed on refresh")
    refresh = dict(cached_pairs=pair_refresh_ns, adjacency=compact_refresh_ns)
    return dict(
        occurrences=count,
        directed_rows=count * 2,
        load_ns=load_ns,
        index_ns=index_ns,
        indexed_bytes=baseline,
        pair_bytes=pair_size,
        refresh_ns=refresh,
        break_even_one_refresh={
            key: crossover(ns + refresh[key], means["neighbor_first"] - means[key])
            for key, ns in builds.items()
        },
        adjacency_bytes=sys.getsizeof(compact) + sum(map(sys.getsizeof, compact)),
        build_ns=builds,
        plans=plans,
        samples=samples,
        mean_ns=means,
        break_even_queries={
            key: crossover(ns, means["neighbor_first"] - means[key]) for key, ns in builds.items()
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--million", action="store_true", help="include isolated largest scale")
    args = parser.parse_args()
    pairs, starts = fixture()
    expected = oracle(pairs, starts)
    results = []
    for count in SCALES if args.million else SCALES[:2]:
        db = sqlite3.connect(":memory:")
        try:
            results.append(experiment(db, count, pairs, starts, expected))
        finally:
            db.close()
        print(count, results[-1]["mean_ns"], results[-1]["break_even_queries"], file=sys.stderr)
    print(
        json.dumps(
            dict(
                schema="pcap-evidence.graph-benchmark.v1",
                seed=SEED,
                starts=starts,
                command=sys.argv,
                platform=platform.platform(),
                python=platform.python_version(),
                sqlite=sqlite3.sqlite_version,
                storage=":memory:",
                sql=PLANS,
                revision=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                pairs_sha256=hashlib.sha256(json.dumps(pairs).encode()).hexdigest(),
                answers_sha256=hashlib.sha256(
                    json.dumps([sorted(expected[s]) for s in starts]).encode()
                ).hexdigest(),
                entities=ENTITIES,
                pairs=len(pairs),
                readers=1,
                results=results,
            ),
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
