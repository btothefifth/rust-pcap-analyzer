"""Adapters for the synthetic, single-snapshot query experiment only."""

from __future__ import annotations

import csv
import json
import sqlite3
from contextlib import closing, contextmanager
from urllib.parse import urlencode

from scripts.demo import require
from scripts.local_services import service
from tools.desktop.investigation import session_index
from tools.desktop.investigation.common import canonical
from tools.desktop.investigation.session_query import FIELDS, MAX_ROWS, NULLABLE, Atom


@contextmanager
def embedded(name, root, rows):
    if name == "sqlite":
        path = root / "sessions.sqlite"
        db = sqlite3.connect(path, check_same_thread=False)
        with closing(db):
            if rows is not None:
                session_index.build(db, rows)
            else:
                db.execute("PRAGMA query_only=ON")
            yield Embedded(db, path)
        return

    import duckdb

    path = root / "sessions.parquet"
    with duckdb.connect(
        config={"threads": 2, "memory_limit": "256MB", "max_temp_directory_size": "0B"}
    ) as db:
        if rows is not None:
            src = root / "rows.csv"
            with src.open("x", newline="") as out:
                csv.writer(out).writerows(rows)
            db.read_csv(
                str(src), header=False, columns=dict.fromkeys(FIELDS, "VARCHAR")
            ).write_parquet(str(path))
        db.read_parquet(str(path)).create_view("sessions")
        yield Embedded(db, path)


class Embedded:
    def __init__(self, db, path):
        self.db, self.path = db, path

    def run(self, plan):
        with closing(self.db.cursor()) as cur:
            return cur.execute(*plan.sql()).fetchall()

    def size(self):
        return self.path.stat().st_size


def documents(rows):
    for row in rows:
        yield canonical(dict(zip(FIELDS, row, strict=True))) + b"\n"


class ClickHouse:
    def __init__(self, client):
        self.client = client

    def command(self, sql, params=()):
        chunks = sql.split("?")
        require(len(chunks) == len(params) + 1, "binding", "column")
        args = {f"param_v{i}": value for i, value in enumerate(params)}
        statement = chunks[0] + "".join(
            f"{{v{i}:String}}" + suffix for i, suffix in enumerate(chunks[1:])
        )
        return self.client.send(
            "POST",
            "/?" + urlencode(dict(max_threads=2, max_execution_time=15, **args)),
            statement.encode(),
        )[2]

    def load(self, rows):
        types = ", ".join(k + (" Nullable(String)" if k in NULLABLE else " String") for k in FIELDS)
        self.command(
            f"CREATE TABLE sessions ({types}) ENGINE=MergeTree ORDER BY (transport,input,session)"
        )
        data = b"INSERT INTO sessions FORMAT JSONEachRow\n" + b"".join(documents(rows))
        self.client.send("POST", "/?max_threads=2", data)

    def run(self, plan):
        sql, params = plan.sql()
        raw = self.command(sql + " FORMAT JSONCompactEachRow", params)
        return [tuple(json.loads(line)) for line in raw.splitlines()]

    def size(self):
        return int(
            self.command(
                "SELECT sum(bytes_on_disk) FROM system.parts "
                "WHERE database='default' AND table='sessions' AND active"
            )
        )


def _exclude(test):
    return {"bool": {"must_not": [test]}}


def search_filter(node, inverted=False):
    """Push NOT to leaves. A missing value satisfies neither side of a comparison."""
    if not isinstance(node, Atom):
        if node.op == "not":
            return search_filter(node.terms[0], not inverted)
        if not node.terms:
            return {"match_none" if inverted else "match_all": {}}
        clauses = [search_filter(child, inverted) for child in node.terms]
        if (node.op == "or") != inverted:
            return {"bool": {"should": clauses, "minimum_should_match": 1}}
        return {"bool": {"filter": clauses}}
    key, op, value = node.field, node.op, node.value
    exists = {"exists": {"field": key}}
    if value is None:
        return exists if (op == "ne") != inverted else _exclude(exists)
    if op in ("eq", "ne"):
        clause = {"term": {key: value}}
        inverted ^= op == "ne"
    else:
        comparison = {"le": "lte", "ge": "gte"}.get(op, op)
        clause = {"range": {key: {comparison: value}}}
    if inverted:
        return {"bool": {"filter": [exists], "must_not": [clause]}}
    return clause


class OpenSearch:
    def __init__(self, client):
        self.client = client

    def load(self, rows):
        settings = dict(
            number_of_shards=1,
            number_of_replicas=0,
            refresh_interval="-1",
            max_result_window=MAX_ROWS + 1,
        )
        props = {k: {"type": "keyword"} for k in FIELDS}
        self.client.json(
            "PUT",
            "/sessions",
            dict(settings=settings, mappings=dict(dynamic="strict", properties=props)),
        )
        for start in range(0, len(rows), 4096):
            batch = rows[start : start + 4096]
            bulk = b"".join(b'{"create":{}}\n' + doc for doc in documents(batch))
            refresh = "true" if start + len(batch) == len(rows) else "false"
            _, reply = self.client.json("POST", f"/sessions/_bulk?refresh={refresh}", bulk)
            require(not reply["errors"] and len(reply["items"]) == len(batch), "bulk", "sessions")
        self.client.json("PUT", "/sessions/_settings", {"index.blocks.write": True})

    def run(self, plan):
        req = {"query": search_filter(plan.expression), "track_total_hits": False}
        if plan.group:
            key = dict(field=plan.group, missing_bucket=True, missing_order="last")
            groups = dict(size=plan.offset + plan.limit + 1, sources=[dict(value=dict(terms=key))])
            req.update(size=0, aggs=dict(counts=dict(composite=groups)))
        else:
            req.update(
                {
                    "from": plan.offset,
                    "size": plan.limit + 1,
                    "sort": [
                        {k: dict(order="desc" if desc else "asc", missing="_last")}
                        for k, desc in plan.order
                    ],
                }
            )
        _, data = self.client.json(
            "POST", "/sessions/_search?allow_partial_search_results=false&request_cache=false", req
        )
        require(not data["timed_out"] and not data["_shards"]["failed"], "partial", "search")
        if plan.group:
            buckets = data["aggregations"]["counts"]["buckets"]
            return [(b["key"]["value"], b["doc_count"]) for b in buckets[plan.offset :]]
        return [tuple(hit["_source"][k] for k in FIELDS) for hit in data["hits"]["hits"]]

    def size(self):
        return self.client.json("GET", "/sessions/_stats/store")[1]["_all"]["primaries"]["store"][
            "size_in_bytes"
        ]


@contextmanager
def server(name, volume):
    with service(name, volume) as client:
        yield (ClickHouse if name == "column" else OpenSearch)(client)
