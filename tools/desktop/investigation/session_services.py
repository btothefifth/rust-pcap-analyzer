"""Optional isolated loopback service adapters for synthetic session trials."""

import http.client
import json
import os
import re
import time
from contextlib import contextmanager
from urllib.parse import urlencode

from tools.research.contract import decode_json

from .common import MAX_DOC, Problem, canonical, checked, digest
from .session_query import FIELDS, MAX_ROWS, NULLABLE, Atom
from .session_sql import compile_sql


def require(ok, code, artifact):
    if not ok:
        raise Problem(code, artifact, "check_provider")


def address(provider):
    value = os.environ.get("PCAP_" + provider.upper(), "")
    host, _, port = value.partition(":")
    require(
        host == "127.0.0.1" and port.isdecimal() and len(port) <= 5 and 1024 <= int(port) <= 65535,
        "loopback_required",
        provider,
    )
    return int(port)


class Loopback:
    """No proxy, redirects or discovery. A fresh request budget per operation."""

    def __init__(self, port):
        self.port = port
        self.remaining = 64

    def send(self, method, path, body=b"", headers=None):
        require(self.remaining > 0 and len(body) <= MAX_DOC, "service_work", "sessions")
        self.remaining -= 1
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request(method, path, body, headers or {})
            response = connection.getresponse()
            data = response.read(MAX_DOC + 1)
            require(response.status == 200 and len(data) <= MAX_DOC, "service_response", "sessions")
            return response.status, response.headers, data
        except (OSError, http.client.HTTPException) as exc:
            raise Problem("provider_unavailable", "sessions", "check_provider") from exc
        finally:
            connection.close()

    def json(self, method, path, body=None):
        bulk = isinstance(body, bytes)
        data = body if bulk else (b"" if body is None else canonical(body))
        headers = {"Content-Type": "application/x-ndjson" if bulk else "application/json"}
        status, _, raw = self.send(method, path, data, headers)
        return status, decode_json(raw, MAX_DOC)


def connect(provider, generation, port):
    client = Loopback(port)
    name = "sessions_" + checked(generation)
    if provider == "clickhouse":
        driver = ClickHouse(client, name, tuned=True)
        require(
            driver.command("SELECT version()").startswith(b"26.3."), "provider_version", provider
        )
        return driver
    require(provider == "opensearch", "unsupported_provider", provider)
    require(
        client.json("GET", "/")[1]["version"]["number"] == "2.19.3", "provider_version", provider
    )
    return OpenSearch(client, name, tuned=True)


def documents(rows):
    for row in rows:
        yield canonical(dict(zip(FIELDS, row, strict=True))) + b"\n"


class ClickHouse:
    def __init__(self, client, name="sessions", *, tuned=False):
        require(re.fullmatch(r"sessions(?:_[a-f0-9]{64})?", name), "binding", "sessions")
        self.client, self.name, self.tuned = client, name, tuned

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
        types = {k: "Nullable(String)" if k in NULLABLE else "String" for k in FIELDS}
        order = "transport,input,session"
        if self.tuned:
            types["transport"] = "LowCardinality(String)"
            for k in ("initiator_port", "responder_port"):
                types[k] = "UInt16"
            for k in ("payload_bytes", "frame_count"):
                types[k] = "UInt64"
            order = "transport,ifNull(first_ns,''),input,session"
        schema = ", ".join(f"{k} {types[k]}" for k in FIELDS)
        self.command(f"CREATE TABLE {self.name} ({schema}) ENGINE=MergeTree ORDER BY ({order})")
        if rows:
            data = f"INSERT INTO {self.name} FORMAT JSONEachRow\n".encode() + b"".join(
                documents(rows)
            )
            self.client.send("POST", "/?max_threads=2&max_execution_time=15", data)

    def source(self):
        if not self.tuned:
            return self.name
        widths = {"initiator_port": 5, "responder_port": 5, "frame_count": 20, "payload_bytes": 20}
        columns = ", ".join(
            f"leftPad(toString({k}),{widths[k]},'0') AS {k}" if k in widths else k for k in FIELDS
        )
        return f"(SELECT {columns} FROM {self.name})"

    def query(self, sql, params=()):
        sql = sql.replace("FROM sessions ", f"FROM {self.source()} ")
        raw = self.command(sql + " FORMAT JSONCompactEachRow", params)
        return [tuple(json.loads(line)) for line in raw.splitlines()]

    def ordered(self):
        return self.query(
            f"SELECT {', '.join(FIELDS)} FROM sessions ORDER BY input, session LIMIT {MAX_ROWS + 1}"
        )

    def run(self, plan):
        return self.query(*compile_sql(plan))

    def explain(self, plan):
        sql, params = compile_sql(plan)
        return self.command(
            "EXPLAIN indexes=1 " + sql.replace("FROM sessions ", f"FROM {self.source()} "), params
        ).decode()

    def size(self):
        return int(
            self.command(
                "SELECT sum(bytes_on_disk) FROM system.parts "
                "WHERE database='default' AND table=? AND active",
                (self.name,),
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


class PointInTime:
    """Reuse the exact audited Lucene segments within a short, renewable lease."""

    def __init__(self, port):
        self.port = port
        self.token = None
        self.renew_at = 0

    def close(self):
        token, self.token = self.token, None
        if token:
            try:
                Loopback(self.port).json("DELETE", "/_search/point_in_time", {"pit_id": [token]})
            except (Problem, ValueError):
                # A stopped service or an expired lease cannot prevent local shutdown.
                pass

    @contextmanager
    def bind(self, reader):
        now = time.monotonic()
        fresh = self.token is None or now >= self.renew_at
        try:
            if fresh:
                self.close()
                _, result = reader.client.json(
                    "POST",
                    reader.base
                    + "/_search/point_in_time?keep_alive=2m&allow_partial_pit_creation=false",
                )
                shards = result["_shards"]
                self.token = result["pit_id"]
                require(
                    isinstance(self.token, str)
                    and 0 < len(self.token) <= 16384
                    and shards["successful"] == shards["total"] == 1
                    and not shards["failed"],
                    "incomplete_search",
                    reader.name,
                )
                self.renew_at = now + 60
            reader.pit = self.token
            yield fresh
        except BaseException:
            self.close()
            raise


class OpenSearch:
    def __init__(self, client, name="sessions", *, tuned=False):
        require(re.fullmatch(r"sessions(?:_[a-f0-9]{64})?", name), "binding", "sessions")
        self.client, self.name, self.tuned = client, name, tuned
        self.base = "/" + name
        self.pit = None

    def load(self, rows):
        settings = dict(
            number_of_shards=1,
            number_of_replicas=0,
            refresh_interval="-1",
            max_result_window=MAX_ROWS + 1,
        )
        props = {k: {"type": "keyword"} for k in FIELDS}
        if self.tuned:
            settings["codec"] = "best_compression"
        _, reply = self.client.json(
            "PUT",
            self.base,
            dict(
                settings=settings,
                mappings=dict(dynamic="strict", properties=props, _meta=dict(schema="sessions.v1")),
            ),
        )
        require(reply["acknowledged"], "service_response", self.name)
        for start in range(0, len(rows), 4096):
            batch = rows[start : start + 4096]
            bulk = b"".join(
                canonical(dict(create={"_id": digest(row[:2])})) + b"\n" + doc
                for row, doc in zip(batch, documents(batch), strict=True)
            )
            refresh = "true" if start + len(batch) == len(rows) else "false"
            _, reply = self.client.json("POST", f"{self.base}/_bulk?refresh={refresh}", bulk)
            require(
                not reply["errors"]
                and len(reply["items"]) == len(batch)
                and all(
                    result["create"]["status"] == 201 and result["create"]["_id"] == digest(row[:2])
                    for row, result in zip(batch, reply["items"], strict=True)
                ),
                "bulk_failure",
                "sessions",
            )
        _, reply = self.client.json("PUT", self.base + "/_settings", {"index.blocks.write": True})
        require(reply["acknowledged"], "service_response", self.name)

    def _row(self, hit):
        row = tuple(hit["_source"][k] for k in FIELDS)
        require(
            hit["_index"] == self.name and hit["_id"] == digest(row[:2]),
            "projection_mismatch",
            self.name,
        )
        return row

    def search(self, req):
        base = self.base
        if self.pit is not None:
            base = ""
            req = dict(req, pit=dict(id=self.pit, keep_alive="2m"))
        _, data = self.client.json(
            "POST",
            base + "/_search?allow_partial_search_results=false&request_cache=false",
            req,
        )
        shards = data["_shards"]
        require(
            data.get("pit_id", self.pit) == self.pit
            and not data["timed_out"]
            and not data.get("terminated_early", False)
            and not shards["failed"]
            and shards["successful"] == shards["total"] == 1,
            "incomplete_search",
            self.name,
        )
        return data

    def ordered(self):
        req = dict(size=1024, sort=[{"input": "asc"}, {"session": "asc"}], track_total_hits=True)
        rows = []
        while True:
            data = self.search(req)["hits"]
            total = data["total"]
            require(
                total["relation"] == "eq" and total["value"] <= MAX_ROWS, "view_limit", self.name
            )
            hits = data["hits"]
            rows.extend(self._row(hit) for hit in hits)
            if len(rows) == total["value"]:
                return rows
            require(hits and len(rows) < total["value"], "incomplete_search", self.name)
            req["search_after"] = hits[-1]["sort"]

    def run(self, plan):
        req = {"query": search_filter(plan.expression), "track_total_hits": False}
        if plan.group:
            key = dict(field=plan.group, missing_bucket=True, missing_order="last")
            groups = dict(sources=[dict(value=dict(terms=key))])
            req.update(size=0, aggs=dict(counts=dict(composite=groups)))
            skip = plan.offset
            while True:
                groups["size"] = 1024 if skip >= 1024 else skip + plan.limit + 1
                result = self.search(req)["aggregations"]["counts"]
                buckets = result["buckets"]
                if len(buckets) > skip or not result.get("after_key") or not buckets:
                    return [(b["key"]["value"], b["doc_count"]) for b in buckets[skip:]]
                skip -= len(buckets)
                groups["after"] = result["after_key"]
        req["sort"] = [
            {k: dict(order="desc" if desc else "asc", missing="_last")} for k, desc in plan.order
        ]
        if self.tuned and plan.offset:
            # Resolve one complete seek key against the same write-blocked generation.
            boundary = self.search({**req, "from": plan.offset - 1, "size": 1, "_source": False})
            hits = boundary["hits"]["hits"]
            if not hits:
                return []
            req["search_after"] = hits[0]["sort"]
        else:
            req["from"] = plan.offset
        req["size"] = plan.limit + 1
        hits = self.search(req)["hits"]["hits"]
        return [self._row(hit) for hit in hits]

    def size(self):
        return self.client.json("GET", self.base + "/_stats/store")[1]["_all"]["primaries"][
            "store"
        ]["size_in_bytes"]
