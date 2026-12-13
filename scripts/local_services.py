"""Disposable loopback backends for the optional integration rehearsal."""

import hashlib
import http.client
import multiprocessing
import re
import subprocess
import time
import tomllib
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote
from xml.etree import ElementTree

from scripts.demo import require
from tools.desktop.investigation.common import MIB, canonical, checked, digest
from tools.research.contract import decode_json

BUNDLE = Path(__file__).resolve().parents[1] / "tools/desktop/shared/bundle.toml"
IMAGES = tomllib.loads(BUNDLE.read_text())["images"]
OPENSEARCH = IMAGES["search"]
SEAWEED = IMAGES["storage"]
CLICKHOUSE = IMAGES["column"]
POSTGRES = IMAGES["postgres"]
SERVICE_OPTIONS = {
    "postgres": (
        5432,
        [
            "--memory=512m",
            "--cpus=2",
            "-e",
            "POSTGRES_HOST_AUTH_METHOD=trust",
            "-e",
            "POSTGRES_INITDB_ARGS=--locale=C --encoding=UTF8",
            POSTGRES,
            "-c",
            "shared_buffers=32MB",
            "-c",
            "max_connections=16",
            "-c",
            "max_wal_size=128MB",
            "-c",
            "min_wal_size=32MB",
            "-c",
            "timezone=UTC",
            "-c",
            "temp_file_limit=32MB",
            "-c",
            "statement_timeout=15000",
        ],
    ),
    "column": (
        8123,
        [
            "--memory=1600m",
            "--cpus=2",
            "--tmpfs=/var/log/clickhouse-server:size=32m,mode=1777",
            "-e",
            "CLICKHOUSE_SKIP_USER_SETUP=1",
            CLICKHOUSE,
            "--",
            "--send_crash_reports.enabled=false",
            "--background_schedule_pool_size=16",
            "--background_distributed_schedule_pool_size=4",
            "--background_message_broker_schedule_pool_size=4",
        ],
    ),
    "search": (
        9200,
        [
            "--memory=1600m",
            "-e",
            "discovery.type=single-node",
            "-e",
            "DISABLE_SECURITY_PLUGIN=true",
            "-e",
            "DISABLE_INSTALL_DEMO_CONFIG=true",
            "-e",
            "DISABLE_PERFORMANCE_ANALYZER_AGENT_CLI=true",
            "-e",
            "OPENSEARCH_JAVA_OPTS=-Xms384m -Xmx384m -XX:ActiveProcessorCount=2",
            OPENSEARCH,
        ],
    ),
    "storage": (
        8333,
        [
            "--memory=700m",
            "--entrypoint=weed",
            SEAWEED,
            "server",
            "-s3",
            "-s3.iam=false",
            "-master.telemetry=false",
            "-ip=127.0.0.1",
            "-ip.bind=0.0.0.0",
            "-master.volumeSizeLimitMB=32",
            "-volume.max=8",
            "-dir=/data",
        ],
    ),
}
BODY_LIMIT = 16 * MIB
REQUEST_LIMIT = 2048


def podman(*args):
    return subprocess.check_output(
        ["podman", "--remote=false", *args], timeout=40, text=True
    ).strip()


class Loopback:
    """No discovery, redirects, proxy settings or host authentication."""

    def __init__(self, address):
        host, _, port = address.partition(":")
        require(host == "127.0.0.1" and port.isdecimal(), "loopback_required", "port")
        self.port = int(port)
        require(1024 <= self.port <= 65535, "invalid_port", "port")
        # The parent pauses while the publisher subprocess uses these counters.
        self.totals = multiprocessing.Array("Q", 3)

    def send(self, method, path, body=b"", headers=None, allow=(200,)):
        require(len(body) <= BODY_LIMIT, "service_size", "request")
        with self.totals.get_lock():
            require(self.totals[0] < REQUEST_LIMIT, "service_work", "requests")
            self.totals[0] += 1
            self.totals[1] += len(body)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, body, headers or {})
            response = conn.getresponse()
            data = response.read(BODY_LIMIT + 1)
            with self.totals.get_lock():
                self.totals[2] += len(data)
            require(len(data) <= BODY_LIMIT, "service_size", "response")
            require(response.status in allow, f"service_http_{response.status}", method)
            return response.status, response.headers, data
        finally:
            conn.close()

    def json(self, method, path, body=None, allow=(200,)):
        bulk = isinstance(body, bytes)
        data = body if bulk else (b"" if body is None else canonical(body))
        headers = {"Content-Type": "application/x-ndjson" if bulk else "application/json"}
        status, _, raw = self.send(method, path, data, headers, allow)
        return status, decode_json(raw, BODY_LIMIT)

    def metrics(self):
        return dict(zip(("requests", "sent_bytes", "received_bytes"), self.totals, strict=True))


@contextmanager
def data_volume(restart):
    """Keep a private data directory across two disposable containers."""
    if not restart:
        yield None
        return
    volume = checked(podman("volume", "create"))
    try:
        yield volume
    finally:
        podman("volume", "rm", volume)


@contextmanager
def service(name, volume=None):
    port, command = SERVICE_OPTIONS[name]
    directory, options = {
        "search": ("/usr/share/opensearch/data", "size=380m,mode=1777"),
        "storage": ("/data", "size=250m"),
        "column": ("/var/lib/clickhouse", "size=380m,mode=1777"),
        "postgres": ("/var/lib/postgresql/data", "size=384m,mode=0700"),
    }[name]
    mount = (
        f"--tmpfs={directory}:{options}"
        if volume is None
        else f"--volume={checked(volume)}:{directory}:U"
    )
    image = IMAGES[name]
    actual = podman("image", "inspect", "--format", "{{.Digest}}", image)
    require(actual == image.split("@")[1], "image_digest", name)
    container = podman(
        "run",
        "--pull=never",
        "--rm",
        "--detach",
        "--timeout=420",
        "--network=slirp4netns",
        "--http-proxy=false",
        "--publish",
        f"127.0.0.1::{port}",
        "--pids-limit=640",
        "--log-opt=max-size=5mb",
        mount,
        *command,
    )
    checked(container)
    try:
        client = Loopback(podman("port", container, f"{port}/tcp"))
        if name == "postgres":
            import psycopg

            client.dsn = (
                f"host=127.0.0.1 port={client.port} dbname=postgres user=postgres "
                "connect_timeout=3 sslmode=disable"
            )
        deadline = time.monotonic() + 75
        while time.monotonic() < deadline:
            if name == "postgres":
                try:
                    with psycopg.connect(client.dsn) as connection:
                        if connection.execute("SELECT 1").fetchone() == (1,):
                            break
                except psycopg.OperationalError:
                    pass
                time.sleep(0.4)
                continue
            try:
                if client.send("GET", "/", allow=(200, 503))[0] == 200:
                    break
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.4)
        else:
            raise TimeoutError(name)
        client.container = container
        yield client
    finally:
        podman("rm", "--force", "--ignore", "--time=0", container)


class VersionedObjects:
    """S3 path-style operations in the private fixture bucket."""

    bucket = "/evidence-fixture"

    def __init__(self, client):
        self.client = client

    def initialize(self):
        self.client.send("PUT", self.bucket)
        path = self.bucket + "?versioning"
        self.client.send(
            "PUT",
            path,
            b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            b"<Status>Enabled</Status></VersioningConfiguration>",
        )
        _, _, raw = self.client.send("GET", path)
        status = ElementTree.fromstring(raw).findtext("{*}Status")
        require(status == "Enabled", "unsupported_versioning", "bucket")

    def put(self, key, data, *, previous=None, rejected=False):
        path = f"{self.bucket}/{checked(key)}"
        headers = {"If-None-Match": "*"} if previous is None else {"If-Match": previous}
        status, response, _ = self.client.send(
            "PUT", path, data, headers, allow=(200, 412) if rejected else (200,)
        )
        if rejected:
            capability = "create_only" if previous is None else "conditional_write"
            require(status == 412, "unsupported", capability)
            return None
        version, etag = response.get("x-amz-version-id"), response.get("ETag")
        require(version and version != "null" and etag, "missing_version", key)
        return dict(key=key, version=version, etag=etag, sha256=hashlib.sha256(data).hexdigest())

    def get(self, locator, *, rejected=False):
        key = checked(locator["key"])
        path = f"{self.bucket}/{key}?versionId=" + quote(locator["version"], safe="")
        status, response, data = self.client.send(
            "GET",
            path,
            headers={"If-Match": locator["etag"]},
            allow=(200, 412) if rejected else (200,),
        )
        if rejected:
            require(status == 412, "unsupported", "conditional_version_read")
            return None
        require(
            response.get("x-amz-version-id") == locator["version"]
            and response.get("ETag") == locator["etag"]
            and hashlib.sha256(data).hexdigest() == locator["sha256"],
            "source_quarantine",
            key,
        )
        return data


class Projection:
    """Visibility comes from the marker. A reader can pin that marker across compaction."""

    marker = "/fixture-control/_doc/current"
    settings = {"number_of_shards": 1, "number_of_replicas": 0}

    def __init__(self, client):
        self.client = client

    def create(self, name, properties):
        require(re.fullmatch(r"fixture-[a-z0-9-]+", name), "invalid_index", "name")
        _, result = self.client.json(
            "PUT",
            "/" + name,
            dict(settings=self.settings, mappings=dict(dynamic="strict", properties=properties)),
        )
        require(result["acknowledged"], "index_unavailable", name)

    def stage(self, name, rows):
        self.create(
            name,
            {
                "snapshot": {"type": "keyword"},
                "kind": {"type": "keyword"},
                "identity": {"type": "keyword"},
                "input": {"type": "keyword"},
                "ordinal": {"type": "long"},
                "row": {"type": "object", "enabled": False},
            },
        )
        require(0 < len(rows) <= 512, "service_work", "documents")
        parts = []
        for row in rows:
            parts.extend([canonical({"create": {"_id": digest(row)}}), canonical(row)])
        _, result = self.client.json("POST", f"/{name}/_bulk", b"\n".join(parts) + b"\n")
        require(
            result["errors"] is False
            and len(result["items"]) == len(rows)
            and all(i["create"]["status"] == 201 for i in result["items"]),
            "bulk_failure",
            name,
        )
        _, blocked = self.client.json("PUT", f"/{name}/_settings", {"index.blocks.write": True})
        require(blocked["acknowledged"], "index_writable", name)
        _, refreshed = self.client.json("POST", f"/{name}/_refresh")
        require(refreshed["_shards"]["failed"] == 0, "refresh_failure", name)
        require(self.rows([name]) == rows, "staging_mismatch", name)

    def rows(self, names, terms=None):
        require(
            0 < len(names) <= 8 and all(re.fullmatch(r"fixture-data-[a-z0-9-]+", n) for n in names),
            "invalid_index",
            "visibility",
        )
        filters = [{"term": {k: v}} for k, v in (terms or {}).items()]
        _, result = self.client.json(
            "POST",
            f"/{','.join(names)}/_search",
            dict(
                size=512,
                sort=["ordinal"],
                track_total_hits=True,
                query={"bool": {"filter": filters}},
            ),
        )
        hits = result["hits"]["hits"]
        require(
            result["timed_out"] is False
            and result["_shards"]["failed"] == 0
            and result["hits"]["total"] == {"value": len(hits), "relation": "eq"}
            and all(h["_id"] == digest(h["_source"]) for h in hits),
            "incomplete_search",
            "projection",
        )
        return [h["_source"] for h in hits]

    def read(self, pin=None):
        if pin is None:
            _, pin = self.client.json("GET", self.marker)
        source = pin["_source"]
        rows = self.rows(source["indices"])
        require(digest(rows) == source["sha256"], "projection_mismatch", "marker")
        return pin, rows

    def publish(self, previous, names, expected, *, stale=False):
        require(digest(self.rows(names)) == digest(expected), "projection_mismatch", "staging")
        if previous is None:
            path = self.marker + "?op_type=create"
        else:
            path = (
                self.marker
                + f"?if_seq_no={previous['_seq_no']}"
                + f"&if_primary_term={previous['_primary_term']}"
            )
        status, result = self.client.json(
            "PUT",
            path,
            dict(indices=names, sha256=digest(expected)),
            allow=(200, 201, 409) if stale else (200, 201),
        )
        if stale:
            require(
                status == 409 and result["error"]["type"] == "version_conflict_engine_exception",
                "unsupported",
                "create_only" if previous is None else "conditional_write",
            )
