"""One optional application provider at a time, with real CLI and authenticated HTTP requests."""

import hashlib
import http.client
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

from scripts import demo, local_services, session_reference
from scripts.demo import require
from tools.desktop import providers
from tools.desktop.investigation import session_index
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.desktop.investigation.session_query import FIELDS, Plan, encode
from tools.desktop.server import Manager, Server
from tools.desktop.workspace import Workspace

SERVICES = {"postgres": "postgres", "clickhouse": "column", "opensearch": "search"}


@contextmanager
def binding(root, provider):
    profile = root / "profile.toml"
    config = f'[providers]\nsessions = "{provider}"\n'
    with ExitStack() as stack:
        if provider in SERVICES:
            client = stack.enter_context(local_services.service(SERVICES[provider]))
            if provider == "postgres":
                from tools.desktop.shared.state import State, migrate

                migrate(client.dsn)
                state = State(client.dsn, digest("qualification"), digest("reader"))
                state.bootstrap("session qualification")
                config += f'[shared]\nworkspace="{state.workspace}"\nactor="{state.actor}"\n'
                stack.enter_context(patch.dict(os.environ, PCAP_POSTGRES_DSN=client.dsn))
            else:
                var = "PCAP_" + provider.upper()
                stack.enter_context(patch.dict(os.environ, {var: f"127.0.0.1:{client.port}"}))
        profile.write_text(config)
        yield profile


def cli(root, binary, profile, operation, request):
    result = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "tools.desktop.workspace",
            "--workspace",
            root / "ws",
            "--capture-root",
            root / "captures",
            "--bin-dir",
            binary,
            "--disk-bytes",
            str(512 << 20),
            "--profile",
            profile,
            operation,
            canonical(request).decode(),
        ],
        check=True,
        timeout=60,
        stdout=subprocess.PIPE,
    )
    return json.loads(result.stdout)


@contextmanager
def desktop_api(root, binary, profile):
    with ExitStack() as stack:
        manager = Manager(
            root / "captures",
            root / "ws",
            engine=binary / "pcap-product",
            disk_budget=512 << 20,
            **providers.load(profile),
        )
        stack.callback(manager.close)
        server = Server(("127.0.0.1", 0), manager)
        stack.callback(server.server_close)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        stack.callback(thread.join, 5)
        stack.callback(server.shutdown)
        headers = {
            "Content-Type": "application/json",
            "Origin": server.origin,
            "Authorization": "Bearer " + server.token,
        }

        def invoke(operation, request, expected=200):
            conn = http.client.HTTPConnection(*server.server_address, timeout=30)
            try:
                conn.request("POST", "/api/workspace/" + operation, canonical(request), headers)
                reply = conn.getresponse()
                data = json.loads(reply.read())
                require(reply.status == expected, "http", data.get("error", operation))
                return data
            finally:
                conn.close()

        yield invoke, server


def check_spans(directory, target, opened):
    require(opened["verification"] == "record_verified", "records", "open")
    expected = {(p["member"], p["frame"]): p for p in target["packets"]}
    spans = []
    for bundle in opened["bundles"]:
        for ref in bundle["references"]:
            if ref["type"] != "span":
                continue
            member = ref["member"]
            packet = expected[member, ref["frame"]]
            for field in (
                "object",
                "record_offset",
                "source_sha256",
                "record_length",
                "record_sha256",
                "data_offset",
            ):
                require(ref[field] == packet[field], "packet", field)
            raw = (directory / f"{member}.pcap").read_bytes()
            start = int(packet["record_offset"]) + packet["data_offset"] + ref["packet_offset"]
            chunk = raw[start : start + ref["length"]]
            require(
                len(chunk) == ref["length"]
                and hashlib.sha256(chunk).hexdigest() == ref["bytes_sha256"],
                "span",
                "bytes",
            )
            spans.append(ref)
    require({r["member"] for r in spans} == {1, 2}, "span", "cross_file")
    return dict(count=len(spans), sha256=digest(spans))


def edge_cases(root, binary, profile):
    """Include exact extrema and adjacent >2^53 values absent from the native fixture."""
    spec = providers.load(profile)
    spec.pop("event_layout")
    owner = Workspace(root / "edges", root / "captures", binary, max_bytes=512 << 20, **spec)
    source = []
    stamps = [-(2**127), -1, None, 2**53, 2**53 + 1, 2**127 - 1]
    for i, stamp in enumerate(stamps):
        key = digest(["input", i % 2])
        source.append(
            dict(
                input=key,
                session=digest(["session", i]),
                scope_id=digest(["scope", i]),
                transport="udp" if i == 2 else "tcp",
                initiator_ip=f"2001:db8::{i + 1}",
                initiator_port=i,
                responder_ip="ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                responder_port=65535,
                frame_count=str([1, 2**53, 2**53 + 1, 2**64 - 1, 42, 42][i]),
                payload_bytes=str(2**64 - 1 - i),
                first_ns=None if stamp is None else str(stamp),
                last_ns=None if stamp is None else str(max(stamp, 0)),
                tcp_closed=None if i == 2 else i % 2 == 0,
            )
        )
    rows = sorted(tuple(None if r[k] is None else encode(k, r[k]) for k in FIELDS) for r in source)
    coverage = dict(sessions=len(rows), untimed=1, gaps=[])
    generation = digest(source)
    tests = [
        dict(sort=dict(field="first_ns", direction="desc")),
        dict(sort=dict(field="initiator_ip", direction="asc")),
        dict(sort=dict(field="frame_count", direction="desc")),
        dict(group_by="first_ns"),
        dict(group_by="tcp_closed"),
        dict(where={"not": {"first_ns_gt": str(2**53)}}),
        dict(where={"payload_bytes_ge": str(2**64 - 2)}),
        dict(where={"first_ns_lt": "1", "last_ns_ge": "0"}),
        dict(where={"initiator_ip": "2001:0db8::3", "initiator_port": 65535}),
        dict(where={"initiator_ip": "2001:0db8::3", "initiator_port": 2}),
    ]
    built = root / "boundaries"
    built.mkdir()
    results = []
    with session_index._reader(owner, built, generation, rows) as db:
        session_index.verify(db, rows)
        for test in tests:
            req = dict(snapshot=generation, limit=1, **test)
            cursor = None
            for expected in session_reference.pages(req, source, coverage):
                plan = Plan.parse(dict(req, cursor=cursor) if cursor else req)
                page = plan.page(db.run(plan), coverage)
                require(page == expected, "boundary_mismatch", test)
                results.append(page)
                cursor = page["next_cursor"]
    return dict(pages=len(results), sha256=digest(results))


def browser_check(server, pin, targets, source, provider):
    # Chromium requires a short Unix socket path. Own only this temporary profile.
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="pcap-sessions-") as folder:
        child = subprocess.run(
            ["node", Path(__file__).with_suffix(".cjs")],
            check=True,
            timeout=65,
            env={
                k: v
                for k, v in os.environ.items()
                if k not in ("PCAP_POSTGRES_DSN", "PCAP_CLICKHOUSE", "PCAP_OPENSEARCH")
            }
            | dict(TMPDIR=folder),
            input=canonical(
                dict(
                    origin=server.origin,
                    token=server.token,
                    provider=provider,
                    pin=pin,
                    targets={k: v["identity"] for k, v in targets.items()},
                )
            ),
            stdout=subprocess.PIPE,
        )
    report = json.loads(child.stdout)
    return dict(
        version=report["version"],
        spans={
            name: check_spans(source / name, target, report["opened"][name])
            for name, target in targets.items()
        },
    )


def postgres_recovery(root, binary, profile, pin, manifest):
    """Exercise a reused source marker in a second private, disposable workspace."""
    from tools.desktop.investigation.session_postgres import TABLE
    from tools.desktop.shared.state import State, database

    owner = providers.load(profile)["shared"]
    other = State(owner.dsn, digest("second-workspace"), digest("second-actor"))
    other.bootstrap("second fixture")
    ws = Workspace(
        root / "ws", root / "captures", binary, shared=other, session_provider="postgres"
    )
    request = dict(snapshot=pin)
    generation = manifest["generation"]

    def refuse(operation):
        try:
            ws.call(operation, request)
        except Problem as exc:
            require(exc.code == "projection_mismatch", "recovery_failure", operation)
        else:
            raise Problem("incomplete_projection", operation, "inspect_fixture")

    def count(state):
        with database(owner.dsn) as db:
            return db.execute(
                f"SELECT count(*) FROM {TABLE} WHERE workspace=%s AND generation=%s",
                (state.workspace, generation),
            ).fetchone()[0]

    expected = manifest["identity"]["coverage"]["sessions"]
    require(count(owner) == expected and count(other) == 0, "scope", "before")
    refuse("search-sessions")
    require(count(other) == 0, "implicit_write", "sessions")
    for attempt in range(2):
        require(ws.call("publish-sessions", request) == manifest, "rebuild", "manifest")
        require(count(other) == expected and count(owner) == expected, "rebuild", "rows")
        hit = ws.call("search-sessions", request)["rows"][0]
        with database(owner.dsn) as db:
            if attempt == 0:
                db.execute(
                    f"DELETE FROM {TABLE} WHERE workspace=%s AND generation=%s",
                    (other.workspace, generation),
                )
            else:
                db.execute(
                    f"DELETE FROM {TABLE} WHERE workspace=%s AND generation=%s "
                    "AND input=%s AND session=%s",
                    (other.workspace, generation, hit["input"], hit["session"]),
                )
        refuse("search-sessions")
    refuse("publish-sessions")
    require(count(other) == expected - 1 and count(owner) == expected, "scope", "after")
    return dict(other_workspace=True, empty_rebuilt=True, partial_rejected=True)


def run(root, binary, provider, *, browser=False):
    source = root / "captures"
    source.mkdir()
    targets = {name: demo.fixture(source, name) for name in ("modbus", "dnp3")}
    w = Workspace(root / "ws", source, binary, max_bytes=512 << 20)
    w.call("init", {})
    missing = source / "modbus/2.pcap"
    raw = missing.read_bytes()
    missing.unlink()
    w.call("import", dict(path="modbus/chain.json", gaps=[2]))
    old = w.call("refresh", {})["snapshot"]
    missing.write_bytes(raw)
    for name in targets:
        w.call("import", dict(path=name + "/chain.json"))
    pin = w.call("refresh", {})["snapshot"]
    samples = {}
    with binding(root, provider) as profile:
        boundaries = edge_cases(root, binary, profile)
        chrome = None
        if browser:
            with desktop_api(root, binary, profile) as (_, server):
                chrome = browser_check(server, pin, targets, source, provider)
        for key in (old, pin):
            start = time.perf_counter_ns()
            built = cli(root, binary, profile, "publish-sessions", dict(snapshot=key))
            samples[key] = dict(
                cli_publish_ns=time.perf_counter_ns() - start,
                already_published=browser and key == pin and provider != "sqlite",
                manifest=built,
            )
            again = cli(root, binary, profile, "publish-sessions", dict(snapshot=key))
            require(
                built == again and built["identity"]["provider"] == provider, "retry", "publish"
            )
        if provider == "postgres":
            samples[pin]["recovery"] = postgres_recovery(
                root, binary, profile, pin, samples[pin]["manifest"]
            )
        request = dict(snapshot=pin, limit=2, sort=dict(field="tcp_closed", direction="desc"))
        first = cli(root, binary, profile, "search-sessions", request)
        require(first == w.call("search-sessions", request), "cli", "rows")
        for attempt in range(2):
            with desktop_api(root, binary, profile) as (call, server):
                for key in (pin, old, pin):
                    _, inputs = w.repo.open_snapshot(w.repo.load(), key)
                    rows, coverage = session_reference.native_rows(inputs)
                    records = session_reference.records(inputs)
                    queries = [
                        dict(limit=2, sort=dict(field="tcp_closed", direction="desc")),
                        dict(limit=1, group_by="tcp_closed"),
                        dict(where={"not": {"tcp_closed": True}}),
                        dict(
                            where={
                                "first_ns_lt": "1700000001000000000",
                                "last_ns_ge": "1700000000000000000",
                            }
                        ),
                        dict(
                            where={"or": [{"initiator_ip": "192.0.2.1"}, {"responder_port": 502}]}
                        ),
                    ]
                    elapsed = []
                    for spec in queries:
                        query = dict(snapshot=key, **spec)
                        cursor = None
                        for expected in session_reference.pages(query, rows, coverage, records):
                            req = dict(query, cursor=cursor) if cursor else query
                            start = time.perf_counter_ns()
                            page = call("search-sessions", req)
                            elapsed.append(time.perf_counter_ns() - start)
                            require(page == expected, "http", "page")
                            cursor = page["next_cursor"]
                    samples[key].setdefault("http_runs_ns", []).append(elapsed)
                continued = dict(request, limit=3, cursor=first["next_cursor"])
                require(
                    call("search-sessions", continued) == w.call("search-sessions", continued),
                    "http",
                    "resume",
                )
                for bad in (
                    dict(continued, snapshot=old),
                    dict(continued, where={"transport": "tcp"}),
                ):
                    refused = call("search-sessions", bad, 400)
                    require(refused["error"] == "invalid_cursor", "http", "cursor")
                for name, target in targets.items():
                    selection = dict(snapshot=pin, where={"session": target["identity"]})
                    (hit,) = call("search-sessions", selection)["rows"]
                    opened = call("open", dict(snapshot=pin, link=hit["link"]))
                    require(
                        opened == w.call("open", dict(snapshot=pin, link=hit["link"])),
                        "http",
                        "evidence",
                    )
                    samples[pin][name] = check_spans(source / name, target, opened)
                    if attempt == 0:
                        continue
                    # Fault only the disposable private import. Preserve original fixture bytes.
                    packet = target["packets"][0]
                    path = (
                        inputs[hit["input"]]["directory"] / "sources" / f"{packet['member']}.pcap"
                    )
                    before = path.read_bytes()
                    damaged = bytearray(before)
                    damaged[int(packet["record_offset"]) + packet["data_offset"]] ^= 1
                    try:
                        path.write_bytes(damaged)
                        failure = call("open", dict(snapshot=pin, link=hit["link"]), 400)
                        require(failure["error"] == "source_mismatch", "modified_record", name)
                    finally:
                        path.write_bytes(before)
                    blocked = call("open", dict(snapshot=pin, link=hit["link"]), 400)
                    require(
                        blocked["error"] == "invalid_index"
                        and blocked.get("field") == "source_quarantined",
                        "quarantine",
                        name,
                    )
                    samples[pin][name]["quarantine_after_restore"] = True
    return dict(
        schema="pcap-evidence.session-qualification.v1",
        browser=chrome,
        provider=provider,
        old=old,
        repaired=pin,
        reopens=2,
        boundaries=boundaries,
        results=samples,
    )


def main():
    parser = demo.common_parser(__doc__)
    parser.add_argument("--scratch", required=True, type=Path)
    parser.add_argument("--browser", action="store_true")
    parser.add_argument("provider", choices=("sqlite", "sqlite-file", "duckdb", *SERVICES))
    args = parser.parse_args()
    demo.preflight(args.bin, args.scratch, args.external_bytes, reserve=2 << 30)
    with tempfile.TemporaryDirectory(dir=args.scratch) as folder:
        print(json.dumps(run(Path(folder), args.bin, args.provider, browser=args.browser)))


if __name__ == "__main__":
    main()
