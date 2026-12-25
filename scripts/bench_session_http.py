"""Warm pinned session searches through the desktop HTTP server, one provider per process."""

import json
import platform
import subprocess
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

from scripts import bench_queries, demo, local_services, qualify_sessions, session_reference
from scripts.bench_queries import timed
from scripts.demo import require
from tools.desktop.investigation import session_index, session_postgres, session_services
from tools.desktop.investigation.common import digest
from tools.desktop.investigation.repository import file_hash


@contextmanager
def measure(provider):
    """Observe one serial request, including calls made in the HTTP handler thread."""
    search = session_index.Index.search
    inventory = session_index.inventory
    verify = session_index.verify
    send = session_services.Loopback.send
    sample = dict(adapter_ns=0, inventory_ns=0, file_bytes_hashed=0, ordered_ns=0, ordered_rows=0)
    ordered = dict(http_requests=0, sent_bytes=0, received_bytes=0, sql_statements=0)
    other = dict(ordered)
    phase = other

    def adapter(index, plan):
        result, sample["adapter_ns"] = timed(search, index, plan)
        return result

    def hash_file(path):
        sample["file_bytes_hashed"] += path.stat().st_size
        return file_hash(path)

    def check_files(*args):
        metadata, elapsed = timed(inventory, *args)
        sample["inventory_ns"] += elapsed
        return metadata

    def check_rows(reader, rows):
        nonlocal phase
        phase = ordered
        try:
            _, elapsed = timed(verify, reader, rows)
            sample["ordered_ns"] += elapsed
            sample["ordered_rows"] += len(rows)
        finally:
            phase = other

    def service_request(client, method, path, body=b"", headers=None):
        response = send(client, method, path, body, headers)
        phase["http_requests"] += 1
        phase["sent_bytes"] += len(body)
        phase["received_bytes"] += len(response[2])
        return response

    with ExitStack() as stack:
        stack.enter_context(patch.object(session_index.Index, "search", adapter))
        stack.enter_context(patch.object(session_index, "inventory", check_files))
        stack.enter_context(patch.object(session_index, "file_hash", hash_file))
        stack.enter_context(patch.object(session_index, "verify", check_rows))
        stack.enter_context(patch.object(session_services.Loopback, "send", service_request))
        if provider == "postgres":
            connection = session_postgres.driver().Connection
            execute = connection.execute

            def statement(db, *args, **kwargs):
                phase["sql_statements"] += 1
                return execute(db, *args, **kwargs)

            stack.enter_context(patch.object(connection, "execute", statement))
        yield dict(sample=sample, ordered=ordered, other=other)


def trials(call, provider, exact, first, *source):
    # Use the real cursor and an independent reference for both pages, including coverage.
    reference = session_reference.pages(first, *source)
    start = call("search-sessions", first)
    require(start == next(reference) and start["next_cursor"], "page", "first")
    continuation = dict(first, cursor=start["next_cursor"])
    (hit,) = session_reference.pages(exact, *source)
    require(len(hit["rows"]) == 1, "fixture", "exact")
    cases = {"exact": (exact, hit), "continuation": (continuation, next(reference))}
    for name, (request, expected) in cases.items():
        require(call("search-sessions", request) == expected, "warmup", name)
    samples = []
    for n in range(8):
        for name in reversed(cases) if n % 2 else cases:
            request, expected = cases[name]
            with measure(provider) as metrics:
                page, elapsed = timed(call, "search-sessions", request)
            require(page == expected, "http_parity", name)
            sample = metrics.pop("sample")
            require(0 < sample["adapter_ns"] <= elapsed, "timing", name)
            samples.append(dict(query=name, http_ns=elapsed, **sample, **metrics))
    return dict(
        workload={k: r for k, (r, _) in cases.items()},
        results_sha256=digest([v for _, v in cases.values()]),
        samples=samples,
    )


def run(root, binary, provider, scale):
    pin, rows, targets, workspace, data = bench_queries.prepare(root, binary, scale)
    workspace.session_index.close()
    source, coverage = session_reference.native_rows(data)
    records = session_reference.records(data)
    exact = dict(snapshot=pin, where=dict(session=targets[0]["identity"]))
    first = dict(snapshot=pin, limit=100)
    service = qualify_sessions.SERVICES.get(provider)
    with (
        qualify_sessions.binding(root, provider) as profile,
        qualify_sessions.desktop_api(root, binary, profile) as (call, _),
    ):
        manifest = call("publish-sessions", dict(snapshot=pin))
        require(manifest["identity"]["provider"] == provider, "session_provider", provider)
        results = trials(call, provider, exact, first, source, coverage, records)
    return dict(
        schema="pcap-evidence.session-http-benchmark.v1",
        revision=subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=demo.ROOT, timeout=5, text=True
        ).strip()
        if (demo.ROOT / ".git").exists()
        else None,
        implementation_sha256={
            p.name: file_hash(p)
            for p in (
                Path(__file__),
                Path(bench_queries.__file__),
                Path(qualify_sessions.__file__),
                Path(session_reference.__file__),
                demo.ROOT / "tools/desktop/snapshots.py",
                *sorted((demo.ROOT / "tools/desktop/investigation").glob("session*.py")),
            )
        },
        platform=platform.platform(),
        python=platform.python_version(),
        provider=provider,
        image=local_services.IMAGES.get(service),
        binaries={name: file_hash(path) for name, path in workspace.native.paths.items()},
        manifest=manifest,
        scale=scale,
        sessions=len(rows),
        # All fields use canonical ASCII keys. Exclude NULLs, separators and wire framing.
        ordered_field_bytes=sum(len(value) for row in rows for value in row if value is not None),
        **results,
    )


def main():
    parser = demo.common_parser(__doc__)
    parser.add_argument("--scratch", required=True, type=Path)
    parser.add_argument("--scale", type=int, choices=range(1, 7), default=6)
    parser.add_argument("provider", choices=tuple(session_index.LAYOUTS))
    args = parser.parse_args()
    demo.preflight(args.bin, args.scratch, args.external_bytes, reserve=4 << 30)
    with tempfile.TemporaryDirectory(dir=args.scratch) as folder:
        print(json.dumps(run(Path(folder), args.bin, args.provider, args.scale)))


if __name__ == "__main__":
    main()
