"""Measure the local topology, witness drill-down, and a fixed replay trace on Linux."""

import argparse
import json
import resource
import subprocess
import sys
import tempfile
from pathlib import Path
from time import perf_counter_ns

from scripts import topology_fixture as fixture
from scripts.bench_replay import JOB_LIMITS, SOURCE_LIMIT, WORKSPACE_LIMIT, _machine, _rchar
from tools.desktop.investigation import topology_index
from tools.desktop.investigation.common import digest
from tools.desktop.investigation.repository import file_hash
from tools.desktop.workspace import Workspace

TRACE = (0, 0, 1, 0, 0, 0, 1, 0)


def cpu():
    total = 0
    for who in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN):
        usage = resource.getrusage(who)
        total += usage.ru_utime + usage.ru_stime
    return round(total * 1e9)


def inventory(files):
    unique = {}
    for path in files:
        if path.is_file():
            info = path.stat()
            unique[info.st_dev, info.st_ino] = info
    return dict(
        allocated=sum(f.st_blocks * 512 for f in unique.values()),
        logical=sum(f.st_size for f in unique.values()),
        files=len(unique),
    )


def access(ws, link, expected):
    request = dict(snapshot=link["snapshot"], link=link, limits=JOB_LIMITS)
    before, overhead = _rchar()
    used = cpu()
    tick = perf_counter_ns()
    job = ws.call("run-job", request)
    result = ws.call("open-job", dict(snapshot=link["snapshot"], key=job["key"]))
    elapsed = perf_counter_ns() - tick
    cpu_ns = cpu() - used
    after, _ = _rchar()
    if result.get("digests") != "digests_consistent" or result["state"] != "complete":
        raise ValueError("job verification failed")
    sha = job["manifest_sha256"]
    if expected.setdefault(job["key"], sha) != sha:
        raise ValueError("replay after eviction changed the result")
    return dict(
        cache_hit=job["cache_hit"],
        elapsed_ns=elapsed,
        cpu_ns=cpu_ns,
        read_bytes=after - before - overhead,
        key=job["key"],
        manifest_sha256=sha,
    )


def evict(ws, key):
    if ws.call("evict-job", dict(key=key))["outcome"] != "evicted":
        raise ValueError("eviction refused")


def run(root, binary):
    captures = [fixture.ROOT / name for name in ("1.pcap", "alpha.json")]
    if sum(f.stat().st_size for f in captures) > SOURCE_LIMIT:
        raise ValueError("source limit")
    ws = Workspace(root, fixture.ROOT, binary, max_bytes=WORKSPACE_LIMIT)
    ws.call("import", dict(path="alpha.json"))
    snapshot = ws.call("refresh", {})
    pin = snapshot["snapshot"]
    samples = []

    def measure(op, request, phase):
        tick = perf_counter_ns()
        result = ws.call(op, dict(request, snapshot=pin))
        samples.append(
            dict(
                op=op,
                phase=phase,
                elapsed_ns=perf_counter_ns() - tick,
                digest=digest(result),
                **ws.graph_metrics,
            )
        )
        return result

    view = measure("topology", {}, "original")
    ids = {n["address"]: n["id"] for n in view["nodes"] if n["scope"]["vlans"] == [10]}
    query = dict(schema=topology_index.SCHEMA, operation="two_hop", start=ids[fixture.NAT])
    expected_peers = set(ids.values()) - {ids[fixture.NAT], ids[fixture.CLIENT]}
    for i in range(4):
        for reuse in (True, False) if i % 2 == 0 else (False, True):
            if not reuse:
                ws._graph_view = None
            result = measure("graph-query", query, "reuse" if reuse else "temporary")
            if {row["node"] for row in result["rows"]} != expected_peers:
                raise ValueError("scoped traversal mismatch")
    for name in fixture.FLOWS:
        measure("topology", dict(time_ns=fixture.interval(name)), "distinct_window")
    edge = result["rows"][0]["witnesses"][0]["edge"]
    page = measure("topology", dict(edge=edge), "contributors")
    links = [item["link"] for item in page["sessions"]]
    if len(links) != 2:
        raise ValueError("expected two repeated NAT observations")

    identities = {}
    traces = {}
    for policy, keep in (("replay", 0), ("selected", 1), ("retained", 2)):
        build = [access(ws, link, identities) for link in links[:keep]]
        initial = inventory(root.rglob("*"))
        trials = []
        for n in TRACE:
            sample = access(ws, links[n], identities)
            if sample["cache_hit"] != (n < keep):
                raise ValueError("unexpected cache state")
            if n >= keep:
                evict(ws, sample["key"])
            trials.append(dict(sample, session=n))
        traces[policy] = dict(
            build=build, initial=initial, trials=trials, retained=inventory(root.rglob("*"))
        )
        for sample in build:
            evict(ws, sample["key"])

    start = perf_counter_ns()
    access(ws, links[0], identities)
    changed = measure("topology", dict(protocol="modbus"), "new_replay")
    (decoded,) = changed["edges"]
    detail = measure("topology", dict(edge=decoded["link"], link=links[0]), "decoded_detail")
    (row,) = detail["rows"]
    verified = ws.call(
        "evidence",
        dict(
            snapshot=pin,
            link=links[0],
            analysis_key=row["analysis_key"],
            bundle_sha256=row["bundle_sha256"],
            references=[row["value_reference"]],
            bases=["source_records", "reproduced_derivation"],
        ),
    )
    elapsed = perf_counter_ns() - start
    if {r["outcome"] for r in verified["results"]} != {"verified"}:
        raise ValueError("witness verification failed")
    return dict(
        schema="pcap-evidence.graph-workspace-benchmark.v1",
        machine=_machine(),
        revision=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        command=sys.argv,
        script_sha256=file_hash(Path(__file__)),
        limits=dict(job=JOB_LIMITS, source_bytes=SOURCE_LIMIT, workspace_bytes=WORKSPACE_LIMIT),
        sources={p.name: file_hash(p) for p in captures},
        snapshot=snapshot,
        trace=list(TRACE),
        policies=traces,
        graph=samples,
        verified_evidence_ns=elapsed,
        evidence_sha256=digest(verified),
        producers=inventory(ws.native.paths.values()),
        capture_bytes=captures[0].stat().st_size,
        stored_source=inventory((ws.repo.path / "work").glob("*/sources/*.pcap")),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--scratch", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.scratch, prefix="graph-") as tmp:
        print(json.dumps(run(Path(tmp), args.bin.resolve(strict=True)), sort_keys=True))


if __name__ == "__main__":
    main()
