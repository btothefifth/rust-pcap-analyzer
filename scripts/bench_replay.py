"""Measure verified local replay misses and hits on Linux.

    python3 -B -m scripts.bench_replay --bin target/release --scratch DIR --runs 3

Use a private temporary workspace per dataset. Each invocation measures one
synchronous run-job call, with input preparation and cache eviction outside the
clock. No system page cache is flushed. Print one JSON document on success.
"""

import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from scripts.bench import Session
from scripts.fixture_builder import ROOT, pcap
from tools.desktop.investigation import job_key
from tools.desktop.investigation.common import canonical, checked, digest
from tools.desktop.storage import census
from tools.desktop.workspace import Workspace

ROTATED = ("modbus", "dnp3", "boundary", "long")
SIZES = (1, 4, 16)
WORKSPACE_LIMIT = 256 << 20
JOB_LIMITS = dict(max_bytes=8 << 20, timeout_ms=30_000)
SOURCE_LIMIT = 1 << 16


def _session(count):
    session = Session(0)
    steps = list(session.steps)
    # Keep both the handshake and close. Only emitted steps advance TCP sequence numbers.
    selected = [*steps[: count + 1], steps[-1]]
    frames = [session.segment(*segment) for step in selected for segment in step]
    if len(frames) != 6 + 3 * count:
        raise ValueError("scripts.bench.Session traffic shape changed")
    return pcap(frames, lambda i: (1_700_000_000, 50 * i))


def _inputs(root, case):
    captures = root / "captures"
    captures.mkdir()
    if case in ROTATED:
        folder = ROOT / "fixtures/rotated" / case
        target = json.loads((folder / "expected.json").read_bytes())["sessions"]["target"]
        wanted = target["identity"]
        frames = len(target["packets"])
        source = "chain.json"
        files = [folder / source, *sorted(folder.glob("*.pcap"))]
        if sum(f.stat().st_size for f in files) > SOURCE_LIMIT:
            raise ValueError("fixture size exceeds benchmark input budget")
        for file in files:
            (captures / file.name).write_bytes(file.read_bytes())
    else:
        wanted = None
        frames = 6 + 3 * case
        source = "session.pcap"
        (captures / source).write_bytes(_session(case))
    inputs = {}
    for path in sorted(captures.iterdir()):
        raw = path.read_bytes()
        inputs[path.name] = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    return source, inputs, wanted, frames


def _workspace(directory, bin_dir):
    return Workspace(
        directory / "workspace", directory / "captures", bin_dir, max_bytes=WORKSPACE_LIMIT
    )


def _rchar():
    raw = Path("/proc/self/io").read_bytes()
    fields = dict(line.split() for line in raw.splitlines())
    return int(fields[b"rchar:"]), len(raw)


def _trial(directory, bin_dir, request):
    import resource

    workspace = _workspace(directory, bin_dir)
    before, overhead = _rchar()
    started = time.perf_counter_ns()
    result = workspace.call("run-job", request)
    elapsed = time.perf_counter_ns() - started
    after, _ = _rchar()
    service = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    child = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    if result["state"] != "complete":
        raise RuntimeError(f"replay failed: {result.get('error', result['state'])}")
    manifest = result["manifest"]
    if result["manifest_sha256"] != digest(manifest):
        raise RuntimeError("result manifest digest mismatch")
    return dict(
        key=checked(result["key"]),
        manifest_sha256=digest(manifest),
        result_bytes=len(canonical(manifest)) + sum(f["bytes"] for f in manifest["files"]),
        cache_hit=result["cache_hit"],
        elapsed_ns=elapsed,
        rchar_bytes=after - before - overhead,
        service_maxrss_kib=service,
        child_maxrss_kib=child,
    )


def _measure(directory, bin_dir, request):
    # Linux reports lifetime high-water marks. Use a fresh interpreter per
    # sample so previous cold calls cannot inflate subsequent warm samples.
    output = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "scripts.bench_replay",
            "--bin",
            bin_dir,
            "--scratch",
            directory,
            "--trial",
        ],
        input=canonical(request),
        stdout=subprocess.PIPE,
        check=True,
        timeout=120,
    )
    sample = json.loads(output.stdout)
    sample["workspace_bytes"] = census(directory / "workspace").bytes
    sample["scratch_bytes"] = census(directory).bytes
    return sample


def _summarize(samples):
    return dict(
        runs=len(samples),
        cache_hits=sum(row["cache_hit"] for row in samples),
        median_ms=round(statistics.median(row["elapsed_ns"] for row in samples) / 1e6, 3),
        median_rchar_bytes=statistics.median(row["rchar_bytes"] for row in samples),
        peak_process_rss_kib=max(
            max(row["child_maxrss_kib"], row["service_maxrss_kib"]) for row in samples
        ),
        max_retained_scratch_bytes=max(row["scratch_bytes"] for row in samples),
    )


def _benchmark(directory, case, bin_dir, runs):
    source, inputs, wanted, frames = _inputs(directory, case)
    workspace = _workspace(directory, bin_dir)
    workspace.call("init", {})
    workspace.call("import", dict(path=source))
    view = workspace.call("refresh", {})
    pin = view["snapshot"]
    page = workspace.call("query", dict(snapshot=pin, limit=100))
    if page["pending"] or page["next_cursor"]:
        raise RuntimeError("benchmark requires one complete session page")
    (row,) = (item for item in page["sessions"] if wanted is None or item["identity"] == wanted)
    if int(row["frame_count"]) != frames:
        raise RuntimeError("unexpected session frame count")
    request = dict(snapshot=pin, link=row["link"], limits=JOB_LIMITS)
    snapshot, datasets = workspace.repo.open_snapshot(workspace.repo.load(), pin)
    envelope = job_key.envelope(
        snapshot, datasets[row["link"]["input"]], row["identity"], limits=JOB_LIMITS
    )
    baseline = census(directory / "workspace").bytes
    trials = {"cold": [], "warm": []}
    identity = None
    for n in range(runs):
        if n:
            result = workspace.call("evict-job", dict(key=identity["key"]))
            if result["outcome"] != "evicted":
                raise RuntimeError("previous replay result was not evicted")
        for phase in trials:
            sample = _measure(directory, bin_dir, request)
            if sample["key"] != envelope["key"]:
                raise RuntimeError("replay key does not match the pinned inputs")
            if sample["cache_hit"] is not (phase == "warm"):
                raise RuntimeError(f"unexpected cache state during {phase} trial")
            actual = {name: sample.pop(name) for name in ("key", "manifest_sha256", "result_bytes")}
            if identity is not None and actual != identity:
                raise RuntimeError("job key, manifest or size changed across trials")
            identity = actual
            trials[phase].append(sample)
    return dict(
        dataset=case if case in ROTATED else f"bench-modbus-{case}",
        exchanges=None if case in ROTATED else case,
        sources=inputs,
        capture_bytes=sum(row["bytes"] for name, row in inputs.items() if name.endswith(".pcap")),
        frames=frames,
        link=row["link"],
        snapshot_input=view["inputs"][0],
        key_inputs=envelope["inputs"],
        analysis=view["analysis"],
        workspace_before_replay_bytes=baseline,
        **identity,
        summary={phase: _summarize(rows) for phase, rows in trials.items()},
        trials=trials,
    )


def _machine():
    cpuinfo = Path("/proc/cpuinfo").read_text()
    model = next(
        (
            line.split(":", 1)[1].strip()
            for line in cpuinfo.splitlines()
            if line.startswith("model name")
        ),
        platform.machine(),
    )
    return dict(
        kernel=platform.release(),
        cpu=model,
        logical_cpus=os.cpu_count(),
        available_cpus=len(os.sched_getaffinity(0)),
        host_ram_bytes=os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE"),
        python=platform.python_version(),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--runs", type=int, choices=range(3, 11), default=3)
    parser.add_argument("--trial", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("requires Linux /proc/self/io and getrusage in KiB")
    bin_dir = args.bin.resolve(strict=True)
    scratch = args.scratch.resolve(strict=True)
    if args.trial:
        print(json.dumps(_trial(scratch, bin_dir, json.load(sys.stdin))))
        return
    report = dict(
        machine=_machine(),
        binaries=bin_dir.name,
        runs=args.runs,
        limits=dict(
            source_bytes=SOURCE_LIMIT,
            workspace_bytes=WORKSPACE_LIMIT,
            trial_timeout_seconds=120,
            job=JOB_LIMITS,
        ),
        method=dict(
            latency="perf_counter_ns around Workspace.call('run-job') in a fresh interpreter",
            cold="result absent or evicted before each pair. OS page cache retained",
            warm="same persistent workspace and key, verified cache hit after the cold trial",
            reads=(
                "Linux /proc/self/io rchar delta including waited children, minus the initial "
                "counter read. Logical bytes include pipes and executable hashes. "
                "Physical disk traffic is unmeasured."
            ),
            rss=(
                "Linux ru_maxrss in KiB. Maximum of service process and largest waited child. "
                "Each is a separate lifetime high-water mark."
            ),
            disk=(
                "Logical bytes retained after each call by census. Scratch includes staged "
                "inputs and workspace, excludes transient staging peaks."
            ),
        ),
        datasets=[],
    )
    for case in (*ROTATED, *SIZES):
        with tempfile.TemporaryDirectory(prefix="replay-bench-", dir=scratch) as path:
            dataset = _benchmark(Path(path), case, bin_dir, args.runs)
            if report["datasets"] and dataset["analysis"] != report["datasets"][0]["analysis"]:
                raise RuntimeError("analysis profile or executable set changed during benchmark")
            report["datasets"].append(dataset)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
