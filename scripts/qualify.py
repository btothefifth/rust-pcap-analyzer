"""Exercise local fixture migration, backup, restore and optional filesystem contract probes."""

import hashlib
import json
import math
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from scripts import demo
from scripts.portable_migration import COPY_LIMIT, Rehearsal, inventory, verify
from tools.desktop.backup import search
from tools.desktop.investigation import snapshots
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.desktop.investigation.integrity import datasets
from tools.desktop.investigation.repository import file_hash
from tools.desktop.storage import census

PROBES = {
    "create_only": "native::tests::immutable_objects_are_create_only_and_stay_in_their_namespace",
    "conditional_write": "native::tests::"
    "exactly_one_conditional_write_wins_from_the_same_generation",
    "alias_nonmember_and_stale_marker": "native::tests::"
    "removing_a_nonmember_or_stale_marker_fails_the_entire_request",
    "conditional_read": "source::tests::exact_versions_delete_markers_and_conditional_reads",
    "quarantine": "source::tests::"
    "unavailable_is_retryable_but_a_confirmed_truncation_quarantines_that_copy",
    "interrupted_publication": "catalog::tests::"
    "interrupted_publication_only_exposes_a_complete_member",
    "process_recovery": "catalog::tests::processes_race_the_cursor_and_recover_after_abrupt_stop",
    "stale_publisher": "catalog::tests::stale_applier_and_compactor_cannot_replace_a_new_marker",
    "compaction": "catalog::tests::a_full_alias_can_compact_to_publish_a_waiting_commit",
    "reconciliation": "catalog::tests::"
    "unrelated_alias_members_are_removed_and_missing_ones_restored",
}


def benchmark_rows(path):
    """Admit numeric fields only. These are supplied data, never qualification performed here."""
    with path.open("rb") as stream:
        raw = stream.read(65537)
    demo.require(0 < len(raw) <= 65536, "benchmark_size", "bench-jsonl")
    rows = []
    for line in raw.splitlines():
        sample = json.loads(line)
        demo.require(
            sample["command"] in ("pcap-index", "pcap-session"), "benchmark_command", "bench-jsonl"
        )
        row = {
            k: sample[k]
            for k in ("source_bytes", "output_bytes", "seconds", "peak_rss_kib", "exit")
        }
        for name, value in row.items():
            demo.require(
                (type(value) is int or (name == "seconds" and type(value) is float))
                and abs(value) < 2**63
                and math.isfinite(value)
                and (value >= 0 or name == "exit"),
                "benchmark_metric",
                name,
            )
        rows.append(dict(command=sample["command"], **row))
    return dict(input_sha256=hashlib.sha256(raw).hexdigest(), samples=rows)


def probes(binary, root, report):
    results = report["native_tests"] = {}
    report["native_tests_sha256"] = file_hash(binary)
    for name, case in PROBES.items():
        report["step"] = name
        start = time.monotonic_ns()
        result = subprocess.run(
            [binary, "--exact", case, "--test-threads=1"],
            capture_output=True,
            timeout=60,
            check=False,
            env={"HOME": str(root), "TMPDIR": str(root), "PATH": os.environ["PATH"]},
        )
        ok = result.returncode == 0 and b"1 passed; 0 failed" in result.stdout
        results[name] = dict(
            outcome="passed" if ok else "unsupported", test_ns=time.monotonic_ns() - start
        )
        demo.require(ok, "probe_failed", name)


def extend(workspace, findings):
    for name, path in (
        ("map.json", "crates/bundle/tests/fixtures/fc23-map.json"),
        ("fallback.pcap", "fixtures/semantics/modbus_fc23_split.pcap"),
    ):
        source = demo.ROOT / path
        demo.require(source.stat().st_size <= demo.SOURCE_BYTES, "source_budget", name)
        shutil.copyfile(source, workspace.capture_root / name)
    call = workspace.call
    link = findings[1]["link"]
    job = call("run-job", dict(snapshot=link["snapshot"], link=link, limits=demo.JOB_LIMITS))
    demo.require(job["state"] == "complete", "job_failed", "replay")
    findings[1]["analysis_key"] = job["key"]
    call("import", dict(path="fallback.pcap"))
    pin = call("refresh", dict(register_map="map.json"))["snapshot"]
    annotation = call("annotate", dict(snapshot=pin, labels=[], assets=[]))
    call("pin", dict(snapshot=annotation["snapshot"]))


def observations(manager, request):
    ws = manager.current()
    state = ws.repo.load()
    pages = {}
    for pin in state["snapshots"]:
        query = ws.call("query", dict(snapshot=pin, limit=100))
        demo.require(not query["pending"] and not query["next_cursor"], "projection_pending", pin)
        unassigned = ws.call("unassigned", dict(snapshot=pin, limit=100))
        demo.require(not unassigned["next_cursor"], "incomplete_query", pin)
        pages[pin] = digest([query, unassigned])
    _, inputs = ws.repo.open_snapshot(state, request["snapshot"])
    exports = []
    for item in request["selections"]:
        link = item["link"]
        data = inputs[link["input"]]
        with tempfile.TemporaryDirectory(dir=manager.root) as folder:
            manifest = search(
                ws, data, "export-session", link["session"], folder, "--pin", *data["pin"]
            )
            demo.require(
                manifest["verification"] == "record_verified"
                and file_hash(Path(folder) / "session.pcapng") == manifest["sha256"],
                "unverified_export",
                link["session"],
            )
            exports.append(digest([manifest["sha256"], manifest["packets"], manifest["pins"]]))
    return digest([pages, exports])


def verify_case(ws, request, case):
    previous = ws.call(
        "case-verify", dict(manifest_sha256=case["manifest_sha256"], pin=case["pin"])
    )
    demo.require(
        previous["workspace"]["outcome"] == "available"
        and all(f["reproduction"] == "reproduced" for f in previous["findings"]),
        "case_dependency_mismatch",
        case["manifest_sha256"],
    )
    demo.require(ws.call("case-export", request) == case, "case_mismatch", case["manifest_sha256"])


def rehearsal(root, binary, report):
    report["step"] = "demo"
    ws, request, case, report["demo"] = demo.demonstrate(root, binary, extend)
    report["executables"] = snapshots.executable_hashes(ws.native.paths)
    manager = Rehearsal(root, binary)
    expected = observations(manager, request)
    manifest = inventory(ws)
    originals = {p: file_hash(p) for p in census(ws.repo.path).files}
    report.update(
        manifest_sha256=digest(manifest),
        items=len(manifest["items"]),
        observations_sha256=expected,
        recovery=[],
    )
    for operation in ("backup", "restore", "rollback"):
        report["step"] = operation
        start = time.monotonic_ns()
        if operation == "rollback":
            manager.rollback()
            demo.require(
                manager.current().repo.path == ws.repo.path, "rollback_mismatch", operation
            )
        else:
            manager.prepare(operation)
            manager.activate(operation)
            current = manager.current()
            for data in datasets(current.repo, current.repo.load()):
                if data["projection"]:
                    search(current, data, "compact", "0")
            verify_case(current, request, case)
        verify(manifest, inventory(manager.current()))
        demo.require(observations(manager, request) == expected, "observation_mismatch", operation)
        retained = census(root).bytes
        demo.require(retained < demo.MIGRATION_SCRATCH_RESERVE, "disk_budget", operation)
        report["recovery"].append(
            dict(
                operation=operation,
                elapsed_ns=time.monotonic_ns() - start,
                retained_bytes=retained,
                rebuilt_catalogs=operation != "rollback",
                verified_snapshots=len(ws.repo.load()["snapshots"]),
            )
        )
    demo.require(
        originals == {p: file_hash(p) for p in census(ws.repo.path).files},
        "source_changed",
        "rollback",
    )


def main():
    args = demo.options(__doc__, qualification=True)
    sys.addaudithook(demo.offline)
    report = dict(
        profile="native",
        machine=platform.machine(),
        kernel=platform.release(),
        python=platform.python_version(),
        step="preflight",
        retries=0,
        native_tests="not_run",
        local_service="not_run",
        cloud="not_run",
        scale="not_run",
        limits=dict(
            reserve_bytes=demo.MIGRATION_SCRATCH_RESERVE,
            copy_bytes=COPY_LIMIT,
            native_timeout_seconds=30,
            probe_timeout_seconds=60,
        ),
    )
    try:
        with tempfile.TemporaryDirectory(prefix="pcap-qualify-") as directory:
            root = Path(directory)
            report["occupied_bytes"] = demo.preflight(args.bin, root, args.external_bytes)
            if args.bench_jsonl:
                report["step"] = "import_benchmark"
                report["supplied_benchmark"] = benchmark_rows(args.bench_jsonl)
            if args.native_tests:
                probes(args.native_tests, root, report)
            rehearsal(root, args.bin, report)
            report["step"] = "complete"
    except Problem as exc:
        report["error"] = exc.code
        report["artifact"] = exc.artifact
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError) as exc:
        report["error"] = type(exc).__name__
    print(canonical(report).decode())
    return int("error" in report)


if __name__ == "__main__":
    sys.exit(main())
