"""Trace a split Modbus address and a DNP3 reply on offline native fixtures."""

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from scripts.fixture_builder import ROOT
from tools.desktop.investigation.common import MIB, Problem, canonical, digest
from tools.desktop.storage import census
from tools.desktop.workspace import Workspace

SOURCE_BYTES = 64 << 10
ORACLE_BYTES = 128 << 10
WORKSPACE_BYTES = 320 * MIB
JOB_LIMITS = dict(max_bytes=8 * MIB, timeout_ms=30_000)
DISK_CEILING = 200_000_000_000
MIGRATION_SCRATCH_RESERVE = 2 << 30
FIXTURES = ROOT / "fixtures/rotated"


def require(ok, code, artifact):
    if not ok:
        raise Problem(code, str(artifact), "inspect_fixture")


def offline(event, args):
    if event in ("socket.connect", "socket.getaddrinfo", "socket.sendto"):
        raise PermissionError("offline profile")


def common_parser(description):
    parser = argparse.ArgumentParser(description=description)
    default = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug"
    parser.add_argument("--bin", type=Path, default=default)
    parser.add_argument(
        "--external-bytes",
        type=int,
        default=0,
        help="Other project storage outside checkout and binary tree",
    )
    return parser


def options(description, qualification=False):
    parser = common_parser(description)
    if qualification:
        parser.add_argument("--native-tests", type=Path)
        parser.add_argument("--bench-jsonl", type=Path)
    return parser.parse_args()


def reparse_point(info):
    return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def portable_usage(roots):
    """Count logical and reported allocated bytes without following links or junctions."""
    pending = list(roots)
    used = 0
    while pending:
        path = pending.pop()
        info = path.lstat()
        used += max(info.st_size, getattr(info, "st_blocks", 0) * 512)
        if stat.S_ISDIR(info.st_mode) and not reparse_point(info):
            pending.extend(path.iterdir())
    return used


def preflight(binary, temporary, external, *, reserve=MIGRATION_SCRATCH_RESERVE):
    require(external >= 0, "invalid_budget", "external-bytes")
    roots = [ROOT]
    target = binary.resolve(strict=True).parent
    if target != ROOT and ROOT not in target.parents:
        roots.append(target)
    if sys.platform == "linux":
        used = external
        for flags in ("-sb", "-sB1"):
            output = subprocess.check_output(["du", flags, *roots], timeout=60)
            used = max(used, external + sum(int(row.split()[0]) for row in output.splitlines()))
    else:
        used = external + portable_usage(roots)
    require(used + reserve < DISK_CEILING, "disk_budget", "project")
    require(shutil.disk_usage(temporary).free > reserve, "disk_budget", "temporary")
    return used


def fixture(directory, name):
    folder = FIXTURES / name
    files = [folder / filename for filename in ("chain.json", "1.pcap", "2.pcap")]
    require(sum(p.stat().st_size for p in files) <= SOURCE_BYTES, "source_budget", name)
    oracle = folder / "expected.json"
    require(oracle.stat().st_size <= ORACLE_BYTES, "oracle_budget", name)
    dest = directory / name
    dest.mkdir()
    for path in files:
        shutil.copyfile(path, dest / path.name)
    return json.loads(oracle.read_bytes())["sessions"]["target"]


def select(call, pin, target, gap=False):
    page = call(
        "query",
        dict(
            snapshot=pin,
            scope=target["scope"],
            transport="tcp",
            limit=2,
            time_ns=["1700000000000000000", "1700000001000000000"],
            tuple=[
                f"{target[k]['address']}:{target[k]['port']}" for k in ("initiator", "responder")
            ],
        ),
    )
    require(
        not page["pending"] and not page["next_cursor"] and len(page["sessions"]) == 1,
        "incomplete_query",
        pin,
    )
    row = page["sessions"][0]
    identity = target["resume_identity" if gap else "identity"]
    require(
        row["identity"] == identity and row["members"] == ([2] if gap else [1, 2]),
        "session_mismatch",
        pin,
    )
    return dict(snapshot=pin, link=row["link"])


def replay(call, selection):
    job = call("run-job", dict(selection, with_predecessors=True, limits=JOB_LIMITS))
    require(job["state"] == "complete", job.get("error", "job_failed"), "replay")
    ref = dict(snapshot=selection["snapshot"], key=job["key"])
    verification = call("verify-job", ref)
    require(
        verification["records"] == "record_verified"
        and verification["reproduction"] == "reproduced",
        "replay_mismatch",
        ref["key"],
    )
    return ref


def inspect(call, selection, name, value):
    result = call("open", selection)
    require(result["verification"] == "record_verified", "unverified_records", name)
    (bundle,) = result["bundles"]
    (field,) = [f for f in bundle["fields"] if f["name"] == name]
    refs = {row["sha256"]: row for row in bundle["references"]}
    members = sorted(refs[key]["member"] for key in field["witnesses"])
    require(field["value"] == value and members == [1, 2], "field_mismatch", name)
    finding = dict(link=selection["link"], bundle_sha256=bundle["bundle_sha256"])
    bases = ["stored_bundle", "source_records", "reproduced_derivation"]
    checks = call(
        "evidence",
        dict(
            snapshot=selection["snapshot"], **finding, references=[field["reference"]], bases=bases
        ),
    )
    require(
        sorted((r["basis"], r["outcome"]) for r in checks["results"])
        == sorted((b, "verified") for b in bases),
        "evidence_mismatch",
        name,
    )
    return finding


def demonstrate(root, binary, extra=None):
    captures = root / "captures"
    captures.mkdir()
    modbus, dnp3 = (fixture(captures, name) for name in ("modbus", "dnp3"))
    ws = Workspace(root / "source", captures, binary, max_bytes=WORKSPACE_BYTES)
    call = ws.call
    call("init", {})
    member = captures / "modbus/1.pcap"
    member.rename(captures / "late.pcap")
    call("import", dict(path="modbus/chain.json", gaps=[1]))
    first = call("refresh", {})["snapshot"]
    before = select(call, first, modbus, gap=True)
    old = replay(call, before)
    (captures / "late.pcap").rename(member)
    for name in ("modbus", "dnp3"):
        call("import", dict(path=f"{name}/chain.json"))
    pin = call("refresh", {})["snapshot"]
    require(
        first != pin and select(call, first, modbus, gap=True) == before,
        "pinned_read_mismatch",
        first,
    )
    after = select(call, pin, modbus)
    new = replay(call, after)
    diff = call("diff-jobs", dict(old=old, new=new))
    require(any(row["outcome"] == "newly_decoded" for row in diff["rows"]), "missing_repair", pin)
    findings = [
        inspect(call, after, "read_start_zero_based", 43981),
        inspect(call, select(call, pin, dnp3), "iin", 2192),
    ]
    if extra:
        extra(ws, findings)
    request = dict(snapshot=pin, selections=findings, include_raw_bytes=True)
    case = call("case-export", request)
    inbox = root / "inbox"
    inbox.mkdir()
    shutil.copyfile(root / "source" / case["file"], inbox / "case.zip")
    receiver = Workspace(root / "receiver", inbox, binary, max_bytes=WORKSPACE_BYTES)
    verified = receiver.call(
        "case-import", dict(path="case.zip", expected_manifest_sha256=case["manifest_sha256"])
    )
    require(
        verified["manifest"] == "expected_digest_matched"
        and len(verified["findings"]) == 2
        and all(
            f["records"] == "record_verified"
            and f["reproduction"] == "reproduced"
            and f["closure"] == "reproducible_offline"
            for f in verified["findings"]
        ),
        "case_mismatch",
        case["manifest_sha256"],
    )
    require(census(root).bytes <= MIGRATION_SCRATCH_RESERVE, "disk_budget", "demo")
    report = dict(
        profile="native",
        previous=first,
        snapshot=pin,
        read_start_zero_based=43981,
        iin=2192,
        replay_diff_sha256=digest(diff),
        case_manifest_sha256=case["manifest_sha256"],
        reproduced=2,
    )
    return ws, request, case, report


def main():
    args = options(__doc__)
    sys.addaudithook(offline)
    with tempfile.TemporaryDirectory(prefix="pcap-demo-") as tmp:
        preflight(args.bin, tmp, args.external_bytes)
        *_, report = demonstrate(Path(tmp), args.bin)
        print(canonical(report).decode())


if __name__ == "__main__":
    main()
