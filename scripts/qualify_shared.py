"""Exercise PostgreSQL and versioned objects together against the native split-field demo."""

import hashlib
import os
import secrets
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from pathlib import Path

from scripts import demo, qualify
from scripts.demo import require
from scripts.local_services import IMAGES, data_volume, podman, service
from tools.desktop.investigation.common import Problem, canonical, digest
from tools.desktop.shared.application import MAX_READERS, admission, inventory, open_reader
from tools.desktop.shared.generations import Generations
from tools.desktop.shared.objects import VersionedS3, client
from tools.desktop.shared.profile import ROOT, Profile, check_bundle
from tools.desktop.shared.state import State, database, migrate
from tools.desktop.storage import census
from tools.desktop.workspace import Workspace
from tools.owned_process import run as run_bounded


def rejected(code, action):
    try:
        action()
    except Problem as error:
        if error.code == code:
            return
        raise
    raise Problem("expected_refusal", code, "inspect_fixture")


def check_admission(owner):
    def enter():
        with admission(owner):
            pass

    with ExitStack() as stack:
        for _ in range(MAX_READERS):
            stack.enter_context(admission(owner))
        rejected("workspace_busy", enter)
    enter()


def record_digest(owner, key):
    owner.authorize("owner")
    editor = replace(owner, actor=digest("editor"))
    editor.authorize("editor")
    rejected("access_denied", replace(owner, actor=digest("reader")).authorize)
    return digest(
        [
            editor.record("case", key),
            editor.record("annotation", key, 1),
            editor.record("annotation", key),
        ]
    )


def state_checks(owner, case):
    reader = replace(owner, actor=digest("reader"))
    editor = replace(owner, actor=digest("editor"))
    other = replace(owner, workspace=digest([owner.workspace, "second"]), actor=reader.actor)
    other.bootstrap("Other owner")
    rejected("access_denied", reader.authorize)
    owner.member(reader.actor, "reader", "Reader")
    owner.member(editor.actor, "editor", "Editor")
    key = case["manifest_sha256"]
    owner.revise("case", key, 0, digest("case-create"), dict(pin=case["pin"]))
    require(other.record("case", key) is None, "isolation", "case")
    require(reader.record("case", key)["body"]["pin"] == case["pin"], "record", "case")
    rejected("access_denied", lambda: reader.revise("case", key, 1, digest("denied"), {}))

    def write(state):
        try:
            state.revise("annotation", key, 0, digest(state.actor), dict(note=state.actor))
            return state
        except Problem as error:
            if error.code != "revision_conflict":
                raise
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        (winner,) = [s for s in pool.map(write, [owner, editor]) if s]
    # The caller did not retain the first acknowledgement. Repeat the exact operation
    # after a second edit, then reuse its idempotence key with a different body.
    editor.revise("annotation", key, 1, digest("next"), dict(note="changed"))
    require(write(winner) == winner, "retry", "annotation")
    rejected(
        "revision_conflict", lambda: winner.revise("annotation", key, 0, digest(winner.actor), {})
    )
    require(
        reader.record("annotation", key, 1)["body"] == dict(note=winner.actor)
        and reader.record("annotation", key)["revision"] == 2,
        "revision",
        "annotation",
    )
    return reader


def pages(call, snapshot):
    result = []
    for options in ({}, {"group_by": "transport"}):
        request = dict(snapshot=snapshot, limit=1, **options)
        for _ in range(32):
            page = call("search-sessions", request)
            result.append(page)
            if not page["next_cursor"]:
                break
            request.update(cursor=page["next_cursor"], limit=2)
        else:
            raise Problem("page_budget", "fixture", "reduce_input")
    return result


def answers(call, request):
    pin = request["snapshot"]
    results = pages(call, pin)
    links = [row["link"] for page in results if not page["group_by"] for row in page["rows"]]
    for item in request["selections"]:
        link = item["link"]
        require(link in links, "missing_hit", "candidate")
        result = call("open", dict(snapshot=pin, link=links[links.index(link)]))
        require(result["verification"] == "record_verified", "verification", "candidate")
        results.append(result)
    results.append(call("topology", dict(snapshot=pin)))
    return digest(results)


def prepare(root, binary, owner, report):
    native, request, case, report["native"] = demo.demonstrate(root, binary)
    expected = answers(native.call, request)
    for provider in ("postgres", "duckdb"):
        ws = Workspace(
            root / "source",
            root / "captures",
            binary,
            shared=owner,
            session_provider=provider,
            max_bytes=demo.WORKSPACE_BYTES,
        )
        for pin in native.repo.load()["snapshots"]:
            ws.call("publish-sessions", dict(snapshot=pin))
            require(pages(ws.call, pin) == pages(native.call, pin), "page_mismatch", provider)
        if ws.session_index is not None:
            ws.session_index.close()
    return native, request, case, expected


def rehearse(root, binary, report, dsn, objects, profile):
    workspace = digest(secrets.token_hex(16))
    # Verify the bucket binding before applying a database migration.
    preflight = VersionedS3(workspace, *objects)
    report["step"] = "migration"
    report["postgres"] = migrate(dsn)
    require(migrate(dsn) == report["postgres"], "migration", "revision")
    owner = State(dsn, workspace, digest("owner"))
    owner.bootstrap("Owner")
    report["workspace"] = owner.workspace
    report["step"] = "native_and_projections"
    native, request, case, expected = prepare(root, binary, owner, report)
    report["step"] = "membership"
    check_admission(owner)
    reader = state_checks(owner, case)
    folder = root / "objects"
    folder.mkdir()
    fs = Profile.load(ROOT / "filesystem.toml").resolve(dsn, folder, owner.workspace, owner.actor)
    s3 = profile.resolve(dsn, objects, owner.workspace, owner.actor)
    s3.store.metrics.update(preflight.metrics)
    probe = s3.store.create(b"two adjacent bytes")
    require(s3.store.ranges(probe, [(0, 1), (1, 1)]) == [b"t", b"w"], "range", "s3")
    require(
        s3.store.create(b"two adjacent bytes") == probe and s3.store.metrics["duplicates"] == 1,
        "unsupported",
        "conditional_create",
    )
    report["step"] = "publish_files"
    source = inventory(native)
    path = native.repo.path
    flag = native.native.flag
    cursor = fs.register(source, 0, parent=0)
    key = fs.begin(source, cursor, 0)
    require(fs.copy(key, path, flag, batch=512), "copy", "filesystem")
    require(fs.activate(key, 0, flag) == fs.activate(key, 0, flag) == 1, "retry", "publication")
    report["step"] = "publish_s3"
    retired = s3.begin(source, cursor, 1)
    require(not s3.copy(retired, path, flag, batch=1), "checkpoint", "retired")
    rejected("revision_conflict", lambda: s3.begin(source, cursor, 1, retry_of=retired))
    s3.abandon(retired)
    rejected("projection_unavailable", lambda: s3.begin(source, cursor, 1))
    stage = s3.begin(source, cursor, 1, retry_of=retired)
    require(stage != retired, "attempt", "retry")
    rejected("projection_unavailable", lambda: s3.copy(retired, path, flag))
    require(not s3.copy(stage, path, flag, batch=2), "checkpoint", "s3")
    rejected("projection_unavailable", lambda: s3.pin(stage=stage))
    require(fs.pin().generation == key, "early_visibility", "s3")
    flag.set()
    rejected("import_cancelled", lambda: s3.copy(stage, path, flag))
    flag.clear()
    # New worker reconstructs the queue solely from the committed cursor and checkpoints.
    s3 = Generations(owner, s3.store)
    require(s3.begin(source, cursor, 1, retry_of=retired) == stage, "retry", "s3")
    require(s3.copy(stage, path, flag, batch=512), "resume", "s3")
    require(source == inventory(native), "source_changed", "workspace")
    report["step"] = "shadow"
    with open_reader(s3, root, binary, shadow=stage, sessions=profile.sessions) as shadow:
        require(answers(shadow.call, request) == expected, "shadow", "s3")
    with open_reader(fs, root, binary) as old:
        require(answers(old.call, request) == expected, "mismatch", "files")
        require(s3.activate(stage, 1, flag) == 2, "publish", "s3")
        rejected("revision_conflict", lambda: fs.activate(key, 1, flag))
        require(answers(old.call, request) == expected, "pin_changed", "files")
    report["step"] = "reopen_s3"
    with open_reader(s3, root, binary, sessions=profile.sessions) as restored:
        require(answers(restored.call, request) == expected, "mismatch", "s3")
        qualify.verify_case(restored, request, case)
        output = root / "restored.zip"
        receipt = restored.export(request, output)
        require(
            receipt["manifest_sha256"] == case["manifest_sha256"]
            and output.read_bytes() == (root / "inbox/case.zip").read_bytes(),
            "export_mismatch",
            "case",
        )
    with open_reader(s3, root, binary, sessions="duckdb") as history:
        require(answers(history.call, request) == expected, "mismatch", "parquet")
    with open_reader(Generations(reader, s3.store), root, binary) as guest:
        answers(guest.call, request)
        guest.call("annotations", dict(snapshot=request["snapshot"]))
        verified = guest.call(
            "case-verify", dict(manifest_sha256=case["manifest_sha256"], pin=case["pin"])
        )
        require(verified["workspace"]["outcome"] == "available", "guest", "case")
        rejected("access_denied", lambda: guest.call("case-export", request))
        owner.member(reader.actor, None)
        for op in ("search-sessions", "evidence", "open", "topology", "graph-query", "case-verify"):
            rejected("access_denied", lambda op=op: guest.call(op, {}))
    report["step"] = "rollback"
    require(fs.activate(key, 2, flag, rollback=True) == 3, "rollback", "files")
    require(s3.activate(stage, 3, flag, rollback=True) == 4, "rollback", "s3")
    # Commit a new native input after cutover. The old selector cannot simply be flipped.
    native.call("import", dict(path="modbus/1.pcap", capture_point="second-sensor"))
    new_pin = native.call("refresh", {})["snapshot"]
    for provider in ("postgres", "duckdb"):
        ws = Workspace(
            root / "source", root / "captures", binary, shared=owner, session_provider=provider
        )
        ws.call("publish-sessions", dict(snapshot=new_pin))
    tail = inventory(native)
    rejected("revision_conflict", lambda: fs.register(tail, cursor, parent=3))
    next_cursor = fs.register(tail, cursor, parent=4)
    rejected("revision_conflict", lambda: fs.register(source, next_cursor, parent=4))
    require(fs.status()["lag"] == 1, "publication_lag", "workspace")
    rejected("revision_conflict", lambda: fs.activate(key, 4, flag, rollback=True))
    stale = s3.begin(tail, next_cursor, 4)
    require(s3.copy(stale, path, flag, batch=512), "copy", "second_writer")
    rollback = fs.begin(tail, next_cursor, 4)
    require(fs.copy(rollback, path, flag, batch=512), "copy", "tail")
    require(fs.activate(rollback, 4, flag) == 5, "rollback", "tail")
    rejected("revision_conflict", lambda: fs.register(source, next_cursor, parent=5))
    rejected("revision_conflict", lambda: s3.activate(stale, 4, flag))
    s3.abandon(stale)
    rejected("revision_conflict", lambda: fs.abandon(key))
    require(sum(row["reclaimable_metadata"] for row in fs.retention()) == 2, "retention", "build")
    with open_reader(fs, root, binary) as current:
        tail_pages = pages(native.call, new_pin)
        require(pages(current.call, new_pin) == tail_pages, "tail", "sessions")
        require(answers(current.call, request) == expected, "rollback", "original")
    require(fs.status()["lag"] == 0, "publication_lag", "tail")
    report.update(
        filesystem=dict(fs.store.metrics),
        s3=dict(s3.store.metrics),
        status=fs.status(),
        records_sha256=record_digest(owner, case["manifest_sha256"]),
        tail_pages_sha256=digest(tail_pages),
        inventory_sha256=digest(source),
        verified_answers_sha256=expected,
        files=len(source["files"]),
        bytes=sum(r["bytes"] for r in source["files"]),
        checked=[
            "reader_admission",
            "revision_race",
            "duplicate_delivery",
            "abandoned_retry",
            "workspace_isolation",
            "revocation",
            "pause_resume",
            "shadow",
            "store_swap",
            "parquet",
            "pinned_read",
            "case_reproduction",
            "stale_writer",
            "rollback_with_tail",
            "stale_native_inventory",
        ],
    )
    return request, case


@contextmanager
def local(volumes):
    with service("postgres", volumes[0]) as pg, service("storage", volumes[1]) as s3:
        api = client(f"http://127.0.0.1:{s3.port}", loopback=True)
        try:
            yield pg, (api, "evidence-fixture")
        finally:
            api.close()


def wait_for_volume(store, objects):
    # Bucket metadata becomes visible before SeaweedFS registers every volume.
    largest = max(objects, key=lambda obj: obj["bytes"])
    for attempt in range(16):
        try:
            store.read(largest)
            return attempt
        except Problem as error:
            if error.details.get("status") not in (500, 503) or attempt == 15:
                raise
            time.sleep(1)


def cluster_id(pg, *, empty=False):
    with database(pg.dsn) as db:
        if empty:
            require(
                db.execute("SELECT to_regnamespace('investigation')").fetchone() == (None,),
                "not_empty",
                "postgres",
            )
        return db.execute("SELECT system_identifier FROM pg_control_system()").fetchone()[0]


def dump_database(pg):
    dump = run_bounded(
        [
            "podman",
            "--remote=false",
            "exec",
            pg.container,
            "pg_dump",
            "--username=postgres",
            "--dbname=postgres",
            "--format=custom",
            "--no-owner",
            "--no-privileges",
        ],
        timeout=40,
        max_output_bytes=16 << 20,
    )
    require(
        dump.returncode == 0 and dump.reason is None and dump.stdout.startswith(b"PGDMP"),
        "backup_failed",
        "postgres",
    )
    return dump.stdout


def restore_database(pg, backup):
    subprocess.run(
        [
            "podman",
            "--remote=false",
            "exec",
            "-i",
            pg.container,
            "pg_restore",
            "--username=postgres",
            "--dbname=postgres",
            "--exit-on-error",
            "--single-transaction",
            "--no-owner",
            "--no-privileges",
        ],
        input=backup,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=40,
        check=True,
    )


def verify_recovery(root, binary, profile, report, dsn, objects, request, case):
    require(migrate(dsn) == report["postgres"], "migration", "recovery")
    workspace = report["workspace"]
    service_copy = profile.resolve(dsn, objects, workspace, digest("owner"))
    require(service_copy.status() == report["status"], "recovery", "publication")
    records = record_digest(service_copy.state, case["manifest_sha256"])
    require(records == report["records_sha256"], "recovery", "records")
    retries = wait_for_volume(service_copy.store, service_copy.pin(2).objects)
    with open_reader(service_copy, root, binary, revision=2) as reopened:
        verified = answers(reopened.call, request)
        require(verified == report["verified_answers_sha256"], "recovery", "s3")
        qualify.verify_case(reopened, request, case)
        output = root / (report["step"] + ".zip")
        reopened.export(request, output)
        require(output.read_bytes() == (root / "inbox/case.zip").read_bytes(), "recovery", "export")
    fs = Profile.load(ROOT / "filesystem.toml").resolve(
        dsn, root / "objects", workspace, digest("owner")
    )
    with open_reader(fs, root, binary) as current:
        tail = digest(pages(current.call, current.pin.inventory["snapshot"]))
        require(tail == report["tail_pages_sha256"], "recovery", "tail")
    return dict(
        volume_retries=retries,
        s3=dict(service_copy.store.metrics),
        verified_answers_sha256=verified,
        tail_pages_sha256=tail,
        records_sha256=records,
    )


def run(root, args, report):
    profile = Profile.load(args.profile)
    require(profile.evidence == "s3" and profile.sessions == "postgres", "profile", "qualification")
    report["profile_sha256"] = profile.identity
    report["bundle"] = check_bundle()
    require(report["bundle"]["images"] == IMAGES, "image_digest", "manifest")
    if args.disposable_deployment:
        require(not args.restart, "unsupported", "remote_restart")
        for name in ("PCAP_POSTGRES_DSN", "PCAP_S3_BUCKET"):
            require(os.environ.get(name, "").strip(), "binding_required", name)
        api = client(os.environ.get("PCAP_S3_ENDPOINT"))
        try:
            rehearse(
                root,
                args.bin,
                report,
                os.environ["PCAP_POSTGRES_DSN"],
                (api, os.environ["PCAP_S3_BUCKET"]),
                profile,
            )
        finally:
            api.close()
        return
    require(
        podman("info", "--format", "{{.Host.Security.Rootless}}") == "true", "rootless", "podman"
    )
    with data_volume(args.restart) as pg, data_volume(args.restart) as s3:
        with local((pg, s3)) as (primary, objects):
            api, bucket = objects
            api.create_bucket(Bucket=bucket)
            api.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
            request, case = rehearse(root, args.bin, report, primary.dsn, objects, profile)
            if not args.restart:
                return
            report["step"] = "backup"
            original = cluster_id(primary)
            start = time.monotonic()
            backup = dump_database(primary)
            report["backup"] = dict(
                seconds=time.monotonic() - start,
                bytes=len(backup),
                sha256=hashlib.sha256(backup).hexdigest(),
            )
        # Stop the previous pair before each recovery. The restored PostgreSQL
        # instance gets empty tmpfs and has no access to the original volume.
        for step, volume in (("replacement", pg), ("restore", None)):
            report["step"] = step
            start = time.monotonic()
            with local((volume, s3)) as (instance, objects):
                fresh = volume is None
                require((cluster_id(instance, empty=fresh) != original) == fresh, "cluster", step)
                if fresh:
                    restore_database(instance, backup)
                report[step] = verify_recovery(
                    root, args.bin, profile, report, instance.dsn, objects, request, case
                )
                report[step]["seconds"] = time.monotonic() - start
                report["checked"].append(step)
        report["volume_retries"] = report["replacement"]["volume_retries"]


def main():
    parser = demo.common_parser(__doc__)
    parser.add_argument("--profile", type=Path, default=ROOT / "shared.toml")
    parser.add_argument("--restart", action="store_true")
    parser.add_argument(
        "--disposable-deployment",
        action="store_true",
        help="writes to the explicitly supplied disposable database and bucket",
    )
    args = parser.parse_args()
    start = time.monotonic()
    report = dict(
        schema="pcap-evidence.shared-trial.v1",
        step="preflight",
        deployment=args.disposable_deployment,
        restart=args.restart,
    )
    try:
        with tempfile.TemporaryDirectory(prefix="shared-") as folder:
            root = Path(folder)
            report["revision"] = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], text=True
            ).strip()
            report["charged_bytes"] = demo.preflight(
                args.bin, root, args.external_bytes, reserve=4 << 30
            )
            run(root, args, report)
            report["scratch_bytes"] = census(root).bytes
            report["step"] = "complete"
    except Problem as exc:
        report.update(error=exc.code, artifact=exc.artifact, http_status=exc.details.get("status"))
    except Exception as exc:
        report.update(error=type(exc).__name__)
    report["seconds"] = time.monotonic() - start
    print(canonical(report).decode())
    return int("error" in report)


if __name__ == "__main__":
    sys.exit(main())
