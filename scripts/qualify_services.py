"""Run the optional rootless Podman rehearsal using only the supplied synthetic rotations."""

import http.client
import multiprocessing
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from xml.etree import ElementTree

from scripts import demo, qualify
from scripts.demo import require
from scripts.local_services import (
    IMAGES,
    Projection,
    VersionedObjects,
    data_volume,
    podman,
    service,
)
from scripts.portable_migration import (
    COPY_LIMIT,
    Rehearsal,
    inventory,
    verify,
)
from tools.desktop.backup import check_copy
from tools.desktop.investigation.common import Problem, canonical, confined, digest, read, seal

FIRST = "fixture-data-initial"
REST = "fixture-data-subsequent"
COMPACT = "fixture-data-compact"


def snapshot_documents(ws):
    rows = []
    for pin in sorted(ws.repo.load()["snapshots"]):
        for kind, field in (("query", "sessions"), ("unassigned", "rows")):
            page = ws.call(kind, dict(snapshot=pin, limit=100))
            require(page["snapshot"] == pin and not page["next_cursor"], "truncated_page", pin)
            entries = page.pop(field)
            rows.append(dict(kind=kind + "-coverage", snapshot=pin, ordinal=len(rows), row=page))
            for entry in entries:
                rows.append(
                    dict(
                        kind=kind,
                        snapshot=pin,
                        ordinal=len(rows),
                        row=entry,
                        identity=entry.get("identity"),
                        input=entry.get("input"),
                    )
                )
    return rows


def alias_probe(client):
    def swap(old, new, allow=(200,)):
        actions = []
        if old:
            actions.append(
                {"remove": {"index": old, "alias": "fixture-visible", "must_exist": True}}
            )
        actions.append({"add": {"index": new, "alias": "fixture-visible"}})
        return client.json("POST", "/_aliases", {"actions": actions}, allow=allow)

    def members():
        return sorted(client.json("GET", "/_alias/fixture-visible")[1])

    swap(None, FIRST)
    require(members() == [FIRST], "alias_initial", "alias")
    swap(FIRST, REST)
    require(members() == [REST], "alias_swap", "alias")
    status, body = swap(FIRST, COMPACT, allow=(200, 404))
    rejected = (
        status == 404
        and body["error"]["type"] == "aliases_not_found_exception"
        and members() == [REST]
    )
    return "rejected_atomically" if rejected else "unqualified"


def reconcile_alias(client, expected):
    observed = set(client.json("GET", "/_alias/fixture-visible")[1])
    actions = []
    for verb, indices in (("remove", observed - expected), ("add", expected - observed)):
        for index in sorted(indices):
            require(index in (FIRST, REST, COMPACT), "unknown_alias_member", index)
            actions.append({verb: {"index": index, "alias": "fixture-visible"}})
    if actions:
        client.json("POST", "/_aliases", {"actions": actions})
    require(
        set(client.json("GET", "/_alias/fixture-visible")[1]) == expected,
        "alias_reconciliation",
        "alias",
    )


def _stop_after_stage(client, rows):
    Projection(client).stage(REST, rows)
    os._exit(73)


def project(client, rows, request, report):
    projection = Projection(client)
    projection.create(
        "fixture-control",
        {
            "indices": {"type": "keyword"},
            "sha256": {"type": "keyword"},
        },
    )
    split = next(i for i, row in enumerate(rows) if row["snapshot"] != rows[0]["snapshot"])
    projection.stage(FIRST, rows[:split])
    projection.publish(None, [FIRST], rows[:split])
    original, before = projection.read()
    projection.publish(None, [FIRST], rows[:split], stale=True)
    require(before == rows[:split], "initial_projection", "marker")
    report["step"] = "interrupted_publication"
    worker = multiprocessing.get_context("fork").Process(
        target=_stop_after_stage, args=(client, rows[split:])
    )
    worker.start()
    worker.join(45)
    if worker.is_alive():
        worker.kill()
        worker.join()
    require(worker.exitcode == 73, "publisher_exit", "interrupted_publication")
    require(projection.read() == (original, before), "staging_visible", "marker")
    projection.publish(original, [FIRST, REST], rows)
    pinned, published = projection.read()
    require(published == rows, "missing_rows", "publication")
    report["step"] = "compaction"
    projection.stage(COMPACT, rows)
    projection.publish(pinned, [COMPACT], rows)
    compact, actual = projection.read()
    require(actual == rows and projection.read(pinned)[1] == rows, "pin_mismatch", "compaction")
    projection.publish(pinned, [FIRST], before, stale=True)
    require(projection.read() == (compact, rows), "stale_write", "marker")
    for finding in request["selections"]:
        link = finding["link"]
        terms = dict(
            snapshot=request["snapshot"],
            identity=link["session"],
            input=link["input"],
            kind="query",
        )
        expected = [r for r in rows if r["row"].get("link") == link]
        require(
            len(expected) == 1 and projection.rows([COMPACT], terms) == expected,
            "selection_mismatch",
            "query",
        )
    report["step"] = "alias_probe"
    alias = alias_probe(client)
    require(projection.read() == (compact, rows), "alias_leak", "marker")
    reconcile_alias(client, {COMPACT})
    require(projection.read() == (compact, rows), "reconciliation_mismatch", "marker")
    projection.publish(compact, [FIRST, REST], rows)
    require(
        projection.read()[1] == rows and projection.read(original)[1] == before,
        "rollback_mismatch",
        "marker",
    )
    report["projection"] = dict(
        visibility="marker_only",
        stale_alias=alias,
        create_only="verified",
        alias_reconciliation="verified",
        documents=len(rows),
        content_sha256=digest(rows),
        interrupted_publisher_exit=worker.exitcode,
        stale_write="rejected",
        pinned_queries=len(request["selections"]),
        compaction="verified",
        rollback="verified",
    )


def upload(store, ws, manifest):
    versions = {}
    for item in manifest["items"]:
        source = confined(ws.repo.path, item["path"])
        check_copy(source, item)
        key = digest(item["path"])
        locator = store.put(key, source.read_bytes())
        require(locator["sha256"] == item["sha256"], "source_changed", key)
        versions[item["path"]] = locator
    return versions


def check_versioning(store, manifest, versions):
    sample = next(item for item in manifest["items"] if item["original"])
    original = versions[sample["path"]]
    key = original["key"]
    store.put(key, b"duplicate", rejected=True)
    newer = store.put(key, b"replacement", previous=original["etag"])
    require(original["version"] != newer["version"], "unchanged_version", key)
    store.put(key, b"late", previous=original["etag"], rejected=True)
    store.get(dict(original, etag=newer["etag"]), rejected=True)
    store.get(dict(newer, etag=original["etag"]), rejected=True)
    require(store.get(newer) == b"replacement", "bad_version", key)
    try:
        store.get(dict(newer, sha256=sample["sha256"]))
    except Problem as exc:
        if exc.code != "source_quarantine":
            raise
    else:
        raise Problem("substitution_accepted", key, "stop_rehearsal")
    require(len(store.get(original)) == sample["bytes"], "original_size", key)


def restore(store, manager, manifest, versions):
    directory = manager.root / "backup"
    directory.mkdir()
    seal(directory / "manifest", manifest)
    ws = manager.workspace("backup")
    ws.repo.path.mkdir()
    for row in manifest["items"]:
        locator = versions[row["path"]]
        require(
            locator["key"] == digest(row["path"]) and locator["sha256"] == row["sha256"],
            "wrong_binding",
            row["path"],
        )
        data = store.get(locator)
        require(len(data) == row["bytes"], "source_size", row["path"])
        target = confined(ws.repo.path, row["path"])
        target.parent.mkdir(exist_ok=True, parents=True)
        with target.open("xb") as output:
            output.write(data)
        check_copy(target, row)
    manager.activate("backup")


def load_backup(path, expected):
    backup = read(path)
    require(digest(backup) == expected, "backup_mismatch", "locators")
    return backup["manifest"], backup["versions"]


def check_reopened_search(client, rows):
    _, health = client.json("GET", "/_cluster/health?wait_for_status=yellow&timeout=20s")
    require(health["timed_out"] is False, "recovery_timeout", "search")
    marker, actual = Projection(client).read()
    require(
        marker["_source"]["indices"] == [FIRST, REST] and actual == rows,
        "recovery_mismatch",
        "marker",
    )


def storage_ready(store, locator):
    """The bucket listing can come up before the volume containing a pinned object."""
    for attempt in range(16):
        try:
            store.get(locator)
            return attempt
        except Problem as error:
            if error.code not in ("service_http_500", "service_http_503") or attempt == 15:
                raise
            time.sleep(1)


def run(root, binary, report, *, restart=False):
    ws, request, case, report["demo"] = demo.demonstrate(root, binary, qualify.extend)
    manager = Rehearsal(root, binary)
    manifest = inventory(ws)
    expected = qualify.observations(manager, request)
    rows = snapshot_documents(ws)
    report["step"] = "search_start"
    with data_volume(restart) as volume:
        with service("search", volume) as search:
            _, info = search.json("GET", "/")
            report["search_version"] = info["version"]["number"]
            report["step"] = "search_stage"
            project(search, rows, request, report)
            report["search_http"] = search.metrics()
        if restart:
            report["step"] = "search_restart"
            with service("search", volume) as search:
                check_reopened_search(search, rows)
                report["reopened_search_http"] = search.metrics()

    report["step"] = "storage_start"
    with data_volume(restart) as volume:
        with service("storage", volume) as client:
            store = VersionedObjects(client)
            store.initialize()
            report["step"] = "upload"
            versions = upload(store, ws, manifest)
            report["step"] = "conditional_reads"
            check_versioning(store, manifest, versions)
            if restart:
                path = root / "recovery.json"
                backup = dict(manifest=manifest, versions=versions)
                receipt = digest(backup)
                seal(path, backup)
                report["recovery_sha256"] = receipt
            else:
                report["step"] = "restore"
                restore(store, manager, manifest, versions)
            report["storage_http"] = client.metrics()
        if restart:
            report["step"] = "storage_restart"
            manifest, versions = load_backup(path, receipt)
            with service("storage", volume) as client:
                store = VersionedObjects(client)
                largest = max(manifest["items"], key=lambda item: item["bytes"])
                report["retries"] = storage_ready(store, versions[largest["path"]])
                report["step"] = "restore_reopened_storage"
                restore(store, manager, manifest, versions)
                report["reopened_storage_http"] = client.metrics()
    report["step"] = "offline_verification"
    restored = manager.current()
    verify(manifest, inventory(restored))
    qualify.verify_case(restored, request, case)
    require(
        snapshot_documents(restored) == rows and qualify.observations(manager, request) == expected,
        "restored_evidence",
        "backup",
    )
    manager.rollback()
    require(qualify.observations(manager, request) == expected, "rollback_mismatch", "source")
    report["storage"] = dict(
        items=len(versions),
        manifest_sha256=digest(manifest),
        locator_sha256=digest(versions),
        conditional_reads="verified",
        create_only="verified",
        conditional_writes="verified_sequential",
        changed_version="rejected",
        verified_snapshots=len(ws.repo.load()["snapshots"]),
        observations_sha256=expected,
        restored_case=case["manifest_sha256"],
        rollback="verified",
    )


def main():
    parser = demo.common_parser(__doc__)
    parser.add_argument(
        "--restart", action="store_true", help="replace both containers and recover their data"
    )
    args = parser.parse_args()
    report = dict(
        profile="loopback",
        restart=args.restart,
        step="preflight",
        images={k: IMAGES[k] for k in ("storage", "search")},
        retries=0,
        cloud="not_run",
        copy_limit=COPY_LIMIT,
    )
    try:
        require(args.external_bytes >= 0, "invalid_budget", "external-bytes")
        require(
            podman("info", "--format", "{{.Host.Security.Rootless}}") == "true",
            "rootless_required",
            "podman",
        )
        with tempfile.TemporaryDirectory(prefix="pcap-services-") as name:
            root = Path(name)
            report["charged_bytes"] = demo.preflight(
                args.bin, root, args.external_bytes + (4 << 30)
            )
            report["step"] = "native_demo"
            run(root, args.bin, report, restart=args.restart)
            report["step"] = "complete"
    except Problem as exc:
        report["error"] = exc.code
        report["artifact"] = exc.artifact
    except (
        KeyError,
        ValueError,
        TypeError,
        StopIteration,
        OSError,
        ElementTree.ParseError,
        http.client.HTTPException,
        subprocess.SubprocessError,
    ) as exc:
        report["error"] = type(exc).__name__
    print(canonical(report).decode())
    return int("error" in report)


if __name__ == "__main__":
    sys.exit(main())
