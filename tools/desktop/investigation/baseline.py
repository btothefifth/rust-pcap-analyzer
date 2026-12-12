"""Workspace operations for frozen local Modbus comparisons and case citations."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.schemas import Validator

from . import (
    archive,
    baseline_rules,
    case_operations,
    case_writer,
    casefile,
    closure,
    quality,
    retention,
    semantic_search,
    snapshots,
    timeline_service,
    topology_graph,
)
from .baseline_rules import RUN, SCHEMAS, Budget, evaluate, need, validate
from .common import Problem, canonical, checked, digest, read, seal, sync
from .repository import file_hash

OPERATIONS = {"baseline-run", "baseline-open", "baseline-diff", "baseline-evict", "baseline-review"}


def _quality(workspace, snapshot, inputs, report, rules, rows, budget):
    """Align bins with the receipt pass and apply the timeline's exact gap witnesses."""
    views, sources = {}, []
    points = {r["scope"]["capture_point"] for r in rules["rules"]}
    need(
        points
        <= {
            i["entry"]["capture_point"]
            for i in inputs.values()
            if isinstance(i["entry"]["capture_point"], str)
        },
        "capture_point",
    )
    for name, data in sorted(inputs.items()):
        point = data["entry"]["capture_point"]
        widths = {r["bin_ns"] for r in rules["rules"] if r["scope"]["capture_point"] == point}
        for width in sorted(widths):
            budget.check()
            view = quality.build(workspace, snapshot, data, bin_ns=width)
            sources.append(dict(input=name, bin_ns=width, view_sha256=digest(view)))
            scopes = {digest(r["scope"]): r["scope"] for r in rows if r["input"] == name}
            for token, scope in scopes.items():
                timed = {
                    int(r["bin_start_ns"])
                    for r in view["rows"]
                    if r["scope"] == "packet_scope"
                    and r["packet_scope"] == scope
                    and r["metric"] == "time"
                    and r["reason"] == "timed"
                }
                bands = [
                    b for b in report["bands"] if b["input"] == name and b["scope"] in (None, scope)
                ]
                views[name, width, token] = timed, bands
    return views, sources


def _observations(inputs, report, search):
    times = {
        r["transaction_row_id"]: r
        for r in report["rows"]
        if r["kind"] in ("write_requested", "value_reported", "raw_value")
    }
    maps = {m["row_id"]: m for m in report["interpretations"]}
    continuation = {ref for model in maps.values() for ref in model["field_references"][1:]}
    sessions = {k: semantic_search.sessions(d) for k, d in inputs.items()}
    for row in search["rows"]:
        event = times[row["id"]]
        point, scope = row["capture_point"], row["scope"]
        name = event["input"]
        endpoints = sessions[name][row["session"]]
        server = row["server"]
        need(server in (endpoints["initiator"], endpoints["responder"]), "server")
        client = (
            endpoints["initiator"] if server == endpoints["responder"] else endpoints["responder"]
        )
        peer = topology_graph.endpoint_id(point, scope, client["address"])
        node = topology_graph.endpoint_id(point, scope, server["address"])
        service = digest(["service_endpoint", node, "tcp", server["port"], row["unit_id"]])
        mapped = maps.get(event["id"])
        value = model = None
        if (
            event["kind"] == "value_reported"
            and row["pairing_status"] == "paired"
            and mapped
            and mapped["status"] == "interpreted"
            and mapped["value"] is not None
        ):
            value = mapped["value"]
            model = {k: mapped[k] for k in ("map_id", "map_sha256", "version", "name", "unit")}
        # Job and case exports have different manifest pins. Wire references
        # survive that change. Pairing and derived address references do not.
        refs = sorted(
            {
                row[k]
                for k in (
                    "value_reference",
                    "function_reference",
                    "request_reference",
                    "response_reference",
                    "unit_reference",
                )
                if row[k]
            }
        )
        link = dict(snapshot=report["snapshot"], input=name, session=row["session"])
        evidence = dict(
            link=link,
            edge=report["edges"][row["session"]],
            transaction_row_id=row["id"],
            transaction_id=row["transaction_id"],
            flow=event["flow"],
            transaction=event["transaction"],
            analysis_key=row["analysis_key"],
            references=refs,
            pairing_status=row["pairing_status"],
            bundle_sha256=row["bundle_sha256"],
        )
        yield dict(
            input=name,
            capture_point=point,
            scope=scope,
            peer=peer,
            service=service,
            unit_id=row["unit_id"],
            function=row["source_function"],
            operation=row["operation"],
            address=row["address"],
            space=row["space"],
            model=model,
            value=value,
            continuation=row["value_reference"] in continuation,
            request=row["request_reference"],
            request_ns=row["request_time_ns"],
            response_ns=row["response_time_ns"],
            evidence=evidence,
        )


def _run(workspace, request, budget):
    need(request.keys() - {"limits"} == {"snapshot", "rules"}, "request")
    rules = request["rules"]
    validate(rules)
    pin = checked(request["snapshot"])
    repo = workspace.repo
    snapshot, inputs = repo.open_snapshot(repo.load(), pin)
    need(len(inputs) <= 8, "inputs")
    budget.check()
    if snapshots.executable_hashes(workspace.native.paths) != snapshot["analysis"]["executables"]:
        raise Problem("snapshot_dependency_missing", "analysis", "restore_dependency")
    report = timeline_service.operate(workspace, "timeline", dict(snapshot=pin))
    budget.check()
    search = semantic_search.search(
        workspace, dict(snapshot=pin, include_quality=False, page_size=200), read_only=True
    )
    if (
        search["next_cursor"]
        or search["exhausted"]
        or any(r["status"] != "projected" for r in search["sessions"])
    ):
        raise Problem("baseline_incomplete", "transactions", "reduce_input")
    rows = list(_observations(inputs, report, search))
    views, sources = _quality(workspace, snapshot, inputs, report, rules, rows, budget)
    builder = digest(
        {path.name: file_hash(path) for path in map(Path, (__file__, baseline_rules.__file__))}
    )
    basis = dict(
        snapshot=pin,
        inputs=snapshot["inputs"],
        projections=snapshot["projections"],
        rules_sha256=digest(rules),
        builder_sha256=builder,
        limits=budget.limits,
        timeline_sha256=report["key"],
        quality=sources,
        transactions_sha256=digest(search["sessions"]),
    )
    key = digest(basis)
    results = evaluate(rules, rows, views, key, budget)
    body = dict(
        schema=RUN,
        basis=basis,
        key=key,
        rules=rules,
        results=results,
        state_bytes=budget.usage["state_bytes"],
        aggregates_sha256=digest(results),
    )
    return dict(body, run=digest(body))


def _check(run, version):
    body = run.copy()
    if (
        body.pop("run") != checked(version)
        or digest(body) != version
        or run["schema"] != RUN
        or run["key"] != digest(run["basis"])
        or run["basis"]["rules_sha256"] != digest(run["rules"])
        or run["aggregates_sha256"] != digest(run["results"])
    ):
        raise Problem("identity_mismatch", "baseline", "restore_dependency")
    rules = {r["id"]: r for r in run["rules"]["rules"]}
    for result in run["results"]:
        rule = result["rule"]
        need(rule == rules[rule["id"]], "rule")
        need(result["evidence_count"] == len(result["evidence"]), "evidence")
        if result["outcome"] == "alert":
            expected = digest(
                [run["key"], rule["id"], rule["version"], result["feature_key"], result["start_ns"]]
            )
            need(result["alert"] == expected, "alert")
    return run


def _load(repo, version):
    return _check(read(repo.path / "baselines" / checked(version)), version)


def _compare(left, right):
    def alerts(run):
        return {
            digest([r["rule"]["id"], r["feature_key"], r["start_ns"]]): r
            for r in run["results"]
            if r["alert"]
        }

    a, b = alerts(left), alerts(right)
    changes = []
    for key in sorted(a.keys() | b.keys()):
        old, new = a.get(key), b.get(key)
        if old and new and dict(old, alert=None) == dict(new, alert=None):
            continue
        changes.append(
            dict(
                outcome="added" if not old else "removed" if not new else "changed",
                old=old and old["alert"],
                new=new and new["alert"],
            )
        )
    return dict(
        old=left["run"],
        new=right["run"],
        changes=changes,
        changed_inputs=sorted(k for k, v in left["basis"].items() if right["basis"][k] != v),
    )


def _review(workspace, request):
    need(request.keys() == {"manifest_sha256", "alert", "label"}, "review")
    need(request["label"] in ("useful", "benign", "unknown", "dismissed"), "label")
    identity = checked(request["manifest_sha256"])
    raw = case_writer._file(
        workspace.repo.path / "cases" / (identity + ".zip"), archive.MAX_PACKAGE
    )
    _, manifest, files = casefile.unpack(raw, identity)
    alert = checked(request["alert"])
    found = False
    for i, claim in enumerate(manifest["findings"]):
        for sha in claim["extensions"].get("baseline", []):
            ref = casefile.document(files, f"findings/{i}/attachments/{sha}")
            if ref.get("alert") == alert:
                found = True
    need(found, "alert")
    note = canonical(dict(alert=alert, review=request["label"])).decode()
    return case_operations.operate(
        workspace, "case-revise", dict(manifest_sha256=identity, note=note)
    )


def operate(workspace, op, request):
    need(op in OPERATIONS, "operation")
    repo = workspace.repo
    directory = repo.path / "baselines"
    if op == "baseline-review":
        return _review(workspace, request)
    if op == "baseline-diff":
        need(request.keys() == {"old", "new"}, "request")
        return _compare(*(_load(repo, request[k]) for k in ("old", "new")))
    if op != "baseline-run":
        need(request.keys() == {"run"}, "request")
        run = _load(repo, request["run"])
        if op == "baseline-open":
            return run
        decision = retention.guard(repo.path, "anomaly_run", digest(run))
        if decision["holders"]:
            return decision
        (directory / run["run"]).unlink()
        sync(directory)
        return dict(outcome="evicted", run=run["run"])
    budget = Budget(request.get("limits", {}), workspace.native.flag)
    run = _run(workspace, request, budget)
    budget.bound("output_bytes", len(canonical(run)))
    budget.check()
    directory.mkdir(exist_ok=True)
    path = directory / run["run"]
    if path.exists():
        result = _load(repo, run["run"])
        budget.check()
        return result
    with TemporaryDirectory(dir=repo.path) as tmp:
        staged = Path(tmp) / "result"
        seal(staged, run)
        workspace.native.check_space()
        budget.check()
        os.link(staged, path)
        sync(directory)
    return run


def _bind(run, link, choice, bundle):
    need(choice.keys() == {"run", "alert"} and checked(choice["run"]) == run["run"], "run")
    need(link["snapshot"] == run["basis"]["snapshot"], "snapshot")
    refs = {r["sha256"] for r in bundle["references"]}
    alert = checked(choice["alert"])
    matches = [
        e
        for r in run["results"]
        if r["alert"] == alert and r["outcome"] == "alert"
        for e in r["evidence"]
        if e["link"] == link
        and int(bundle["flow"]) == e["flow"]
        and int(bundle["transaction"]) == e["transaction"]
        and bundle["pairing"]["status"] == e["pairing_status"]
        and e["references"]
        and set(e["references"]) <= refs
    ]
    need(matches and bundle["protocol"] == "modbus", "alert")


def citation(repo, link, choice, bundle):
    need(isinstance(choice, dict), "baseline")
    run = _load(repo, choice["run"])
    _bind(run, link, choice, bundle)
    return {digest(d): canonical(d) for d in (run, run["rules"], choice)}


def verify_citation(files, claim, snapshot):
    try:
        ids = claim["extensions"]["baseline"]
        docs = [casefile.document(files, "attachments/" + checked(sha)) for sha in ids]
        (choice,) = [d for d in docs if d.keys() == {"run", "alert"}]
        (run,) = [d for d in docs if d.get("schema") == RUN]
        _check(run, choice["run"])
        need(not Validator(read(SCHEMAS / "anomaly-run.v1.schema.json")).errors(run), "run")
        validate(run["rules"])
        need(
            run["basis"]["snapshot"] == digest(snapshot)
            and run["basis"]["inputs"] == snapshot["inputs"]
            and run["basis"]["projections"] == snapshot["projections"],
            "snapshot",
        )
        need(set(ids) == {digest(d) for d in (run, run["rules"], choice)}, "attachments")
        _bind(run, claim["link"], choice, casefile.document(files, "bundle.json"))
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        closure._unsupported({"baseline"})
