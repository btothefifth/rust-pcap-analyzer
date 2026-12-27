"""Workspace operations for frozen local Modbus comparisons and case citations."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.schemas import Validator

from . import (
    archive,
    baseline_inputs,
    baseline_rules,
    case_operations,
    case_writer,
    casefile,
    closure,
    health,
    retention,
    snapshots,
)
from .baseline_rules import (
    ALERTS,
    RUN,
    SCHEMAS,
    UNCHECKED,
    Budget,
    comparisons,
    evaluate,
    overlaps,
    validate,
)
from .common import Problem, canonical, checked, digest, need, read, seal, sync
from .repository import file_hash

OPERATIONS = {"baseline-run", "baseline-open", "baseline-diff", "baseline-evict", "baseline-review"}


def _points(workspace, pin, snapshot, inputs, rules, budget):
    points = {}
    for name in sorted({r["scope"]["capture_point"] for r in rules}):
        chosen = {k: d for k, d in inputs.items() if d["entry"]["capture_point"] == name}
        damaged = health.missed(inputs, dict(capture_point=name))
        need(chosen or damaged, "capture_point")
        windows = [
            int(n)
            for r in rules
            if r["scope"]["capture_point"] == name
            for n in r["baseline"] + r["held_out"]
        ]
        window = min(windows), max(windows)
        points[name] = baseline_inputs.collect(workspace, pin, snapshot, chosen, window, budget)
        points[name].damaged(damaged)
    return points


def _span(point, row):
    row = dict(row, capture_point=point, first_ns=str(row["first"]), last_ns=str(row["last"]))
    return {k: v for k, v in row.items() if k not in ("first", "last", "interfaces")}


def _run(workspace, request, budget):
    need(request.keys() - {"limits"} == {"snapshot", "rules"}, "request")
    rules = request["rules"]
    validate(rules)
    pin = checked(request["snapshot"])
    repo = workspace.repo
    snapshot, inputs = repo.open_snapshot(repo.load(), pin, partial=True)
    if snapshots.executable_hashes(workspace.native.paths) != snapshot["analysis"]["executables"]:
        raise Problem("snapshot_dependency_missing", "analysis", "restore_dependency")
    points = _points(workspace, pin, snapshot, inputs, rules["rules"], budget)
    results, skipped = evaluate(rules, points, budget)
    # Only a search gives rows, and it has made the service of the replays.
    checked_again = baseline_rules.check(
        results, points, lambda job: workspace.replays.agree(job), budget
    )
    sources = dict(
        checked=checked_again,
        captures=[_span(k, row) for k, p in points.items() for row in p.captures],
        overlaps=[_span(k, row) for k, p in points.items() for row in overlaps(p.captures)],
        missing_files=[dict(row, capture_point=k) for k, p in points.items() for row in p.missing],
        not_evaluated=[
            dict(row, capture_point=k) for k, p in points.items() for row in p.not_evaluated
        ],
    )
    modules = (__file__, baseline_inputs.__file__, baseline_rules.__file__)
    basis = dict(
        snapshot=pin,
        inputs=snapshot["inputs"],
        projections=snapshot["projections"],
        rules_sha256=digest(rules),
        builder_sha256=digest({path.name: file_hash(path) for path in map(Path, modules)}),
        limits=budget.limits,
        sources_sha256=digest(sources),
    )
    key = digest(basis)
    for result in results:
        for item in result["bins"]:
            if item["outcome"] in ALERTS:
                item["alert"] = baseline_rules.alert(
                    key, result["rule"], result["feature_key"], item["start_ns"]
                )
    body = dict(
        schema=RUN,
        basis=basis,
        key=key,
        rules=rules,
        **sources,
        skipped=skipped,
        results=results,
    )
    return dict(body, run=digest(body))


def _check(run, version):
    body = run.copy()
    names = ["captures", "overlaps", "missing_files", "not_evaluated"]
    if run.get("schema") == RUN:
        names.append("checked")
    sources = {k: run[k] for k in names}
    if (
        body.pop("run") != checked(version)
        or digest(body) != version
        or run["schema"] not in (RUN, UNCHECKED)
        or run["key"] != digest(run["basis"])
        or run["basis"]["rules_sha256"] != digest(run["rules"])
        or run["basis"]["sources_sha256"] != digest(sources)
    ):
        raise Problem("identity_mismatch", "baseline", "restore_dependency")
    rules = {r["id"]: r for r in run["rules"]["rules"]}
    for row in comparisons(run):
        rule = row["rule"]
        need(rule == rules[rule["id"]], "rule")
        need(("alert" in row) == (row["outcome"] in ALERTS), "alert")
        if "alert" in row:
            expected = baseline_rules.alert(run["key"], rule, row["feature_key"], row["start_ns"])
            need(row["alert"] == expected, "alert")
            need(1 <= len(row["evidence"]) <= row["evidence_count"], "evidence")
            if run["schema"] == RUN and row["outcome"] == "alert":
                need(row["checked"]["connections"] == row["checked"]["of"], "checked")
    return run


def _load(repo, version):
    return _check(read(repo.path / "baselines" / checked(version)), version)


def _change(old, new):
    """A finding that is gone because it could not be decided again was not refuted."""
    if new is None:
        return "not_compared"
    if "alert" in new:
        return "changed" if old and "alert" in old else "added"
    if new["outcome"] != "no_alert":
        return "coverage_lost"
    return "removed" if old and "alert" in old else "coverage_gained"


def _compare(left, right):
    a, b = (
        {
            (r["rule"]["id"], canonical(r["feature_key"]), int(r["start_ns"])): r
            for r in comparisons(run)
        }
        for run in (left, right)
    )
    shown = ("outcome", "reason", "observed", "baseline", "denominator", "baseline_bins")
    changes = []
    for key in sorted(a.keys() | b.keys()):
        pair = old, new = a.get(key), b.get(key)
        alerts = [row for row in pair if row and "alert" in row]
        if alerts:
            if len(alerts) == 2 and dict(old, alert=None) == dict(new, alert=None):
                continue
        elif None in pair or old["outcome"] == new["outcome"]:
            continue
        row = old or new
        changes.append(
            dict(
                change=_change(old, new),
                rule=row["rule"]["id"],
                feature_key=row["feature_key"],
                start_ns=row["start_ns"],
                **{
                    side: r and dict({k: r[k] for k in shown}, alert=r.get("alert"))
                    for side, r in zip(("old", "new"), pair, strict=True)
                },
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
    # The analyst's text stays as it is. Each review adds one line after it.
    note = files["note.txt"].decode()
    if note and not note.endswith("\n"):
        note += "\n"
    note += canonical(dict(alert=alert, review=request["label"])).decode() + "\n"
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
    wire_references = {r["sha256"] for r in bundle["references"]}
    alert = checked(choice["alert"])
    matches = [
        e
        for r in comparisons(run)
        if r.get("alert") == alert
        for e in r["evidence"]
        if e["link"] == link
        and int(bundle["flow"]) == e["flow"]
        and int(bundle["transaction"]) == e["transaction"]
        and bundle["pairing"]["status"] == e["pairing_status"]
        and e["references"]
        and set(e["references"]) <= wire_references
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
        (run,) = [d for d in docs if d.get("schema") in (RUN, UNCHECKED)]
        _check(run, choice["run"])
        name = run["schema"].removeprefix("pcap-evidence.") + ".schema.json"
        need(not Validator(read(SCHEMAS / name)).errors(run), "run")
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
