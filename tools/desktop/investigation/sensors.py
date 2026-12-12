"""Versioned local sensor comparisons and case citations."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory

from . import closure, retention, sensor_groups, sensor_observations, snapshots
from .common import Problem, canonical, checked, digest, read, seal, sync
from .repository import file_hash
from .sensor_groups import CLOCK, PROFILE, RESULT, Budget, need, validate

OPERATIONS = {"correlate-sensors", "sensor-correlation", "delete-sensor-correlation"}
KINDS = {CLOCK: "clock_model", PROFILE: "correlation_profile", RESULT: "correlation_result"}


def _builder():
    return digest(
        {
            p.name: file_hash(p)
            for p in map(Path, (__file__, sensor_groups.__file__, sensor_observations.__file__))
        }
    )


def _run(workspace, request, budget):
    need(request.keys() - {"limits"} == {"snapshot", "profile", "clocks"}, "request")
    repo = workspace.repo
    pin = checked(request["snapshot"])
    snapshot, inputs = repo.open_snapshot(repo.load(), pin)
    profile, clocks = request["profile"], request["clocks"]
    entries = {k: v["entry"] for k, v in inputs.items()}
    aliases, models = validate(profile, clocks, entries)
    budget.bound("window_ns", int(profile["window_ns"]))
    budget.retain([profile, clocks])
    budget.check()
    if snapshots.executable_hashes(workspace.native.paths) != snapshot["analysis"]["executables"]:
        raise Problem("snapshot_dependency_missing", "analysis", "restore_dependency")
    observations, views, evidence = {}, {}, {}
    for key in sorted(profile["inputs"]):
        budget.check()
        point = entries[key]["capture_point"]
        observations[point], views[point], evidence[point] = sensor_observations.collect(
            workspace,
            snapshot,
            key,
            inputs[key],
            profile["basis"],
            aliases,
            models.get(point),
            budget,
        )
    groups = sensor_groups.build(profile, observations, views, models, budget)
    result = dict(
        schema=RESULT,
        snapshot=pin,
        builder_sha256=_builder(),
        inputs=evidence,
        profile=profile,
        clocks=[models[k] for k in sorted(models)],
        groups=groups,
        state_bytes=budget.state,
        comparisons=budget.comparisons,
    )
    return dict(result, version=digest(result))


def _check(result, version):
    body = result.copy()
    if (
        body.pop("version") != checked(version)
        or digest(body) != version
        or result["schema"] != RESULT
    ):
        raise Problem("identity_mismatch", "correlation", "restore_dependency")
    return result


def _load(repo, version):
    return _check(read(repo.path / "correlations" / checked(version)), version)


def _documents(result):
    return [result, result["profile"], *result["clocks"]]


def operate(workspace, op, request):
    repo = workspace.repo
    directory = repo.path / "correlations"
    if op != "correlate-sensors":
        need(request.keys() == {"version"} and op in OPERATIONS, "request")
        result = _load(repo, request["version"])
        if op == "sensor-correlation":
            return result
        decisions = retention.decisions(
            repo.path, [(KINDS[d["schema"]], digest(d)) for d in _documents(result)]
        )
        # Models and the profile are embedded in each result. A shared model
        # also survives cleanup through the separately pinned result.
        if decisions["correlation_result", digest(result)]["holders"]:
            return dict(
                outcome="retained_pinned_by_case",
                dependencies=[dict(kind=k, key=s, **d) for (k, s), d in sorted(decisions.items())],
            )
        (directory / result["version"]).unlink()
        sync(directory)
        return dict(outcome="deleted", version=result["version"])
    budget = Budget(request.get("limits", {}), workspace.native.flag)
    result = _run(workspace, request, budget)
    budget.bound("output_bytes", len(canonical(result)))
    budget.check()
    directory.mkdir(exist_ok=True)
    path = directory / result["version"]
    if path.exists():
        _load(repo, result["version"])
        budget.check()
        return result
    with TemporaryDirectory(dir=repo.path) as scratch:
        staged = Path(scratch) / "result"
        seal(staged, result)
        workspace.native.check_space()
        budget.check()
        os.rename(staged, path)
        sync(directory)
    return result


def _citation(result, link, group, bundle):
    need(result["snapshot"] == link["snapshot"], "snapshot")
    matches = [
        m
        for g in result["groups"]
        if g["id"] == checked(group)
        for m in g["members"]
        if m["link"] == link and m.get("bundle_sha256", bundle) == bundle
    ]
    need(matches, "correlation_group")
    return dict(version=result["version"], group=group)


def citation(repo, link, choice, bundle):
    need(isinstance(choice, dict) and choice.keys() == {"version", "group"}, "correlation")
    result = _load(repo, choice["version"])
    ref = _citation(result, link, choice["group"], bundle)
    return {digest(doc): canonical(doc) for doc in [ref, *_documents(result)]}


def verify_citation(files, claim, snapshot):
    """Resolve the group and every separately inventoried model, even after cache eviction."""
    from .casefile import document

    try:
        ids = claim["extensions"]["correlation"]
        docs = {sha: document(files, "attachments/" + checked(sha)) for sha in ids}
        (ref,) = (d for d in docs.values() if d.keys() == {"version", "group"})
        (result,) = (d for d in docs.values() if d.get("schema") == RESULT)
        _check(result, ref["version"])
        _citation(result, claim["link"], ref["group"], claim["bundle_sha256"])
        entries = {v["input"]: v["entry"] for v in result["inputs"].values()}
        need(all(entry in snapshot["inputs"] for entry in entries.values()), "entry")
        validate(result["profile"], result["clocks"], entries)
        need(set(ids) == {digest(doc) for doc in [ref, *_documents(result)]}, "correlation")
    except (ValueError, KeyError, TypeError, AttributeError):
        closure._unsupported({"correlation"})
