"""Compare a bounded pair of saved, enriched JSON logs with one offline workspace."""

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
from time import monotonic_ns
from types import SimpleNamespace

from tools.desktop.investigation import job_key, replay, semantic_search, transaction_rows, views
from tools.desktop.investigation.common import Problem, canonical, checked, digest, read
from tools.desktop.investigation.repository import Repository
from tools.desktop.storage import StorageDenied, census
from tools.research.contract import decode_json, safe_file
from tools.schemas import Validator
from tools.zeek_scope import mismatch

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "tools/tests/fixtures/schema_samples/zeek-contract.v1.json"
MAX_ROWS = 4096
MAX_BYTES = 8 << 20
MAX_LINE = 65536
MAX_PAIRS = 100000
MAX_TIME_NS = 60_000_000_000
SCOPE = dict(section=0, interface=0, link_interface=None, vlans=[], tunnel_path=[])
FIELDS = {
    "conn": {
        "uid",
        "community_id",
        "orig_pkts",
        "resp_pkts",
        "proto",
        "conn_state",
        "history",
        "missed_bytes",
    },
    "modbus": {"uid", "trans_id", "unit_id", "function"},
}
COMPARE = {"conn": ("orig_pkts", "resp_pkts", "proto"), "modbus": ("unit_id", "function")}


def _need(ok, reason):
    if not ok:
        raise ValueError(reason)


def validate(contract):
    schema = read(ROOT / "docs/schemas/zeek-contract.v1.schema.json")
    _need(not Validator(schema).errors(contract), "invalid contract")
    expected = {f"{log}.{name}" for log, fields in FIELDS.items() for name in fields}
    _need(contract["fields"].keys() == expected, "unknown or missing contract field")
    for name, item in contract["fields"].items():
        # No deployment inventory or authenticated deployment evidence exists here.
        _need(item["category"] in ("missing", "different"), "unproven mapping")
        log, key = name.split(".")
        if key in COMPARE[log]:
            decision = "compare"
        elif key in ("community_id", "trans_id", "uid"):
            decision = "join"
        else:
            decision = "omit"
        _need(item["decision"] == decision, "unsupported mapping decision")
    return contract


class _Budget:
    def __init__(self):
        self.deadline = monotonic_ns() + MAX_TIME_NS
        self.pairs = self.rows = self.size = 0

    def charge(self, row=None, *, pair=False):
        _need(monotonic_ns() <= self.deadline, "time limit")
        self.pairs += int(pair)
        _need(self.pairs <= MAX_PAIRS, "comparison limit")
        if row is not None:
            self.size += len(canonical(row))
            self.rows += 1
            _need(self.rows <= MAX_ROWS and self.size <= MAX_BYTES, "row or output limit")

    def finish(self, doc):
        _need(len(canonical(doc)) <= MAX_BYTES, "output limit")
        self.charge()
        return doc


def project(repo, pin, contract):
    """One final ledger row per session, one item per register write request."""
    validate(contract)
    budget = _Budget()
    snapshot, inputs = repo.open_snapshot(repo.load(), checked(pin))
    _need(
        snapshot["projections"]["derived"].get("transaction") == transaction_rows.identity(),
        "projection mismatch",
    )
    service = replay.Replay(SimpleNamespace(repo=repo), read_only=True)
    conn, modbus = [], []
    uids = set()
    for name, data in sorted(inputs.items()):
        for sid, row in sorted(semantic_search.sessions(data).items()):
            budget.charge()
            uid = digest(["zeek-projection.v1", pin, name, sid])
            _need(uid not in uids, "duplicate session")
            uids.add(uid)
            c = dict(
                uid=uid,
                input=name,
                session=sid,
                capture_point=data["entry"]["capture_point"],
                community_id=row["community_id"],
                scope=row["scope"],
                first_timestamp_ns=row["first_timestamp_ns"],
                last_timestamp_ns=row["last_timestamp_ns"],
                packets_without_timestamp=row["packets_without_timestamp"],
                proto=row["transport"],
                orig_pkts=int(row["packets"]["initiator"]),
                resp_pkts=int(row["packets"]["responder"]),
                registers="not_tcp",
            )
            if row["transport"] == "tcp":
                c["registers"] = "pending"
                job = job_key.envelope(snapshot, data, sid)
                if (service.jobs.results / job["key"]).is_dir():
                    projection = transaction_rows.build(service.read_result(job), data)
                    c["registers"] = "undecoded_regions" if projection["undecoded"] else "projected"
                    groups = {}
                    for item in projection["rows"]:
                        if item["operation"] != "write":
                            continue
                        ref = item["request_reference"]
                        if ref in groups:
                            continue
                        out = dict(
                            uid=uid,
                            trans_id=item["transaction_id"],
                            unit_id=item["unit_id"],
                            function=item["source_function"],
                            analysis_key=job["key"],
                            bundle_sha256=item["bundle_sha256"],
                            request_reference=ref,
                        )
                        budget.charge(out)
                        groups[ref] = out
                    modbus.extend(groups.values())
            budget.charge(c)
            conn.append(c)
    return budget.finish(
        dict(
            schema="pcap-evidence.zeek-projection.v1",
            snapshot=pin,
            contract_sha256=digest(contract),
            deployment_qualified=False,
            conn=conn,
            modbus=modbus,
        )
    )


def _ns(value):
    _need(type(value) in (int, Decimal), "invalid timestamp")
    n, d = value.as_integer_ratio()
    ns, r = divmod(n * 1_000_000_000, d)
    _need(r == 0 and -(2**127) <= ns < 2**127, "timestamp precision or range")
    return ns


def _decimal(value):
    n = Decimal(value)
    _need(len(value) <= 64 and -48 <= n.as_tuple().exponent <= 39, "decimal limit")
    return n


def _parse(raw, log):
    # Reuse the strict duplicate, depth and node checks. Parse fractions again
    # with Decimal so a Unix timestamp never passes through binary rounding.
    decode_json(raw, MAX_LINE)
    obj = json.loads(raw, parse_float=_decimal)
    _need(
        isinstance(obj, dict) and isinstance(obj.get("uid"), str) and 0 < len(obj["uid"]) <= 128,
        "missing uid",
    )
    expected = FIELDS[log]
    if log == "conn":
        expected = expected | {"ts", "duration", "scope", "capture_point"}
    _need(not obj.keys() - expected, "unknown log field")
    for key in obj.keys() - {"ts", "duration", "scope", "capture_point", "uid"}:
        if key in ("community_id", "history", "conn_state", "proto"):
            _need(isinstance(obj[key], str) and len(obj[key]) <= 128, "invalid text field")
        else:
            _need(type(obj[key]) is int and 0 <= obj[key] < 2**32, "invalid count")
    if log == "modbus":
        _need("trans_id" in obj and obj["trans_id"] <= 65535, "missing transaction")
        return obj
    _need(
        isinstance(obj.get("capture_point"), str) and 0 < len(obj["capture_point"]) <= 4096,
        "capture point required",
    )
    _need(
        re.fullmatch(r"1:[A-Za-z0-9+/]{27}=", obj.get("community_id", "")), "missing Community ID"
    )
    scope = obj.get("scope")
    _need(isinstance(scope, dict) and scope.keys() <= SCOPE.keys(), "scope required")
    views.Filters(dict(scope=SCOPE | scope))
    start, duration = _ns(obj.pop("ts", None)), _ns(obj.pop("duration", 0))
    _need(duration >= 0 and start + duration < 2**127, "invalid duration")
    return dict(obj, first_timestamp_ns=str(start), last_timestamp_ns=str(start + duration))


def saved(directory, contract):
    """A saved run explicitly states its configuration and the two file digests."""
    manifest = read(safe_file(directory, "run.json"), MAX_LINE)
    _need(
        isinstance(manifest, dict)
        and manifest.keys() == {"configuration", "files"}
        and canonical(manifest["configuration"]) == canonical(contract["configuration"]),
        "configuration mismatch",
    )
    _need(
        isinstance(manifest["files"], dict) and manifest["files"].keys() == FIELDS.keys(),
        "log inventory",
    )
    total = count = 0
    logs = {}
    for log in FIELDS:
        path = safe_file(directory, log + ".ndjson")
        h = hashlib.sha256()
        rows = []
        with path.open("rb") as f:
            while raw := f.readline(MAX_LINE + 1):
                total += len(raw)
                count += 1
                _need(
                    total <= MAX_BYTES and count <= MAX_ROWS and len(raw) <= MAX_LINE, "input limit"
                )
                h.update(raw)
                rows.append(_parse(raw, log))
        _need(h.hexdigest() == manifest["files"][log], "log digest mismatch")
        logs[log] = rows
    return manifest, logs


def _status(log, actual, observed):
    differences = []
    for key in COMPARE[log]:
        if key not in observed:
            differences.append(dict(field=key, reason="missing_field"))
        elif actual[key] != observed[key]:
            differences.append(
                dict(field=key, reason="different_value", native=actual[key], saved=observed[key])
            )
    return differences


def compare(projection, directory, contract):
    validate(contract)
    _need(projection["contract_sha256"] == digest(contract), "wrong projection")
    budget = _Budget()
    manifest, logs = saved(directory, contract)
    window = int(contract["window_ns"])
    report = []
    used = defaultdict(set)
    by_id = defaultdict(list)
    writes = defaultdict(list)
    for row in projection["conn"]:
        by_id[row["community_id"]].append(row)
    for row in projection["modbus"]:
        writes[row["uid"], row["trans_id"]].append(row)
    parents = {}
    reverse = Counter()
    pending = []
    for line, obj in enumerate(logs["conn"], 1):
        _need(obj["uid"] not in parents, "duplicate conn uid")
        matches = []
        for row in by_id[obj["community_id"]]:
            budget.charge(pair=True)
            if not mismatch(row, obj, window):
                matches.append(row)
                reverse[row["uid"]] += 1
        parents[obj["uid"]] = None
        pending.append((line, obj, matches))

    def emit(log, line, status, candidates, **details):
        record = dict(log=log, line=line, status=status, candidates=candidates, **details)
        budget.charge(record)
        report.append(record)

    def compare_row(log, line, obj, row, keys):
        diff = _status(log, row, obj)
        emit(log, line, "disagreement" if diff else "agreement", keys, differences=diff)

    for line, obj, matches in pending:
        keys = [c["uid"] for c in matches]
        used["conn"].update(keys)
        if not keys:
            emit("conn", line, "missing_native", [])
        elif len(keys) != 1 or reverse[keys[0]] > 1:
            emit("conn", line, "ambiguous", keys)
        elif (
            obj["scope"].keys() != SCOPE.keys()
            or matches[0]["packets_without_timestamp"] != "0"
            or matches[0]["first_timestamp_ns"] is None
            or matches[0]["last_timestamp_ns"] is None
        ):
            emit("conn", line, "insufficient_scope_or_time", keys)
        else:
            parents[obj["uid"]] = matches[0]
            compare_row("conn", line, obj, matches[0], keys)

    occurrences = Counter((o["uid"], o["trans_id"]) for o in logs["modbus"])
    for line, obj in enumerate(logs["modbus"], 1):
        parent = parents.get(obj["uid"])
        if not parent:
            emit("modbus", line, "unresolved_parent", [])
            continue
        matches = writes[parent["uid"], obj["trans_id"]]
        keys = [r["request_reference"] for r in matches]
        used["modbus"].update((parent["uid"], key) for key in keys)
        if not keys:
            status = "missing_native" if parent["registers"] == "projected" else "coverage_unknown"
            emit("modbus", line, status, [], uid=parent["uid"])
        elif len(keys) > 1 or occurrences[obj["uid"], obj["trans_id"]] > 1:
            emit("modbus", line, "ambiguous", keys, uid=parent["uid"])
        else:
            compare_row("modbus", line, obj, matches[0], keys)
    for row in projection["conn"]:
        if row["uid"] not in used["conn"]:
            emit("conn", None, "missing_saved", [row["uid"]])
    joined = {row["uid"] for row in parents.values() if row}
    for row in projection["modbus"]:
        if (row["uid"], row["request_reference"]) not in used["modbus"]:
            status = "missing_saved" if row["uid"] in joined else "unresolved_parent"
            emit("modbus", None, status, [row["request_reference"]], uid=row["uid"])
    return budget.finish(
        dict(
            schema="pcap-evidence.zeek-comparison.v1",
            deployment_qualified=False,
            snapshot=projection["snapshot"],
            contract_sha256=digest(contract),
            projection_sha256=digest(projection),
            saved_run_sha256=digest(manifest),
            checksum_mode=manifest["configuration"]["checksum_mode"],
            compared_fields={k: list(v) for k, v in COMPARE.items()},
            counts=dict(Counter(r["status"] for r in report)),
            rows=report,
        )
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--snapshot", required=True)
    parser.add_argument("--contract", type=Path, default=EXAMPLE)
    parser.add_argument("--saved", type=Path, help="omit to return the projection")
    args = parser.parse_args(argv)
    try:
        contract = read(args.contract, MAX_LINE)
        root = args.workspace.resolve(strict=True)
        owner = root / ".owner.lock"
        with owner.open("x"):
            try:
                census(root)
                projection = project(Repository(root), args.snapshot, contract)
            finally:
                owner.unlink()
        result = compare(projection, args.saved, contract) if args.saved else projection
        sys.stdout.buffer.write(canonical(result) + b"\n")
        return 0
    except (Problem, OSError, ValueError, KeyError, TypeError, StorageDenied, ArithmeticError):
        print("Cannot compare this contract, workspace or saved log set", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
