"""Optional offline investigation adapter. No provider is enabled implicitly."""

import hashlib
import re
from ipaddress import ip_address
from time import monotonic_ns
from types import SimpleNamespace

from tools.research.contract import decode_json

from . import job_key, quality, question_claims, replay, semantic_search, topology, topology_graph
from .common import MAX_DOC, Problem, canonical, check_cancel, checked, digest, parse, read
from .common import need as _need
from .question_provider import ProviderUnavailable

OPERATIONS = {"question", "question-preview"}
SCHEMA = "pcap-evidence.investigation-answer.v1"
MODE = "payload_bytes_omitted"
WARNING = "This is not anonymization. Decoded values, names, times, addresses and hashes remain."
DEFAULTS = dict(calls=8, rows=200, context_bytes=2 << 20, output_bytes=1 << 20, time_ms=60000)
TOOLS = {
    "resolve_device": {"snapshot", "name"},
    "query_transactions": {"snapshot", "operation", "before_ns", "rows"},
    "get_evidence": {"snapshot"},
    "quality_context": {"snapshot"},
    "request_replay": {"snapshot", "input", "session"},
}


class _Stop(Exception):
    """Stop without publishing a completion. Carry only static reason codes."""


def _matches(model, point, scope):
    target = model["scope"]
    actual = dict(
        capture_point=point,
        interface={k: scope[k] for k in ("section", "interface", "link_interface")},
        vlans=scope["vlans"],
        tunnel_path=scope["tunnel_path"],
    )
    return all(target[k] in ("*", v) for k, v in actual.items())


def _resolve(repo, snapshot, inputs, name, unit):
    doc = topology.load(repo, snapshot)
    model = replay.model(repo, snapshot)
    if not doc or not model:
        raise _Stop("device_name_unresolved")
    labels = [
        a
        for a in doc["labels"] + doc["assets"]
        if name.casefold() in {word.casefold() for word in [a["name"], *a["aliases"]]}
    ]
    if len(labels) != 1:
        raise _Stop("device_name_ambiguous" if labels else "device_name_unresolved")
    label = labels[0]
    endpoints = label.get("endpoints", [label.get("endpoint")])
    if len(endpoints) != 1:
        raise _Stop("device_name_ambiguous")
    models = read(model, 1 << 20)["maps"]
    devices = {}
    for _, data, _, row in topology_graph._sessions(inputs):
        if row["transport"] != "tcp":
            continue
        point, scope = data["entry"]["capture_point"], row["scope"]
        for side in ("initiator", "responder"):
            server = row[side]
            if topology_graph.endpoint_id(point, scope, server["address"]) != endpoints[0]:
                continue
            for m in models:
                if (
                    (unit is None or m["unit_id"] == unit)
                    and str(ip_address(m["server"]["address"])) == server["address"]
                    and m["server"]["port"] == server["port"]
                    and _matches(m, point, scope)
                ):
                    d = dict(capture_point=point, scope=scope, server=server, unit_id=m["unit_id"])
                    devices[digest(d)] = d
    if len(devices) != 1:
        raise _Stop("device_name_ambiguous" if devices else "device_name_unresolved")
    return dict(
        device=next(iter(devices.values())),
        endpoint=endpoints[0],
        valid_from_ns=label.get("valid_from_ns"),
        valid_until_ns=label.get("valid_until_ns"),
    )


class Fake:
    """Finite grammar and typed templates. Both directions cross a bytes boundary."""

    @staticmethod
    def plan(prompt):
        request = decode_json(prompt)
        q = request["question"]
        match = re.fullmatch(r"writes to (?:the )?(.+?) before (?:the )?shutdown[?.]?", q, re.I)
        if not match:
            raise _Stop("unsupported_question")

        def call(tool, **args):
            return dict(tool=tool, arguments=dict(args, snapshot=request["snapshot"]))

        return canonical(
            [
                call("resolve_device", name=match[1]),
                call(
                    "query_transactions",
                    operation="write",
                    before_ns=request["shutdown_ns"],
                    rows=request["rows"],
                ),
                call("get_evidence"),
                call("quality_context"),
            ]
        )

    @staticmethod
    def complete(context):
        doc = parse(context, MAX_DOC)
        claims = [
            dict(kind="write", citation=r["citation"], asserted=r["write"]) for r in doc["evidence"]
        ]
        claims.append(
            dict(
                kind="count",
                asserted=doc["coverage"]["counts"]["matched"],
                citation=dict(snapshot=doc["snapshot"], result_sha256=doc["result_sha256"]),
            )
        )
        return canonical(dict(claims=claims))


def _model(raw, remaining):
    if not isinstance(raw, bytes):
        raise _Stop("invalid_model_output")
    if len(raw) > remaining:
        raise _Stop("output_bytes")
    try:
        return decode_json(raw, remaining)
    except ValueError:
        raise _Stop("invalid_model_output") from None


class Session:
    """Host policy and provider are injected locally, never loaded from JSON."""

    def __init__(self, workspace, request, *, replay_jobs=0):
        self.workspace = SimpleNamespace(
            repo=workspace.repo,
            native=workspace.native,
            replays=replay.Replay(workspace, read_only=True),
        )
        self.owner = workspace
        self.jobs = replay_jobs
        self.start = monotonic_ns()
        if request.get("provider", "none") == "none":
            raise Problem("provider_disabled", "provider", "select_fake")
        if request["provider"] == "fake":
            self.provider = Fake
        elif (
            workspace.question_provider and request["provider"] == workspace.question_provider.name
        ):
            self.provider = workspace.question_provider
        else:
            raise Problem("provider_not_enabled", "provider", "select_fake")
        _need(
            request.keys() - {"limits", "unit_id"}
            == {"snapshot", "provider", "question", "shutdown_ns"},
            "question",
        )
        text = request["question"]
        _need(isinstance(text, str) and 1 <= len(text) <= 512 and text.isprintable(), "question")
        before = request["shutdown_ns"]
        _need(
            isinstance(before, str)
            and re.fullmatch("0|-?[1-9][0-9]{0,38}", before)
            and -(2**127) <= int(before) < 2**127,
            "shutdown_ns",
        )
        self.unit = request.get("unit_id")
        if "unit_id" in request:
            _need(type(self.unit) is int and 0 <= self.unit <= 255, "unit_id")
        limits = request.get("limits", {})
        _need(isinstance(limits, dict) and not limits.keys() - DEFAULTS.keys(), "limits")
        for k, v in limits.items():
            _need(type(v) is int and 0 <= v <= DEFAULTS[k], k)
        self.limits = DEFAULTS | limits
        self.pin = checked(request["snapshot"])
        repo = workspace.repo
        self.snapshot, self.inputs = repo.open_snapshot(repo.load(), self.pin)
        self.prompt = dict(
            question=text,
            snapshot=self.pin,
            shutdown_ns=before,
            unit_id=self.unit,
            rows=self.limits["rows"],
        )
        self.answer = dict(
            snapshot=self.pin,
            investigation=self.snapshot,
            provider=request["provider"],
            mode=MODE,
            warning=WARNING,
            question=text,
            shutdown_ns=before,
            unit_id=self.unit,
            query=None,
            coverage=None,
            calls=[],
            reasons=[],
            claims=[],
            result_sha256=None,
            context_sha256=None,
            partial=False,
            evidence=[],
        )
        if self.provider is Fake:
            self.answer["schema"] = SCHEMA
        self.context = None
        self.device = None
        self.rows = None
        self.diagnostics = None

    def checkpoint(self):
        check_cancel(self.workspace.native.flag)
        if monotonic_ns() - self.start > self.limits["time_ms"] * 1_000_000:
            raise _Stop("time_ms")

    def _query(self, args):
        if not self.device or self.rows is not None:
            raise _Stop("invalid_tool_order")
        if args["operation"] != "write" or args["before_ns"] != self.prompt["shutdown_ns"]:
            raise _Stop("argument_out_of_scope")
        n = args["rows"]
        if type(n) is not int or n < 0:
            raise _Stop("invalid_argument")
        if not n or n > self.limits["rows"]:
            raise _Stop("rows")
        where = dict(
            operation="write",
            device=self.device["device"],
            request_time_ns_lt=args["before_ns"],
        )
        if self.device["valid_from_ns"] is not None:
            where["request_time_ns_ge"] = self.device["valid_from_ns"]
            where["request_time_ns_lt"] = str(
                min(int(where["request_time_ns_lt"]), int(self.device["valid_until_ns"]))
            )
        query = dict(
            snapshot=self.pin,
            mode="available",
            where=where,
            page_size=n,
            include_quality=False,
            limits=dict(rows=n, replay_jobs=0, replay_bytes=0, time_ms=self.limits["time_ms"]),
        )
        result = semantic_search.search(self.workspace, query, read_only=True)
        self.rows = result["rows"]
        coverage = {k: result[k] for k in ("counts", "coverage", "reasons", "exhausted")}
        self.answer.update(query=query, coverage=coverage, result_sha256=digest(result))
        if coverage["coverage"] != "complete":
            self.answer["reasons"].append("incomplete_coverage")
        if coverage["counts"]["unknown_predicate"]:
            self.answer["reasons"].append("unknown_predicate")
        self.answer["reasons"].extend(coverage["exhausted"])
        return result

    def _replay(self, args):
        if self.jobs == 0:
            raise _Stop("replay_jobs")
        data = self.inputs.get(checked(args["input"]))
        session = checked(args["session"])
        if not data or session not in semantic_search.sessions(data):
            raise _Stop("argument_out_of_scope")
        self.jobs -= 1
        service = self.owner.replays or replay.Replay(self.owner)
        result = service.jobs.submit(job_key.envelope(self.snapshot, data, session))
        return dict(job=result["key"])

    def _tool(self, name, args):
        if args.keys() != TOOLS[name]:
            raise _Stop("unknown_argument" if args.keys() - TOOLS[name] else "invalid_argument")
        if self.pin != args["snapshot"]:
            raise _Stop("argument_out_of_scope")
        if name == "resolve_device":
            if self.device is not None:
                raise _Stop("invalid_tool_order")
            word = args["name"]
            if not isinstance(word, str) or not 1 <= len(word) <= 200 or not word.isprintable():
                raise _Stop("invalid_argument")
            self.device = _resolve(self.workspace.repo, self.snapshot, self.inputs, word, self.unit)
            return self.device
        if name == "query_transactions":
            return self._query(args)
        if name == "request_replay":
            return self._replay(args)
        if self.rows is None:
            raise _Stop("invalid_tool_order")
        if name == "get_evidence":
            self.answer["evidence"] = question_claims.evidence(
                self.workspace, self.snapshot, self.inputs, self.rows, self.checkpoint
            )
            return self.answer["evidence"]
        if name == "quality_context":
            view = quality.context(
                self.workspace,
                self.snapshot,
                self.inputs,
                self.rows,
                {"scope": self.device["device"]["scope"]},
            )
            if sum(len(entry["rows"]) for entry in view) > self.limits["rows"]:
                raise _Stop("rows")
            self.diagnostics = view
            return view
        raise _Stop("unknown_tool")

    def _call(self, call):
        self.checkpoint()
        if len(self.answer["calls"]) >= self.limits["calls"]:
            raise _Stop("calls")
        if (
            not isinstance(call, dict)
            or call.keys() != {"tool", "arguments"}
            or not isinstance(call["tool"], str)
            or not isinstance(call["arguments"], dict)
        ):
            raise _Stop("invalid_model_output")
        name, args = call["tool"], call["arguments"]
        entry = dict(tool=name if name in TOOLS else None, arguments_sha256=digest(args))
        self.answer["calls"].append(entry)
        try:
            if name not in TOOLS:
                raise _Stop("unknown_tool")
            result = self._tool(name, args)
        except (_Stop, Problem) as error:
            if isinstance(error, Problem) and error.code != "invalid_identifier":
                raise
            reason = "invalid_argument" if isinstance(error, Problem) else error.args[0]
            entry.update(status="refused", reason=reason)
            if reason in (
                "rows",
                "time_ms",
                "replay_jobs",
                "device_name_unresolved",
                "device_name_ambiguous",
            ):
                raise _Stop(reason) from None
            self.answer["reasons"].append(reason)
        else:
            entry.update(status="ok", result_sha256=digest(result))

    def _run(self, preview):
        self.checkpoint()
        prompt = canonical(self.prompt)
        plan = self.provider.plan(prompt)
        self.checkpoint()
        calls = _model(plan, self.limits["output_bytes"])
        if not isinstance(calls, list):
            raise _Stop("invalid_model_output")
        for call in calls:
            self._call(call)
        self.checkpoint()
        out = self.answer
        if self.rows is None or self.diagnostics is None or len(out["evidence"]) != len(self.rows):
            raise _Stop("incomplete_tool_plan")
        context = canonical(
            dict(
                self.prompt,
                mode=MODE,
                warning=WARNING,
                query=out["query"],
                coverage=out["coverage"],
                result_sha256=out["result_sha256"],
                evidence=out["evidence"],
                quality=self.diagnostics,
            )
        )
        if len(context) > self.limits["context_bytes"]:
            raise _Stop("context_bytes")
        self.context = context
        out["context_sha256"] = hashlib.sha256(context).hexdigest()
        if not preview:
            raw = self.provider.complete(context)
            self.checkpoint()
            completion = _model(raw, self.limits["output_bytes"] - len(plan))
            verify = question_claims.verifier(
                self.workspace, self.snapshot, self.inputs, self.checkpoint
            )
            out["claims"] = question_claims.check(out, completion, verify)
        self.checkpoint()

    def run(self, *, preview=False):
        if preview:
            self.jobs = 0
        try:
            self._run(preview)
        except ProviderUnavailable:
            self.answer["reasons"].append("provider_unavailable")
        except (_Stop, Problem) as exc:
            if isinstance(exc, Problem) and exc.code != "invalid_model_output":
                raise
            self.answer["reasons"].append(exc.code if isinstance(exc, Problem) else exc.args[0])
            self.answer["claims"] = []
        check_cancel(self.workspace.native.flag)
        self.answer["partial"] = bool(self.answer["reasons"])
        if preview:
            return dict(
                context=self.context.decode() if self.context else None,
                snapshot=self.pin,
                **{
                    k: self.answer[k]
                    for k in ("context_sha256", "mode", "warning", "partial", "reasons")
                },
            )
        if len(canonical(self.answer)) > MAX_DOC:
            raise Problem("view_limit", "answer", "reduce_input")
        return self.answer


def operate(workspace, op, request):
    _need(op in OPERATIONS, "operation")
    return Session(workspace, request).run(preview=op == "question-preview")
