"""Ask which writes a device received before a time. The built-in provider needs no model."""

import hashlib
import re
from collections import Counter
from ipaddress import ip_address
from time import monotonic_ns
from types import SimpleNamespace

from tools.research.contract import decode_json

from . import quality, question_claims, replay, semantic_search, topology, topology_graph
from .common import MAX_DOC, Problem, canonical, check_cancel, checked, digest, parse
from .common import need as _need
from .question_provider import ProviderUnavailable

OPERATIONS = {"question", "question-preview"}
SCHEMA = "pcap-evidence.investigation-answer.v2"
MODE = "payload_bytes_omitted"
WARNING = "This is not anonymization. Decoded values, names, times, addresses and hashes remain."
DEFAULTS = dict(calls=8, rows=200, context_bytes=2 << 20, output_bytes=1 << 20, time_ms=60000)
TOOLS = {
    "resolve_device": {"snapshot", "name"},
    "query_transactions": {"snapshot", "operation", "before_ns", "rows"},
    "get_evidence": {"snapshot"},
    "quality_context": {"snapshot"},
}
# Diagnostics, identification and file reads. Any other function might change data.
_HARMLESS = {7, 8, 11, 12, 17, 20, 24}
_EARLIEST = str(-(2**127))


class _Stop(Exception):
    """Stop without publishing a completion. Carry only static reason codes."""


def _resolve(repo, snapshot, inputs, name):
    """A label, an alias or an observed address must name exactly one endpoint."""
    doc = topology.load(repo, snapshot) or dict(labels=[], assets=[])
    found = topology_graph.endpoints(inputs)
    named = [
        label
        for label in doc["labels"] + doc["assets"]
        if name.casefold() in {word.casefold() for word in [label["name"], *label["aliases"]]}
    ]
    if len(named) > 1:
        raise _Stop("device_name_ambiguous")
    if named:
        keys = named[0].get("endpoints", [named[0].get("endpoint")])
    else:
        try:
            address = str(ip_address(name))
        except ValueError:
            raise _Stop("device_name_unresolved") from None
        keys = [key for key, node in found.items() if node["address"] == address]
    nodes = [found[key] for key in keys if key in found]
    if len(nodes) != 1:
        raise _Stop("device_name_ambiguous" if nodes else "device_name_unresolved")
    label = named[0] if named else {}
    return dict(
        {k: nodes[0][k] for k in ("endpoint", "address", "capture_point", "scope")},
        name=label.get("name"),
        valid_from_ns=label.get("valid_from_ns"),
        valid_until_ns=label.get("valid_until_ns"),
    )


class _Excluded:
    """Count requests before the cutoff which the query passes over and might be writes."""

    def __init__(self, device, unit, before):
        self.device, self.unit, self.before = device, unit, before
        self.units, self.functions, self.other = Counter(), Counter(), Counter()
        self.jobs = {}
        # A late reply can be in another part of the connection than its request.
        self.asked, self.alone = set(), Counter()

    def __call__(self, unit, status, reason, projection):
        if projection is None:
            return
        self.jobs[unit.job["key"]] = unit.job
        rows = [
            row
            for row in projection["exchanges"]
            if row["server"]["address"] == self.device["address"]
            and row["operation"] != "read"
            and row["source_function"] not in _HARMLESS
        ]
        for row in rows:
            time = row["request_time_ns"]
            same = tuple(row[k] for k in ("session", "transaction_id", "source_function"))
            if row["role"] != "request":
                # An undecoded function's reply is not paired with its request.
                if row["pairing_status"] != "paired" and row["outcome"] != "asked_earlier":
                    self.alone[same] += 1
                continue
            self.asked.add(same)
            if time is not None and int(time) >= self.before:
                continue
            elif self.unit not in (None, row["unit_id"]):
                self.units[str(row["unit_id"])] += 1
            elif row["operation"] == "other":
                self.functions[str(row["source_function"])] += 1
            elif time is None:
                self.other["request_time_unknown"] += 1
            elif self.device["valid_from_ns"] is not None and not (
                int(self.device["valid_from_ns"]) <= int(time) < int(self.device["valid_until_ns"])
            ):
                self.other["outside_label_validity"] += 1

    def counts(self):
        return dict(
            units=dict(self.units),
            functions=dict(self.functions),
            reply_without_request=sum(n for key, n in self.alone.items() if key not in self.asked),
            **{k: self.other[k] for k in ("request_time_unknown", "outside_label_validity")},
        )


class Builtin:
    """One question form and typed statements. Both directions cross a bytes boundary."""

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
        value = decode_json(raw, remaining)
        canonical(value)  # A lone surrogate parses but has no UTF-8 form.
        return value
    except ValueError:
        raise _Stop("invalid_model_output") from None


def _ask(callback, raw):
    """Name the fault of a provider without exposing its message."""
    try:
        return callback(raw)
    except _Stop:
        raise
    except TimeoutError:
        raise _Stop("provider_timeout") from None
    except (ProviderUnavailable, OSError):
        raise _Stop("provider_unavailable") from None
    except Exception:
        raise _Stop("provider_failed") from None


class Session:
    """Host policy and provider are injected locally, never loaded from JSON."""

    def __init__(self, workspace, request):
        self.workspace = SimpleNamespace(
            repo=workspace.repo,
            native=workspace.native,
            parts=workspace.parts.reader(),
            quality=workspace.quality,
            replays=replay.Replay(workspace, read_only=True),
        )
        self.start = monotonic_ns()
        name = request.get("provider", "none")
        custom = workspace.question_provider
        if name == "none":
            raise Problem("provider_disabled", "provider", "select_builtin")
        if name == "builtin":
            self.provider = Builtin
        elif custom and name == custom.name:
            self.provider = custom
        else:
            raise Problem("provider_not_enabled", "provider", "select_builtin")
        _need(
            request.keys() - {"limits", "unit_id", "approved_sha256"}
            == {"snapshot", "provider", "question", "shutdown_ns"},
            "question",
        )
        text = request["question"]
        _need(isinstance(text, str) and 1 <= len(text) <= 512 and text.isprintable(), "question")
        before = request["shutdown_ns"]
        _need(
            isinstance(before, str)
            and re.fullmatch("0|-?[1-9][0-9]{0,38}", before)
            and int(_EARLIEST) < int(before) < 2**127,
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
        self.approved = request.get("approved_sha256")
        if "approved_sha256" in request:
            checked(self.approved)
        self.pin = checked(request["snapshot"])
        repo = workspace.repo
        self.snapshot, self.inputs = repo.open_snapshot(repo.load(), self.pin, partial=True)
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
            provider=name,
            mode=MODE,
            warning=WARNING,
            question=text,
            shutdown_ns=before,
            unit_id=self.unit,
            limits=self.limits,
            device=None,
            query=None,
            coverage=None,
            excluded=None,
            calls=[],
            reasons=[],
            claims=[],
            omitted=[],
            result_sha256=None,
            context_sha256=None,
            partial=False,
            evidence=[],
            quality=[],
        )
        if self.provider is Builtin:
            self.answer["schema"] = SCHEMA
        if self.inputs.damaged:
            self.answer["damaged_inputs"] = self.inputs.missed()
            self.answer["reasons"].append("input_damaged")
        self.context = None
        self.rows = self.waited = None
        self.gathered = set()
        self.diagnostics = []

    def checkpoint(self):
        check_cancel(self.workspace.native.flag)
        if monotonic_ns() - self.start > self.limits["time_ms"] * 1_000_000:
            raise _Stop("time_ms")

    def _query(self, args):
        out, device, before = self.answer, self.answer["device"], self.prompt["shutdown_ns"]
        if not device or self.rows is not None:
            raise _Stop("invalid_tool_order")
        if args["operation"] != "write" or args["before_ns"] != before:
            raise _Stop("argument_out_of_scope")
        n = args["rows"]
        if type(n) is not int or n < 0:
            raise _Stop("invalid_argument")
        if not n or n > self.limits["rows"]:
            raise _Stop("rows")
        where = {
            "server": device["address"],
            "or": [dict(operation="write"), dict(operation="read_write")],
            # A late reply has a row of its own, and the row of its request is enough.
            "not": {
                "role": "response",
                "or": [dict(pairing_status="paired"), dict(outcome="asked_earlier")],
            },
            "request_time_ns_lt": before,
        }
        if device["valid_from_ns"] is not None:
            where["request_time_ns_ge"] = device["valid_from_ns"]
            where["request_time_ns_lt"] = min(before, device["valid_until_ns"], key=int)
        if self.unit is not None:
            where["unit_id"] = self.unit
        query = dict(
            snapshot=self.pin,
            relation="exchanges",
            mode="available",
            order="latest",
            selector={k: device[k] for k in ("capture_point", "scope", "address")}
            | dict(time_ns=[_EARLIEST, before]),
            where=where,
            page_size=n,
            include_quality=False,
            limits=dict(
                semantic_search.MAXIMUM,
                replay_jobs=0,
                time_ms=self.limits["time_ms"],
            ),
        )
        excluded = _Excluded(device, self.unit, int(before))
        result = semantic_search.search(self.workspace, query, read_only=True, observe=excluded)
        self.rows, self.jobs, self.waited = result["rows"], excluded.jobs, result["no_reply"]
        coverage = {
            k: result[k]
            for k in (
                "counts",
                "coverage",
                "reasons",
                "exhausted",
                "missing_members",
                "left_out",
                "recorder_pauses",
            )
            if k in result
        }
        out.update(
            query=query,
            coverage=coverage,
            excluded=excluded.counts(),
            result_sha256=digest(result),
        )
        if coverage["coverage"] != "complete":
            out["reasons"].append("incomplete_coverage")
        if coverage["counts"]["unknown_predicate"]:
            out["reasons"].append("unknown_predicate")
        if out["excluded"]["functions"]:
            out["reasons"].append("functions_not_evaluated")
        return result

    def _evidence(self):
        room = min(self.limits["context_bytes"], self.limits["output_bytes"]) // 2
        out = self.answer
        out["evidence"] = question_claims.evidence(
            self.workspace,
            self.inputs,
            self.pin,
            self.rows,
            self.jobs,
            self.waited,
            room,
            self.checkpoint,
        )
        if len(out["evidence"]) < out["coverage"]["counts"]["matched"]:
            out["reasons"].append("earlier_writes_not_listed")
        return out["evidence"]

    def _quality(self):
        """Notes on the capture have their own share of the context. They never displace a write."""
        point = self.answer["device"]["capture_point"]
        views = quality.context(
            self.workspace,
            self.snapshot,
            {k: d for k, d in self.inputs.items() if d["entry"]["capture_point"] == point},
            [],
            dict(scope=self.answer["device"]["scope"]),
        )
        left, room = self.limits["rows"], self.limits["context_bytes"] // 4
        for view in views:
            kept = []
            for row in view["rows"]:
                room -= len(canonical(row))
                if not left or room < 0:
                    break
                left -= 1
                kept.append(row)
            summary = dict(view, rows=len(kept), total=len(view["rows"]))
            self.answer["quality"].append(summary)
            if view["view_sha256"] is None:
                self.answer["reasons"].append("capture_quality_unavailable")
            self.diagnostics.append(dict(summary, rows=kept))
        return self.diagnostics

    def _tool(self, name, args):
        if args.keys() != TOOLS[name]:
            raise _Stop("unknown_argument" if args.keys() - TOOLS[name] else "invalid_argument")
        if self.pin != args["snapshot"]:
            raise _Stop("argument_out_of_scope")
        if name == "resolve_device":
            if self.answer["device"] is not None:
                raise _Stop("invalid_tool_order")
            word = args["name"]
            if not isinstance(word, str) or not 1 <= len(word) <= 200 or not word.isprintable():
                raise _Stop("invalid_argument")
            self.answer["device"] = _resolve(self.workspace.repo, self.snapshot, self.inputs, word)
            return self.answer["device"]
        if name == "query_transactions":
            return self._query(args)
        if self.rows is None or name in self.gathered:
            raise _Stop("invalid_tool_order")
        self.gathered.add(name)
        return self._evidence() if name == "get_evidence" else self._quality()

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
        except _Stop as error:
            reason = error.args[0]
            entry.update(status="refused", reason=reason)
            if reason in ("rows", "time_ms", "device_name_unresolved", "device_name_ambiguous"):
                raise
            self.answer["reasons"].append(reason)
        else:
            entry.update(status="ok", result_sha256=digest(result))

    def _run(self, preview):
        self.checkpoint()
        plan = _ask(self.provider.plan, canonical(self.prompt))
        self.checkpoint()
        calls = _model(plan, self.limits["output_bytes"])
        if not isinstance(calls, list):
            raise _Stop("invalid_model_output")
        for call in calls:
            self._call(call)
        self.checkpoint()
        out = self.answer
        if self.gathered != {"get_evidence", "quality_context"}:
            raise _Stop("incomplete_tool_plan")
        self.context = canonical(
            dict(
                self.prompt,
                quality=self.diagnostics,
                **{
                    k: out[k]
                    for k in (
                        "mode",
                        "warning",
                        "device",
                        "query",
                        "coverage",
                        "excluded",
                        "result_sha256",
                        "evidence",
                    )
                },
            )
        )
        if len(self.context) > self.limits["context_bytes"]:
            self.context = None
            raise _Stop("context_bytes")
        out["context_sha256"] = hashlib.sha256(self.context).hexdigest()
        if preview:
            return
        if self.approved is None and self.provider is not Builtin:
            raise _Stop("preview_not_approved")
        if self.approved not in (None, out["context_sha256"]):
            raise _Stop("context_changed")
        raw = _ask(self.provider.complete, self.context)
        self.checkpoint()
        completion = _model(raw, self.limits["output_bytes"] - len(plan))
        out["claims"], out["omitted"] = question_claims.check(out, completion)
        if out["omitted"]:
            out["reasons"].append("evidence_not_reported")

    def run(self, *, preview=False):
        try:
            self._run(preview)
        except _Stop as stop:
            self.answer["reasons"].append(stop.args[0])
        except Problem as problem:
            if problem.code != "invalid_model_output":
                raise
            self.answer["reasons"].append(problem.code)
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


def rerun(workspace, answer):
    """Ask again what a saved answer says it was asked."""
    asked = ("snapshot", "provider", "question", "shutdown_ns", "limits")
    request = {k: answer[k] for k in asked}
    if answer["unit_id"] is not None:
        request["unit_id"] = answer["unit_id"]
    return Session(workspace, request).run()
