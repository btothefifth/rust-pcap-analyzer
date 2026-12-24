"""Typed comparison of verified analysis outputs. No producer or source is opened here."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256

from .common import MAX_DOC, Problem, canonical, checked
from .derivations import span_digest

SCHEMA = "pcap-evidence.analysis-diff.v1"
MAX_FIELDS = 16384


def _require(ok):
    if not ok:
        raise Problem("invalid_diff_input", "analysis", "verify_result")


def _limit():
    raise Problem("diff_limit", "analysis", "narrow_selection")


def _packet(span):
    return (span["member"], str(span["frame"]))


def _first(spans):
    return min(spans, key=lambda s: (s["member"], int(s["frame"]), s["packet_offset"]))


def _origin(span):
    return dict(
        object=span["object"],
        source_sha256=span["source_sha256"],
        record_offset=span["record_offset"],
        packet_offset=span["packet_offset"],
    )


def registry_fields(events, export, records):
    """Translate single-span product framing fields to original, record-bound references.

    The caller supplies verified event envelopes, #8 packet origins in export
    order and original records keyed by (member, decimal frame).
    """
    fields = []
    packets = export["packets"]
    for line in events:
        event = line["event"]
        if event["kind"] != "protocol.message" or "field_ranges" not in event["data"]:
            continue
        evidence, data = event["evidence"], event["data"]
        _require(len(evidence["spans"]) == 1)
        witness = evidence["spans"][0]
        frame = int(witness["frame"])
        _require(1 <= frame <= len(packets) and int(witness["start"]) == 0)
        origin = packets[frame - 1]["origin"]
        raw = records[_packet(origin)]
        _require(sha256(raw).hexdigest() == origin["record_sha256"])
        offset = int(witness["packet_start"])
        start = origin["data_offset"] + offset
        size = int(witness["end"])
        message = memoryview(raw)[start : start + size]
        _require(
            len(message) == size and sha256(message).hexdigest() == evidence["reconstructed_sha256"]
        )
        for field in data["field_ranges"]:
            if len(fields) >= MAX_FIELDS:
                _limit()
            lo, hi = int(field["start"]), int(field["end"])
            _require(0 <= lo <= hi <= size)
            # Empty ranges can report an empty set. Bind that result to the
            # whole observed message because the empty set has no byte span.
            if lo == hi:
                lo, hi = 0, size
            span = {
                k: origin[k]
                for k in (
                    "member",
                    "frame",
                    "object",
                    "source_sha256",
                    "record_offset",
                    "record_sha256",
                    "data_offset",
                )
            }
            span.update(
                schema="pcap-evidence.evidence-ref.v1",
                type="span",
                record_length=len(raw),
                packet_offset=offset + lo,
                length=hi - lo,
                bytes_sha256=sha256(message[lo:hi]).hexdigest(),
            )
            span["sha256"] = span_digest(span)
            fields.append(
                dict(
                    span=span,
                    offset=offset,
                    protocol=event["protocol"],
                    name=field["name"],
                    value=data["fields"][field["name"]],
                )
            )
    return fields


class _Regions:
    """Match undecoded bytes by physical record and byte interval, never stream ordinal."""

    def __init__(self, result, repair):
        self.session = result["inputs"]["session"]
        self.repair = repair
        self.scopes = {
            _packet(p["origin"]): p["scope_sha256"]
            for p in result.get("export", {}).get("packets", [])
        }
        self.ranges = defaultdict(set)
        self.unmapped = {}
        self.remaining = 1 << 20
        for bundle in result["bundles"]:
            refs = {r["sha256"]: r for r in bundle["references"]}
            # A response can be present while its address is unknowable.
            # Only the original wire references tied to that failed mapping qualify.
            boundary = next(
                (g for g in bundle["undecoded"] if g["reason"] in ("chain_gap", "cut_by_budget")),
                None,
            )
            if boundary:
                for row in bundle["interpretations"]:
                    if row["reason"] == "address_not_established" and row["role"] == "response":
                        for field in row["field_references"]:
                            self.unmapped[self.word(refs, field)] = boundary
            for gap in bundle["undecoded"]:
                for i in gap["ranges"]:
                    for key in bundle["observations"][i]["witnesses"]:
                        span = refs[key]
                        lo = span["packet_offset"]
                        self.ranges[self.record(span)].add(
                            (lo, lo + span["length"], gap["reason"], gap["reference"])
                        )

        self.ranges = {key: sorted(ranges) for key, ranges in self.ranges.items()}

    def record(self, span):
        scope = self.scopes.get(_packet(span))
        return (
            None if self.repair and scope else self.session,
            scope,
            canonical(span["object"]),
            span["source_sha256"],
            span["record_offset"],
        )

    def word(self, refs, field):
        return self.record(refs[refs[field]["inputs"][0]]), field

    def covering(self, spans, source):
        # A packet prefix may be wholly missing, while the rest of this same
        # request is witnessed as an undecoded suffix in another member.
        for span in spans:
            start = span["packet_offset"]
            for lo, hi, reason, key in self.ranges.get(source.record(span), ()):
                self.remaining -= 1
                if self.remaining < 0:
                    _limit()
                if start < hi and lo < start + span["length"]:
                    return dict(reference=key, type="undecoded", value=None), reason
        return None, None


@dataclass
class _Field:
    identity: dict
    physical: tuple
    evidence: dict
    gap: tuple


def _values(bundle, refs):
    for field in bundle["fields"]:
        params = {p["name"]: p["value"] for p in refs[field["reference"]]["parameters"]}
        yield field, "wire." + field["name"], params["value_type"], field["value"]
    for row in bundle["interpretations"]:
        address = row["address"] if row["address"] is not None else "unknown"
        label = f"interpretation.{row['space']}.{address}"
        value = {k: row[k] for k in ("status", "reason", "name", "value", "unit", "conversion")}
        yield row, label, "interpretation", value


def _fields(result, source, other):
    session = checked(result["inputs"]["session"])
    fields = {}
    remaining = MAX_DOC

    def add(anchor, side, unit, path, ref, kind, value, gap):
        nonlocal remaining
        if len(fields) >= MAX_FIELDS:
            _limit()
        identity = dict(session=session, side=side, **_origin(anchor), path=path)
        key = canonical(identity)
        remaining -= len(key)
        if remaining < 0:
            _limit()
        _require(key not in fields)
        physical = (source.record(unit), unit["packet_offset"], path)
        fields[key] = _Field(
            identity, physical, dict(reference=checked(ref), type=kind, value=value), gap
        )

    for bundle in result["bundles"]:
        refs = {r["sha256"]: r for r in bundle["references"]}
        witnesses = defaultdict(list)
        for f in bundle["fields"]:
            witnesses[f["role"]].extend(refs[w] for w in f["witnesses"])
        if not witnesses:
            continue
        # Request first, even when the response's record sorts earlier.
        side = next(role for role in ("request", "response", "unknown") if role in witnesses)
        units = {role: _first(spans) for role, spans in witnesses.items()}
        gaps = {role: other.covering(spans, source) for role, spans in witnesses.items()}
        seen = Counter()

        for f, label, kind, value in _values(bundle, refs):
            role = f["role"]
            base = f"{bundle['protocol']}.{role}.{label}"
            path = f"{base}[{seen[base]}]"
            seen[base] += 1
            gap = gaps[role]
            if kind == "interpretation":
                words = [source.word(refs, field) for field in f["field_references"]]
                if any(w in source.unmapped for w in words):
                    continue
                for word in words:
                    if word in other.unmapped:
                        region = other.unmapped[word]
                        gap = (
                            dict(reference=region["reference"], type="undecoded", value=None),
                            region["reason"],
                        )
                        break
            add(units[side], side, units[role], path, f["reference"], kind, value, gap)

    for row in result.get("registry", ()):
        span = dict(row["span"], packet_offset=row["offset"])
        add(
            span,
            "unknown",
            span,
            f"{row['protocol']}.message.{row['name']}",
            span["sha256"],
            "framing",
            row["value"],
            (None, None),
        )
    return fields


def _join(old, new):
    """Match exact identities first. A repaired chain can re-key the same unit."""
    for key in sorted(old.keys() & new.keys()):
        yield old.pop(key), new.pop(key)
    left = Counter(item.physical for item in old.values())
    right = defaultdict(list)
    for key, item in new.items():
        right[item.physical].append(key)
    for item in old.values():
        candidates = right[item.physical]
        if left[item.physical] == len(candidates) == 1:
            yield item, new.pop(candidates[0])
        else:
            yield item, None
    for item in new.values():
        yield None, item


def _row(left, right, changes):
    reason = None
    if left and right:
        old, new = left.evidence, right.evidence
        same = old["type"] == new["type"] and canonical(old["value"]) == canonical(new["value"])
        outcome = "unchanged" if same else "changed"
    elif left:
        old = left.evidence
        new, reason = left.gap
        outcome = "no_longer_decoded" if new else "removed"
    else:
        new = right.evidence
        old, reason = right.gap
        outcome = "newly_decoded" if old else "added"
    identity = (left or right).identity
    return dict(
        identity=identity, outcome=outcome, old=old, new=new, reason=reason, changed_inputs=changes
    )


def _filled(old, new):
    """Whether a file that was missing is there now."""
    missing, found = ({r["member"] for r in x[k]} for x, k in ((old, "gaps"), (new, "receipts")))
    return bool(missing & found)


def compare(old, new):
    """Each verified side has key, snapshot, key inputs, export and transaction bundles."""

    def describe(result):
        return dict(
            key=checked(result["key"]),
            snapshot=checked(result["snapshot"]),
            session=checked(result["inputs"]["session"]),
        )

    a, b = old["inputs"], new["inputs"]
    changes = sorted(
        k
        for k in a.keys() | b.keys()
        if k not in a or k not in b or canonical(a[k]) != canonical(b[k])
    )
    repair = (
        a.get("header_sha256") is not None
        and "header_sha256" not in changes
        and (_filled(a, b) or _filled(b, a))
    )
    before, after = _Regions(old, repair), _Regions(new, repair)
    left, right = _fields(old, before, after), _fields(new, after, before)
    rows = []
    result = dict(
        schema=SCHEMA, old=describe(old), new=describe(new), rows=rows, changed_inputs=changes
    )
    size = len(canonical(result))
    for first, second in _join(left, right):
        row = _row(first, second, changes)
        size += len(canonical(row)) + bool(rows)
        if len(rows) >= MAX_FIELDS or size > MAX_DOC:
            _limit()
        rows.append(row)
    rows.sort(key=lambda row: canonical(row["identity"]))
    return result
