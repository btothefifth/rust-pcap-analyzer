"""The qualification profile: what its fields may hold, and what is still open in it.

An owner answers each question with a value or with `not_applicable`. A field that is null or not
there is an open question, and as long as there is one, a receipt is provisional."""

import json
import math

from scripts.recorder_traffic import KINDS

SCHEMA = "pcap-evidence.qualification-profile.v1"
NOT_APPLICABLE = "not_applicable"


def _text(value):
    """Words, or a list of them."""
    items = value if isinstance(value, list) else [value]
    return bool(items) and all(isinstance(item, str) and item.strip() for item in items)


def _count(value):
    return type(value) is int and value > 0


def _amount(value):
    return type(value) in (int, float) and 0 < value < math.inf


def _share(value):
    return type(value) in (int, float) and 0 <= value <= 1e6


def _cost(value):
    return _text(value) or type(value) in (int, float) and 0 <= value < math.inf


def _flag(value):
    return type(value) is bool


def _hold(value):
    return _flag(value) or _text(value)


def _ports(value):
    return (
        isinstance(value, list)
        and 1 <= len(value) <= 16
        and all(type(port) is int and 1 <= port <= 65535 for port in value)
    )


def _object(value):
    return isinstance(value, dict)


def _streams(value):
    return isinstance(value, list) and bool(value)


def _target(value):
    return value == NOT_APPLICABLE or _amount(value)


def _tags(value):
    return isinstance(value, list) and all(type(tag) is int and 0 <= tag < 4096 for tag in value)


OWNER = dict(
    recorder=dict(
        tool_and_version=_text,
        file_format=_text,
        how_a_finished_file_is_shown=_text,
        late_or_missing_files=_text,
    ),
    traffic=dict(
        capture_points=_text,
        interfaces_vlans_and_tunnels=_text,
        protocols_and_ports=_text,
        modbus_ports=_ports,
        dnp3_ports=_ports,
        iec104_ports=_ports,
        simultaneous_feeds=_count,
        average_megabits_per_second=_amount,
        average_packets_per_second=_amount,
        p95_megabits_per_second=_amount,
        p95_packets_per_second=_amount,
        p99_megabits_per_second=_amount,
        p99_packets_per_second=_amount,
        median_file_bytes=_count,
        largest_file_bytes=_count,
        file_seconds=_amount,
    ),
    machine=dict(
        operating_systems=_text,
        processors=_count,
        memory_bytes=_count,
        disk_bytes_and_kind=_text,
        network=_text,
    ),
    retention=dict(captures_days=_amount, index_days=_amount, cases_days=_amount, legal_hold=_hold),
    service=dict(
        seconds_until_searchable=_amount,
        people_at_the_same_time=_count,
        dropped_packets_per_million=_share,
        cut_packets_per_million=_share,
        data_loss_after_a_failure=_text,
        seconds_to_recover=_amount,
        who_may_see_what=_text,
        highest_monthly_cost=_cost,
    ),
    comparison=dict(arkime_queries=_text, zeek_logs_packages_and_detections=_text),
)
TARGETS = dict.fromkeys(
    (
        "session_page_p95_seconds",
        "open_p95_seconds",
        "repeated_search_p95_seconds",
        "until_searchable_p95_files",
    ),
    _target,
)
# What the owner can set is a target of its own, under the name of what is measured.
OWNED = dict(
    seconds_until_searchable="until_searchable_p95_seconds",
    dropped_packets_per_million="dropped_packets_per_million",
    cut_packets_per_million="cut_packets_per_million",
)
CONTRACT = dict(
    schema=lambda value: value == SCHEMA,
    version=_count,
    headroom=_amount,
    owner=_object,
    targets=_object,
    profiles=_object,
)
PROFILE = dict(about=_text, file_seconds=_amount, readers=_count, decode=_flag, traffic=_streams)
FAULTS = ("late_every", "missing_every", "damaged_every")
OPTIONS = dict(vlans=_tags, tunnel=_flag, split_bytes=_count, segment_bytes=_count, kill=_flag)
OPTIONS |= dict.fromkeys(FAULTS, _count)
STREAM = dict(kind=lambda value: value in tuple(KINDS), connections=_count, per_second=_amount)


def _check(found, where, must, may=None):
    """Refuse what is missing, what nobody knows and what cannot be meant."""
    may = may or {}
    known = must | may
    if not isinstance(found, dict) or not must.keys() <= found.keys() <= known.keys():
        names = ", ".join(must) + (f". It may have {', '.join(may)}" if may else "")
        raise ValueError(f"{where} needs exactly {names}")
    for name, value in found.items():
        if not known[name](value):
            raise ValueError(f"{where}.{name} cannot have this value")


def _check_owner(owner):
    """A question that is not there is as open as one without an answer."""
    unknown = owner.keys() - OWNER.keys()
    for part, fields in owner.items():
        if part in OWNER and _object(fields):
            unknown |= {f"{part}.{name}" for name in fields.keys() - OWNER[part].keys()}
        else:
            unknown.add(part)
    if unknown:
        raise ValueError("owner has no field " + ", ".join(sorted(unknown)))
    for part, fields in owner.items():
        for name, value in fields.items():
            if value not in (None, NOT_APPLICABLE) and not OWNER[part][name](value):
                raise ValueError(f"owner.{part}.{name} cannot have this value")


def validate(contract):
    if not _object(contract) or contract.get("schema") != SCHEMA:
        raise ValueError("not a qualification profile")
    _check(contract, "the profile", CONTRACT)
    _check_owner(contract["owner"])
    _check(contract["targets"], "targets", TARGETS)
    for name, profile in contract["profiles"].items():
        _check(profile, f"profiles.{name}", PROFILE, OPTIONS)
        for stream in profile["traffic"]:
            _check(stream, f"profiles.{name}.traffic", STREAM)
    return contract


def load(path):
    return validate(json.loads(path.read_text()))


def answer(contract, part, name):
    """What the owner says, `not_applicable`, or None for an open question."""
    return (contract["owner"].get(part) or {}).get(name)


def number(contract, part, name):
    """The same if it is a value, and None otherwise."""
    value = answer(contract, part, name)
    return None if value == NOT_APPLICABLE else value


def open_questions(contract):
    return [
        f"{part}.{name}"
        for part, names in OWNER.items()
        for name in names
        if answer(contract, part, name) is None
    ]


def agreed(contract):
    """The targets, with what the owner of the network has set."""
    set_ = {target: answer(contract, "service", name) for name, target in OWNED.items()}
    return contract["targets"] | {name: most for name, most in set_.items() if most is not None}
