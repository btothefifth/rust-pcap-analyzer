"""Check a saved session export, then compare packet multisets at stated precision."""

from collections import Counter
from fractions import Fraction
from hashlib import sha256
from io import BytesIO

from tools.evidence.common import digest_hex, load_json, unsigned
from tools.evidence.containers import Reader


def _clock(p):
    if p.ticks is None:
        raise ValueError("missing packet clock")
    rate = 2 ** (p.resolution & 127) if p.resolution & 128 else 10**p.resolution
    return Fraction(p.ticks, rate) + p.offset, Fraction(1, rate)


def _key(p):
    return sha256(p.data).hexdigest(), p.original_length, _clock(p)[0]


def _packets(data):
    rows = []
    for p in Reader(BytesIO(data)).packets():
        if len(rows) == 65536:
            raise ValueError("packet limit")
        rows.append(p)
    return rows


def _verify(read, sample, session):
    identity = session["identity"]
    raw = read(sample["export"])
    metadata = read(sample["manifest"])
    doc = load_json(metadata)
    if not (
        doc["schema"] == "pcap-evidence.session-export-manifest.v1"
        and doc["verification"] == "record_verified"
        and doc["pins"]["capture_point"] == session["capture_point"]
        and doc["sessions"] == [identity]
        and doc["sha256"] == sha256(raw).hexdigest()
        and unsigned(doc["bytes"]) == len(raw)
    ):
        raise ValueError("manifest mismatch")
    pins = {p["member"]: p for p in doc["pins"]["receipts"]}
    packets = _packets(raw)
    required = {}
    previous = (-1, 0)
    for p, ref in zip(packets, doc["packets"], strict=True):
        o = ref["origin"]
        member = o["member"]
        pin = pins[member]
        coord = (member, unsigned(o["frame"]))
        if not (
            coord > previous
            and ref["sessions"] == [identity]
            and pin["source_sha256"] == o["source_sha256"]
            and pin["object"] == o["object"]
            and o["object"]["version"]
            and p.interface == ref["export_interface"]
        ):
            raise ValueError("invalid origin")
        previous = coord
        digest_hex(o["record_sha256"])
        required[coord] = (o, p)
    counts = Counter(n for n, _ in required)
    if not required or counts != Counter(session["members"]):
        raise ValueError("missing or extra session frames")
    for member in sorted({n for n, _ in required}):
        source = read(sample["sources"][str(member)])
        if sha256(source).hexdigest() != pins[member]["source_sha256"]:
            raise ValueError("source digest")
        for r in Reader(BytesIO(source)).records():
            if r.packet is None:
                continue
            entry = required.pop((member, r.packet.frame), None)
            if entry is None:
                continue
            origin, exported = entry
            if not (
                r.offset == unsigned(origin["record_offset"])
                and sha256(r.raw).hexdigest() == origin["record_sha256"]
                and r.packet.section == origin["section"]
                and r.packet.interface == origin["interface"]
                and r.packet.data_offset - r.offset == origin["data_offset"]
                and _key(r.packet) == _key(exported)
            ):
                raise ValueError("record mismatch")
    if required:
        raise ValueError("missing record")
    return packets, sha256(metadata).hexdigest()


def _raw(p):
    return dict(frame=p.frame, ticks=str(p.ticks), resolution=p.resolution, offset_seconds=p.offset)


def compare(read, sample, session):
    try:
        native, manifest = _verify(read, sample, session)
    except (ValueError, KeyError, TypeError, OSError):
        return dict(status="failed_provenance")
    external = _packets(read(sample["pcap"]))
    result = dict(
        manifest_sha256=manifest,
        positions=sample.get("positions"),
        native_packets=len(native),
        arkime_packets=len(external),
    )
    tick = max(_clock(p)[1] for side in (native, external) for p in side)

    def group(rows):
        counts = Counter()
        first = {}
        raw = Counter()
        for p in rows:
            digest, size, stamp = _key(p)
            key = (digest, size, stamp // tick)
            counts[key] += 1
            raw[digest, size, stamp] += 1
            first.setdefault(key, p)
        return counts, first, raw

    a, left, original = group(native)
    b, right, observed = group(external)
    result["precision_seconds"] = str(tick)
    if a != b:
        diffs = []
        for k in list(a) + [k for k in b if k not in a]:
            if a[k] != b[k]:
                diffs.append(
                    dict(
                        packet_sha256=k[0],
                        original_length=k[1],
                        bucket=str(k[2]),
                        native=a[k],
                        arkime=b[k],
                        native_first=_raw(left[k]) if k in left else None,
                        arkime_first=_raw(right[k]) if k in right else None,
                    )
                )
        return dict(result, status="different", differences=diffs)
    if original != observed:

        def raw_packet_timestamps(rows):
            return [
                dict(_raw(p), packet_sha256=_key(p)[0], original_length=p.original_length)
                for p in rows
            ]

        return dict(
            result,
            status="matched_after_normalization",
            native_clock=raw_packet_timestamps(native),
            arkime_clock=raw_packet_timestamps(external),
        )
    return dict(result, status="matched")
