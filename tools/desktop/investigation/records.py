"""Bind original records to the receipt, sealed range index and export coordinates."""

import hashlib
import io
import struct
from collections import defaultdict
from contextlib import contextmanager
from functools import cached_property
from mmap import ACCESS_READ, mmap

from tools.evidence.common import unsigned
from tools.evidence.containers import SHB, Reader

from .common import HEX, MAX_BYTES, MAX_MEMBERS, MAX_SOURCE, Problem

# crates/index/src/range.rs, range-index.v1. The seal covers everything before it.
_PACKET = struct.Struct("<QQIIII32s")
_META = struct.Struct("<BQI32sII18x")
_INDEX = "range-index.bin"
_MAX_ROWS = 16384  # Matches drilldown.LIMITS
_VERIFIED = "record_verified"
_ABSENT = "not_checkable_in_package"


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _require(ok):
    if not ok:
        raise ValueError("inconsistent evidence")


@contextmanager
def _checking(path, layer="records"):
    try:
        yield
    except Problem:
        raise
    except (ValueError, IndexError, TypeError, KeyError, AttributeError, struct.error) as exc:
        raise Problem("invalid_" + layer, path, "check_package", layer=layer) from exc


def _path(key):
    return f"records/{key[0]}/{key[1]}"


def _plan(manifest, coordinates):
    with _checking("manifest.json"):
        pins = manifest["pins"]["receipts"]
        packets = manifest["packets"]
        _require(0 < len(pins) <= MAX_MEMBERS and 0 < len(packets) <= _MAX_ROWS)
        by_member = {pin["member"]: pin for pin in pins}
        _require(len(by_member) == len(pins))
        requested = None if coordinates is None else set(coordinates)
        groups = defaultdict(dict)
        previous = (-1, 0)
        last_offset = -1
        for number, packet in enumerate(packets, 1):
            origin = packet["origin"]
            n, frame = origin["member"], origin["frame"]
            _require(type(n) is int and 0 <= n <= MAX_MEMBERS)
            ordinal = unsigned(frame)
            _require(ordinal > 0 and (n, ordinal) > previous)
            offset = unsigned(origin["record_offset"])
            _require(offset < MAX_SOURCE and (n != previous[0] or offset > last_offset))
            previous = (n, ordinal)
            last_offset = offset
            pin = by_member[n]
            _require(origin["object"] == pin["object"])
            _require(origin["source_sha256"] == pin["source_sha256"])
            _require(
                HEX.fullmatch(origin["source_sha256"]) and HEX.fullmatch(origin["record_sha256"])
            )
            for field in ("section", "interface", "data_offset"):
                _require(type(origin[field]) is int and 0 <= origin[field] < 2**32)
            if requested is None or (n, frame) in requested:
                groups[n][frame] = (number, packet)
        _require(groups and (requested is None or sum(map(len, groups.values())) == len(requested)))
        return by_member, groups


def _receipt(n, pin, receipt):
    # The caller checks receipt_sha256 against the original file before decoding JSON.
    with _checking(f"receipts/{n}", "source_version_binding"):
        if n:
            _require(receipt["schema"] == "pcap-evidence.chain-receipt.v1")
            context = receipt["context"]
            _require(context["member"] == n and context["object"] == pin["object"])
            _require(context["source_sha256"] == pin["source_sha256"])
            expected = receipt["artifacts"][_INDEX]
        else:
            _require(receipt["schema"] == "pcap-evidence.ingest-receipt.v1")
            _require(receipt["object"] == pin["object"])
            _require(receipt["source"]["sha256"] == pin["source_sha256"])
            (expected,) = [row["sha256"] for row in receipt["outputs"] if row["name"] == _INDEX]
        _require(_pinned_index(pin) == expected)


def _pinned_index(pin):
    (expected,) = [row["sha256"] for row in pin["artifacts"] if row["name"] == _INDEX]
    return expected


class Index:
    """The bytes of a packet index. Its digests are computed once for any number of parts."""

    def __init__(self, raw):
        self.raw = raw

    @cached_property
    def sha256(self):
        return _sha(self.raw)

    @cached_property
    def sealed(self):
        seal = hashlib.sha256(b"pcap-evidence.range-index.v1\0")
        seal.update(memoryview(self.raw)[:-32])
        return seal.digest() == self.raw[-32:]


def index(data, member):
    """The packet index of one run, read once for as long as the caller holds `data`."""
    known = data.setdefault("indexes", {})
    if member not in known:
        with (data["directory"] / data["runs"][str(member)] / _INDEX).open("rb") as stream:
            known[member] = Index(mmap(stream.fileno(), 0, access=ACCESS_READ))
    return known[member]


def listed(path):
    """How many packets of a capture file its index lists, those of other sessions as well."""
    with path.open("rb") as stream:
        stream.seek(-48, 2)
        return struct.unpack("<QQ", stream.read(16))[1]


def _ranges(index, pin, rows):
    """Read only the selected packet entries and their interpreting metadata."""
    raw = index.raw
    _require(raw[:10] == b"PCRIX001\x01\x00")
    _require(index.sha256 == _pinned_index(pin) and index.sealed)
    footer = len(raw) - 48
    trailer, count = struct.unpack_from("<QQ", raw, footer)
    _require(trailer == 10 + count * _PACKET.size and trailer < footer)
    kind, blocks = struct.unpack_from("<BI", raw, trailer)
    meta = trailer + 5
    pos = meta + blocks * _META.size
    _require(kind in (1, 2) and pos <= footer)
    for field in ("store", "key", "version"):
        (length,) = struct.unpack_from("<I", raw, pos)
        pos += 4
        _require(
            pos + length <= footer and raw[pos : pos + length] == pin["object"][field].encode()
        )
        pos += length
    _require(pos + 48 == footer)
    size, source, records = struct.unpack_from("<Q32sQ", raw, pos)
    _require(
        source.hex() == pin["source_sha256"] and size <= MAX_SOURCE and count + blocks == records
    )
    ranges = {}
    end = 0
    for frame, (_, row) in rows.items():
        origin = row["origin"]
        _require(int(frame) <= count)
        entry = _PACKET.unpack_from(raw, 10 + (int(frame) - 1) * _PACKET.size)
        ordinal, offset, length, data, block, flags, sha = entry
        _require(str(ordinal) == frame and str(offset) == origin["record_offset"])
        _require(end <= offset and data == origin["data_offset"] and 0 < data <= length)
        _require(sha.hex() == origin["record_sha256"] and flags == 1 and block < blocks)
        end = offset + length
        _require(end <= size)
        ranges[frame] = (offset, length, sha.hex())
        tag, start, width, _, section, interface = _META.unpack_from(raw, meta + block * _META.size)
        _require(tag == (1 if kind == 1 else 3) and start + width <= offset)
        _require(section == origin["section"] and interface == origin["interface"])

    # Include preceding SHBs and IDBs so the physical section and interface ordinals
    # remain meaningful when the receiver does not have the index.
    prior = 0
    for i in range(blocks):
        tag, start, length, sha, *_ = _META.unpack_from(raw, meta + i * _META.size)
        _require(prior <= start and length > 0 and start + length <= size)
        prior = start + length
        if start < end and tag in (1, 2, 3):
            _require(len(ranges) < 2 * _MAX_ROWS)
            ranges[f"metadata-{start}"] = (start, length, sha.hex())
    return ranges


def collect(data, manifest, coordinates=None):
    pins, groups = _plan(manifest, coordinates)
    root = data["directory"]
    records = {}
    budget = MAX_BYTES
    for n, rows in groups.items():
        with _checking(f"indexes/{n}", "index_binding"):
            ranges = _ranges(index(data, n), pins[n], rows)
        with (root / "sources" / f"{n}.pcap").open("rb") as source:
            for frame, (start, length, sha) in ranges.items():
                with _checking(_path((n, frame))):
                    budget -= length
                    _require(budget >= 0)
                    source.seek(start)
                    raw = source.read(length)
                    _require(len(raw) == length and _sha(raw) == sha)
                    records[n, frame] = raw
    return records


def _packets(n, rows, records, source):
    """Parse a sparse member with the independent container reader."""
    segments = []
    for frame, raw in records.items():
        if frame in rows:
            offset = unsigned(rows[frame][1]["origin"]["record_offset"])
        else:
            _require(frame.startswith("metadata-"))
            offset = unsigned(frame.removeprefix("metadata-"))
        if source is not None:
            with _checking(_path((n, frame))):
                _require(source.startswith(raw, offset))
        if frame not in rows and raw.startswith(SHB):
            # Only the virtual, sparse section is open-ended. The original
            # declared length remains part of its checked metadata hash.
            raw = raw[:16] + b"\xff" * 8 + raw[24:]
        segments.append((offset, frame, raw))
    segments.sort()
    stream = io.BytesIO(b"".join(raw for _, _, raw in segments))
    reader = Reader(stream, packet_limit=MAX_BYTES, interface_limit=_MAX_ROWS)
    next_offset = 0
    snaplens = []
    for (start, frame, raw), record in zip(segments, reader.records(), strict=True):
        with _checking(_path((n, frame))):
            _require(start >= next_offset and record.raw == raw)
            next_offset = start + len(raw)
            _require(next_offset <= MAX_SOURCE)
            if frame not in rows:
                if record.kind == "pcap_header":
                    snaplens.append(struct.unpack_from(record.endian + "I", raw, 16)[0])
                elif record.kind == 0x0A0D0D0A:
                    snaplens.clear()
                else:
                    _require(record.kind == 1)
                    snaplens.append(struct.unpack_from(record.endian + "I", raw, 12)[0])
                continue
            p = record.packet
            _, row = rows[frame]
            origin = row["origin"]
            _require(p is not None and p.ticks is not None)
            _require(p.data_offset - p.record_offset == origin["data_offset"])
            _require((p.section, p.interface) == (origin["section"], origin["interface"]))
            yield row, p, snaplens[p.interface]


def _block(kind, body):
    length = 12 + len(body)
    return struct.pack("<II", kind, length) + body + struct.pack("<I", length)


def _project(packets):
    # Match the session exporter's little-endian PCAPNG writer, including the original raw clocks,
    # snaplen, original length and per-member first-use interface numbering.
    yield _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    interfaces = {}
    for row, p, snaplen in packets:
        key = (row["origin"]["member"], p.section, p.interface)
        if key not in interfaces:
            interfaces[key] = len(interfaces)
            body = struct.pack(
                "<HHIHHB3xHHq4x", p.link, 0, snaplen, 9, 1, p.resolution, 14, 8, p.offset
            )
            yield _block(1, body)
        iface = interfaces[key]
        _require(type(row["export_interface"]) is int and row["export_interface"] == iface)
        body = struct.pack(
            "<IIIII", iface, p.ticks >> 32, p.ticks & 0xFFFFFFFF, len(p.data), p.original_length
        )
        yield _block(6, body + p.data + bytes(-len(p.data) % 4))


def _resolved(source, rows):
    try:
        reader = Reader(io.BytesIO(source), packet_limit=MAX_BYTES, interface_limit=_MAX_ROWS)
        found = {}
        for record in reader.records():
            if record.packet is None:
                continue
            frame = str(record.packet.frame)
            if frame in rows:
                origin = rows[frame][1]["origin"]
                p = record.packet
                if (
                    str(record.offset) == origin["record_offset"]
                    and p.data_offset - record.offset == origin["data_offset"]
                    and (p.section, p.interface) == (origin["section"], origin["interface"])
                ):
                    found[frame] = record.raw
        return found
    except (ValueError, struct.error):
        return {}


def verify(manifest, records, indexes, receipts, sources, *, mode, session=None):
    """Verify independently of any executable, search service or receiver workspace."""
    references = mode == "references_only"
    selected = mode == "selected_records"
    with _checking("manifest.json"):
        _require(mode in ("self_contained", "selected_records", "references_only"))
        _require(session is None or (not references and not selected and len(session) <= MAX_BYTES))
        _require(sum(map(len, records.values())) <= MAX_BYTES)
        _require(sum(map(len, sources.values())) <= MAX_BYTES)
        provided = defaultdict(dict)
        for (n, frame), raw in records.items():
            provided[n][frame] = raw
        requested = (
            [key for key in records if not key[1].startswith("metadata-")] if selected else None
        )
        pins, groups = _plan(manifest, requested)
        committed = {n for n, pin in pins.items() if pin["source_sha256"] is not None}
        _require(provided.keys() <= groups.keys() <= committed)
        _require(
            indexes.keys() <= committed
            and sources.keys() <= (pins.keys() if references else committed)
        )
    coordinates = []
    packets = []
    statuses = set()
    for n in sorted(committed):
        rows = groups.get(n, {})
        pin = pins[n]
        _receipt(n, pin, receipts.get(n))
        indexed = n in indexes
        binding = "verified" if indexed else _ABSENT
        member = provided[n]
        source = sources.get(n)
        if source is not None and not references:
            with _checking(f"sources/{n}", "full_source_audit"):
                _require(_sha(source) == pin["source_sha256"])
        if indexed:
            with _checking(f"indexes/{n}", "index_binding"):
                found = indexes[n]
                found = found if isinstance(found, Index) else Index(found)
                spans = _ranges(found, pin, rows)
            if not references:
                for frame, (_, length, sha) in spans.items():
                    with _checking(_path((n, frame))):
                        raw = member[frame]
                        _require(len(raw) == length and _sha(raw) == sha)
                with _checking(f"records/{n}"):
                    _require(spans.keys() == member.keys())

        if not rows:
            continue
        resolved = _resolved(source, rows) if references and source is not None else None
        for frame, (number, row) in rows.items():
            origin = row["origin"]
            raw = member.get(frame) if resolved is None else resolved.get(frame)
            if references and raw is None and source is None:
                status = "unavailable"
            elif raw is None or _sha(raw) != origin["record_sha256"]:
                if not references:
                    raise Problem(
                        "invalid_records", _path((n, frame)), "check_package", layer="records"
                    )
                status = "invalid"
            else:
                status = _VERIFIED
            statuses.add(status)
            coordinates.append(
                dict(origin=origin, export_frame=str(number), status=status, index_binding=binding)
            )
        if not references:
            with _checking(f"records/{n}"):
                packets.extend(_packets(n, rows, member, source))

    if session is not None:
        with _checking("session.pcapng"):
            _require(_sha(session) == manifest["sha256"] and str(len(session)) == manifest["bytes"])
            offset = 0
            for block in _project(packets):
                _require(session.startswith(block, offset))
                offset += len(block)
            _require(offset == len(session))
    audited = not references and committed <= sources.keys()
    return dict(
        records="invalid"
        if "invalid" in statuses
        else "unavailable"
        if "unavailable" in statuses
        else _VERIFIED,
        index_binding="verified" if groups.keys() <= indexes.keys() else _ABSENT,
        source_version_binding="as_declared_in_receipt",
        full_source_audit="audited" if audited else "not_performed",
        coordinates=coordinates,
    )
