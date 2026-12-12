"""Watch or verify an existing local recording without running a provider."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import struct
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, Callable, Iterator

from tools.evidence.common import InvalidEvidence, load_json, unsigned
from tools.evidence.containers import SHB, Interface, Packet, Reader, Record, unix_ns
from tools.evidence.index import ChainReader
from tools.schemas import Validator, equal

_MAX_BYTES = 1 << 30
_MAX_PACKETS = 100_000
_RECEIPT_BYTES = 32 << 10
_SCHEMA = Path(__file__).resolve().parents[2] / "docs/schemas/live.v1.schema.json"
_COUNTERS = ("isb_ifrecv", "isb_ifdrop", "isb_filteraccept", "isb_osdrop", "isb_usrdeliv")
_SECTION = int.from_bytes(SHB, "big")
_METADATA = {_SECTION: "section", 1: "interface", 5: "statistics"}


@contextmanager
def _member(path: Path, size: int | None = None) -> Iterator[BinaryIO]:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise InvalidEvidence(f"{path.name} must be a regular file")
    if size is None:
        if info.st_size > _RECEIPT_BYTES:
            raise InvalidEvidence("receipt.json exceeds 32 KiB")
    elif info.st_size != size:
        raise InvalidEvidence(f"{path.name} length disagrees with receipt")
    with path.open("rb") as stream:
        yield stream
        after = path.lstat()
        if (
            stream.tell() != info.st_size
            or after.st_size != info.st_size
            or after.st_dev != info.st_dev
            or after.st_ino != info.st_ino
            or after.st_mtime_ns != info.st_mtime_ns
            or after.st_ctime_ns != info.st_ctime_ns
        ):
            raise InvalidEvidence(f"{path.name} changed during verification")


def _receipt(directory: Path, max_source: int, max_output: int, max_packets: int) -> dict:
    with _member(directory / "receipt.json") as stream:
        receipt = load_json(stream.read(_RECEIPT_BYTES + 1).decode("utf-8"))
    errors = Validator(load_json(_SCHEMA.read_bytes())).errors(receipt)
    if errors:
        raise InvalidEvidence(errors[0])

    interface, capture_filter = receipt["interface"], receipt["filter"]
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,254}", interface) or (
        interface.isdecimal() and not 0 < int(interface) < 1 << 32
    ):
        raise InvalidEvidence("invalid local interface selector")
    controls = r"[\x00-\x1f\x7f-\x9f]"
    if capture_filter is not None and (
        not capture_filter.strip()
        or len(capture_filter.encode()) > 4096
        or re.search(controls, capture_filter)
    ):
        raise InvalidEvidence("invalid live filter")
    if re.search(controls, receipt["run_id"]) or len(receipt["run_id"].encode()) > 128:
        raise InvalidEvidence("invalid live run ID")
    if not (
        1 <= unsigned(receipt["duration_limit_seconds"]) <= 86400
        and 1 <= receipt["requested_snaplen"] <= 262144
        and 1 <= receipt["requested_buffer_mib"] <= 128
    ):
        raise InvalidEvidence("invalid live acquisition limits")

    for key, producer, maximum, local in (
        ("source_bytes", "source_byte_limit", (1 << 61) - 1, max_source),
        ("events_bytes", "event_byte_limit", (1 << 64) - 1, max_output),
        ("packets", "packet_limit", (1 << 31) - 1, max_packets),
    ):
        count, limit = unsigned(receipt[key]), unsigned(receipt[producer])
        if not 1 <= limit <= maximum or count > limit:
            raise InvalidEvidence(f"inconsistent {producer}")
        if type(local) is not int or local < 1 or count > local:
            raise InvalidEvidence(f"invalid or exceeded verification limit for {key}")
    return receipt


def _match(label: str, data: dict, **expected) -> None:
    if not isinstance(data, dict):
        raise InvalidEvidence(f"invalid {label}")
    for key, value in expected.items():
        if key not in data or not equal(data[key], value):
            raise InvalidEvidence(f"{label} disagrees on {key}")


def _statistics(reader: Reader, record: Record, interface: Interface, detail: dict) -> dict:
    raw = record.raw
    if len(raw) < 24 or raw[8:12] != bytes(4):
        raise InvalidEvidence("invalid statistics block or interface")
    high, low = struct.unpack_from(record.endian + "II", raw, 12)
    ticks = (high << 32) | low
    _match(
        "statistics",
        detail,
        interface=0,
        timestamp={
            "unix_ns": unix_ns(ticks, interface.resolution, interface.offset),
            "raw": {
                "ticks": str(ticks),
                "resolution_code": interface.resolution,
                "offset_seconds": str(interface.offset),
            },
        },
    )
    # Each ISB replaces the previous snapshot, including any missing values.
    counters = dict.fromkeys(_COUNTERS)
    for code, value in reader.options(raw, 20, len(raw) - 4, record.endian):
        if 4 <= code <= 8:
            key = _COUNTERS[code - 4]
            if counters[key] is not None or len(value) != 8:
                raise InvalidEvidence(f"duplicate or malformed {key}")
            counters[key] = str(struct.unpack(record.endian + "Q", value)[0])
    return dict(statistics_record_offset=str(record.offset), **counters)


def _packet(packet: Packet, data: dict) -> bool:
    row = packet.row()
    raw = {
        "ticks": row.pop("ticks"),
        "resolution_code": row.pop("resolution"),
        "offset_seconds": row.pop("offset_seconds"),
    }
    timestamp = {
        "unix_ns": row.pop("timestamp_ns"),
        "raw": raw if packet.ticks is not None else None,
    }
    truncated = len(packet.data) < packet.original_length
    _match("packet.observed", data, **row, timestamp=timestamp, snaplen_truncated=truncated)
    return truncated


def _source(reader: Reader, events: Iterator[dict], receipt: dict) -> int:
    """Compare record-bearing events in wire order, releasing each record immediately."""
    digest = hashlib.sha256()
    stats = dict(statistics_record_offset=None, **dict.fromkeys(_COUNTERS))
    records = packets = truncated = 0
    interface = None
    packet_count = unsigned(receipt["packets"])
    source_bytes = unsigned(receipt["source_bytes"])
    for record in reader.records():
        if reader.position > source_bytes:
            raise InvalidEvidence("capture.pcapng exceeds receipt length")
        records += 1
        digest.update(record.raw)
        event = next(events, None)
        if event is None:
            raise InvalidEvidence("missing event for capture record")
        _match("record event", event, status="observed")
        data = event["data"]
        if record.packet is not None:
            packets += 1
            if packets > packet_count or event["kind"] != "packet.observed":
                raise InvalidEvidence("packet count or event order disagrees with source")
            _match(
                "packet evidence",
                event.get("evidence"),
                packets=[{"frame": str(record.packet.frame), "record_offset": str(record.offset)}],
                byte_length="0",
                spans=[],
                reconstructed_sha256=None,
            )
            truncated += _packet(record.packet, data)
            continue
        detail = data.get("detail")
        if record.interface is not None:
            interface = record.interface
            stats.update(link_type=interface.link, snaplen=interface.snaplen)
            _match(
                "interface",
                detail,
                id=0,
                section=0,
                link_type=interface.link,
                snaplen=interface.snaplen,
                clock={
                    "resolution_code": interface.resolution,
                    "offset_seconds": str(interface.offset),
                },
            )
        elif record.kind == 5 and interface is not None:
            stats.update(_statistics(reader, record, interface, detail))
        elif record.offset == 0 and record.kind == _SECTION:
            length = struct.unpack_from(record.endian + "q", record.raw, 16)[0]
            _match("section", detail, id=0, declared_length=None if length == -1 else str(length))
        else:
            raise InvalidEvidence("expected one PCAPNG section, one interface and statistics")
        _match("metadata event", event, kind="capture.metadata")
        _match(
            "capture.metadata",
            data,
            kind=_METADATA[record.kind],
            record_offset=str(record.offset),
            record_length=str(len(record.raw)),
            record_sha256=hashlib.sha256(record.raw).hexdigest(),
            secrets_redacted=False,
        )
    if next(events, None) is not None:
        raise InvalidEvidence("extra capture record event")
    if "link_type" not in stats:
        raise InvalidEvidence("missing PCAPNG interface")
    _match("statistics", receipt["statistics"], **stats, truncated_packets=str(truncated))
    _match(
        "capture.pcapng",
        receipt,
        source_sha256=digest.hexdigest(),
        source_bytes=str(reader.position),
        packets=str(packets),
    )
    return records


def _events(
    chain: ChainReader, size: int, check_cancel: Callable[[], None] | None
) -> Iterator[dict]:
    rows = iter(chain)
    envelope = load_json(_SCHEMA.with_name("event.v2.schema.json").read_bytes())
    required = set(envelope["required"])
    statuses = set(envelope["$defs"]["status"]["enum"])
    kinds = set(envelope["properties"]["kind"]["enum"])
    while True:
        if check_cancel is not None:
            check_cancel()
        line = chain.count + 1
        try:
            item = next(rows, None)
        except (KeyError, TypeError, ValueError, RecursionError) as error:
            raise InvalidEvidence(f"events.ndjson line {line}: {error}") from error
        if item is None:
            return
        _, event = item
        if chain.file.tell() > size:
            raise InvalidEvidence("events.ndjson exceeds receipt length")
        if not (
            required <= event.keys()
            and isinstance(event["kind"], str)
            and event["kind"] in kinds
            and isinstance(event["status"], str)
            and event["status"] in statuses
            and isinstance(event["data"], dict)
            and isinstance(event["evidence"], dict)
        ):
            raise InvalidEvidence(f"events.ndjson line {line}: invalid event envelope")
        _match("event", event, source_binding="requires_capture_complete")
        yield event


class _EventReader:
    """Hash the exact lines consumed by ChainReader in this pass."""

    def __init__(self, file: BinaryIO):
        self.file = file
        self.sha256 = hashlib.sha256()
        self.position = 0

    def tell(self) -> int:
        return self.position

    def readline(self, size: int) -> bytes:
        piece = self.file.readline(size)
        self.sha256.update(piece)
        self.position += len(piece)
        return piece


def _streams(
    source: BinaryIO,
    events: BinaryIO,
    receipt: dict,
    check_cancel,
    expected_events_sha256: str | None,
) -> None:
    hashed = _EventReader(events) if expected_events_sha256 is not None else None
    chain = ChainReader(hashed or events)
    rows = _events(chain, unsigned(receipt["events_bytes"]), check_cancel)
    start = next(rows)
    _match(
        "capture.start",
        start,
        schema="pcap-evidence.event.v2",
        run_id=receipt["run_id"],
        status="observed",
    )
    data = start["data"]
    _match(
        "capture.start",
        data,
        product_profile=receipt["profile"],
        source_sha256=None,
        provenance_binding="run_id_until_successful_EOF",
        reconstruction_scope="bounded_active_windows_not_full_history",
    )
    for field, producer in (
        ("implementation", "pcap-evidence-stream/"),
        ("product_implementation", "pcap-evidence-product/"),
    ):
        value = data.get(field)
        if not isinstance(value, str) or not value.startswith(producer) or value == producer:
            raise InvalidEvidence(f"invalid capture.start {field}")
    config = data.get("config")
    _match(
        "capture.start config",
        config,
        max_source_bytes=receipt["source_byte_limit"],
        max_event_bytes=str(chain.max_line),
    )
    if config.get("parse_mode") not in ("strict", "evidence"):
        raise InvalidEvidence("invalid parse mode")
    reader = Reader(
        source,
        interface_limit=1,
        allow_option_tail=True,
        evidence=config["parse_mode"] == "evidence",
    )
    record_events = (e for e in rows if e["kind"] in ("packet.observed", "capture.metadata"))
    records = _source(reader, record_events, receipt)
    _match("capture.complete", chain.complete, status="observed")
    _match(
        "capture.complete",
        chain.complete["data"],
        source_sha256=receipt["source_sha256"],
        source_bytes=receipt["source_bytes"],
        packets=receipt["packets"],
        records=str(records),
        complete_container_read=True,
        complete_protocol_history=False,
        product_supplementary_events=True,
    )
    _match(
        "events.ndjson",
        receipt,
        events=str(chain.count),
        events_bytes=str(events.tell()),
        last_event_sha256=chain.previous.hex(),
    )
    if hashed is not None and hashed.sha256.hexdigest() != expected_events_sha256:
        raise InvalidEvidence("watched event bytes disagree with committed events")


def verify(
    directory: Path,
    *,
    max_source_bytes: int = _MAX_BYTES,
    max_output_bytes: int = _MAX_BYTES,
    max_packets: int = _MAX_PACKETS,
    check_cancel: Callable[[], None] | None = None,
    expected_events_sha256: str | None = None,
) -> dict:
    """Return the checked receipt or raise InvalidEvidence. Requires stable local files.

    This checks recorded bytes and links. Authenticity, capture completeness and
    the interpretation of traffic require separate evidence.
    """
    if check_cancel is not None:
        check_cancel()
    try:
        receipt = _receipt(directory, max_source_bytes, max_output_bytes, max_packets)
    except (OSError, ValueError, RecursionError) as error:
        raise InvalidEvidence(f"receipt.json: {error}") from error
    try:
        with (
            _member(directory / "capture.pcapng", unsigned(receipt["source_bytes"])) as source,
            _member(directory / "events.ndjson", unsigned(receipt["events_bytes"])) as events,
        ):
            _streams(source, events, receipt, check_cancel, expected_events_sha256)
        return receipt
    except OSError as error:
        raise InvalidEvidence(f"invalid live recording: {error}") from error


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["verify", "watch"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--max-source-bytes", type=int, default=_MAX_BYTES)
    parser.add_argument("--max-output-bytes", type=int, default=_MAX_BYTES)
    parser.add_argument("--max-packets", type=int, default=_MAX_PACKETS)
    parser.add_argument("--timeout-seconds", type=int, help="watch deadline, 1..86400 (default 60)")
    parser.add_argument("--max-view-bytes", type=int, help="watch stdout cap (default 64 MiB)")
    args = parser.parse_args(argv)
    if args.command == "watch":
        from tools.product.live_watch import watch_cli

        if args.timeout_seconds is None:
            args.timeout_seconds = 60
        if args.max_view_bytes is None:
            args.max_view_bytes = 64 << 20
        return watch_cli(args)
    if args.timeout_seconds is not None or args.max_view_bytes is not None:
        parser.error("--timeout-seconds and --max-view-bytes require watch")
    try:
        receipt = verify(
            args.directory,
            max_source_bytes=args.max_source_bytes,
            max_output_bytes=args.max_output_bytes,
            max_packets=args.max_packets,
        )
    except InvalidEvidence as error:
        print(f"live verification failed: {str(error)[:512]!r}", file=sys.stderr)
        return 1
    keys = (
        "source_sha256",
        "source_bytes",
        "packets",
        "events",
        "events_bytes",
        "last_event_sha256",
    )
    print(json.dumps({"local_bytes_verified": True, **{key: receipt[key] for key in keys}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
