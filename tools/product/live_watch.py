"""Read an existing local recorder's event log. Only a verified end marker binds the view."""

from __future__ import annotations

import os
import stat
import sys
import time
from pathlib import Path
from typing import BinaryIO, Callable

from tools.evidence.common import InvalidEvidence, canonical, signed, small_int, unsigned
from tools.evidence.index import ChainReader
from tools.product.live import _EventReader, _events, _match, verify

_SCHEMA = "pcap-evidence.live-watch.v1"
# Protocol is an open string in the event envelope. Never print arbitrary producer text.
_PROTOCOLS = frozenset(
    """802.11 arp ethernet mpls icmp icmpv6 sctp tcp udp
    dnp3 modbus iec104 dns http1 tls quic dhcp dhcpv6 smb2 ntp
    netflow9 ipfix bgp snmp mqtt ftp tftp pop3 imap telnet sip rtp pptp
    bacnet_ip bacnet_mstp enip_cip goose sampled_values mms s7 hart_ip
    fins_udp fins_tcp ads opcua_tcp melsec_3e c37118 ethercat profinet_rt
    powerlink stp lldp ieee802154 ptp socketcan smtp""".split()
)


class WatchStopped(RuntimeError):
    """Safe, fixed diagnostic text for the CLI."""


def _regular(path: Path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise WatchStopped("expected a regular recording member")
    return info


def _read_fd(path: Path) -> int:
    if os.name != "nt":
        return os.open(
            path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
    # The Windows CRT does not grant delete sharing. An ordinary open can
    # block the recorder from removing its staging link at publication.
    import ctypes
    import msvcrt
    from ctypes import wintypes as w

    api = ctypes.WinDLL("kernel32", use_last_error=True)
    open_file = api.CreateFileW
    open_file.argtypes = (w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE)
    open_file.restype = w.HANDLE
    read_access = 0x80000000
    share_read_write_delete = 7
    open_existing = 3
    open_reparse_point = 0x00200000
    handle = open_file(
        os.fspath(path),
        read_access,
        share_read_write_delete,
        None,
        open_existing,
        open_reparse_point,
        None,
    )
    if handle == w.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
    except BaseException:
        api.CloseHandle(w.HANDLE(handle))
        raise


def _open(directory: Path, check: Callable[[], None]) -> BinaryIO:
    while True:
        check()
        # Look for the marker first so a concurrent publication cannot look incomplete.
        committed = _regular(directory / "receipt.json") is not None
        for name in ("events.ndjson.partial", "events.ndjson"):
            path = directory / name
            info = _regular(path)
            if info is None:
                continue
            try:
                fd = _read_fd(path)
            except FileNotFoundError:
                continue  # Published between lstat and open.
            file = os.fdopen(fd, "rb")
            if not os.path.samestat(info, os.fstat(fd)):
                file.close()
                raise WatchStopped("event file replaced")
            return file
        if committed:
            raise WatchStopped("missing committed events")
        time.sleep(0.05)


class _FollowingReader(_EventReader):
    """Give ChainReader a finite stream. A temporary EOF is not an event boundary."""

    def __init__(self, file: BinaryIO, directory: Path, limit: int, check: Callable[[], None]):
        super().__init__(file)
        self.directory, self.limit, self.check = directory, limit, check

    def readline(self, size: int) -> bytes:
        row = bytearray()
        while len(row) < size:
            self.check()
            piece = super().readline(min(size - len(row), self.limit - self.tell(), 65536))
            if piece:
                row.extend(piece)
                if piece.endswith(b"\n"):
                    break
                continue
            # Publication can race the empty read. Drain the pinned inode to its final size.
            marker = _regular(self.directory / "receipt.json")
            info = os.fstat(self.file.fileno())
            if info.st_size > self.limit:
                raise WatchStopped("event byte limit exceeded")
            if info.st_nlink == 0 or info.st_size < self.tell():
                raise WatchStopped("event file removed or truncated")
            if info.st_size > self.tell():
                continue
            if marker is not None:
                final = _regular(self.directory / "events.ndjson")
                if final is None or not os.path.samestat(info, final):
                    raise WatchStopped("event file replaced")
                # Staged removes the receipt alias last. Unlinking any earlier alias
                # changes the corresponding member's ctime during stable verification.
                alias = _regular(self.directory / "receipt.json.partial")
                if alias is None or not os.path.samestat(marker, alias):
                    break
            time.sleep(0.05)
        return bytes(row)


def _summary(event: dict) -> dict:
    if event["schema"] != "pcap-evidence.event.v2":
        raise InvalidEvidence("unsupported live event")
    protocol, session, direction = event["protocol"], event["session"], event["direction"]
    packets = event["evidence"]["packets"]
    if not isinstance(packets, list):
        raise InvalidEvidence("invalid packet references")
    timestamp = None
    if event["kind"] == "packet.observed":
        timestamp = event["data"]["timestamp"]["unix_ns"]
    return dict(
        kind="watch.event",
        provisional=True,
        sequence=event["sequence"],
        event_kind=event["kind"],
        status=event["status"],
        protocol=protocol if protocol in _PROTOCOLS else None,
        session=None if session is None else str(unsigned(session)),
        direction=None if direction is None else small_int(direction, 255),
        first_frame=str(unsigned(packets[0]["frame"])) if packets else None,
        packet_references=str(len(packets)),
        timestamp_ns=None if timestamp is None else str(signed(timestamp)),
    )


def watch(
    directory: Path,
    output: BinaryIO,
    *,
    max_source_bytes: int,
    max_output_bytes: int,
    max_packets: int,
    max_view_bytes: int,
    timeout_seconds: int,
    check_cancel: Callable[[], None] | None = None,
) -> None:
    """Follow one local recording. Use a private directory and a responsive output sink."""
    limits = (max_source_bytes, max_output_bytes, max_packets, max_view_bytes, timeout_seconds)
    if not all(type(value) is int and value > 0 for value in limits) or timeout_seconds > 86400:
        raise WatchStopped("invalid limits")
    deadline = time.monotonic() + timeout_seconds

    def check():
        if check_cancel is not None:
            check_cancel()
        if time.monotonic() >= deadline:
            raise WatchStopped("watch deadline exceeded")

    def emit(**fields):
        nonlocal max_view_bytes
        check()
        line = canonical(dict(schema=_SCHEMA, **fields)) + b"\n"
        if len(line) > max_view_bytes:
            raise WatchStopped("view byte limit exceeded")
        if output.write(line) != len(line):
            raise WatchStopped("incomplete output")
        output.flush()
        max_view_bytes -= len(line)

    with _open(directory, check) as file:
        stream = _FollowingReader(file, directory, max_output_bytes, check)
        chain = ChainReader(stream)
        packets = 0
        for event in _events(chain, max_output_bytes, check):
            data = event["data"]
            if event["kind"] == "packet.observed":
                packets += 1
                if packets > max_packets:
                    raise WatchStopped("packet limit exceeded")
                # Packet data in PCAPNG is padded to a 32-bit boundary and
                # followed by at least the block length trailer.
                length = small_int(data["captured_length"])
                end = unsigned(data["data_offset"]) + ((length + 3) & ~3) + 4
            elif event["kind"] == "capture.metadata":
                end = unsigned(data["record_offset"]) + unsigned(data["record_length"])
            elif event["kind"] == "capture.complete":
                end = unsigned(data["source_bytes"])
            else:
                end = 0
            if end > max_source_bytes:
                raise WatchStopped("source byte limit exceeded")
            emit(**_summary(event), event_sha256=chain.previous.hex())

        # ChainReader requires a complete terminal and no trailing bytes. Only verify()
        # reconciles the receipt, original source and exact bytes of this observed chain.
        receipt = verify(
            directory,
            max_source_bytes=max_source_bytes,
            max_output_bytes=max_output_bytes,
            max_packets=max_packets,
            check_cancel=check,
            expected_events_sha256=stream.sha256.hexdigest(),
        )
        _match(
            "watched events",
            receipt,
            packets=str(packets),
            events=str(chain.count),
            events_bytes=str(stream.tell()),
            last_event_sha256=chain.previous.hex(),
        )
        emit(
            kind="watch.verified",
            provisional=False,
            local_bytes_verified=True,
            statistics=receipt["statistics"],
            source_sha256=receipt["source_sha256"],
            source_bytes=receipt["source_bytes"],
            packets=receipt["packets"],
            events=receipt["events"],
            events_bytes=receipt["events_bytes"],
            last_event_sha256=receipt["last_event_sha256"],
            events_sha256=stream.sha256.hexdigest(),
        )


def watch_cli(args) -> int:
    try:
        # A buffered stdout can retry a torn line at interpreter shutdown,
        # overriding the CLI's I/O failure status when the consumer has left.
        stream = sys.stdout.buffer
        watch(
            args.directory,
            getattr(stream, "raw", stream),
            max_source_bytes=args.max_source_bytes,
            max_output_bytes=args.max_output_bytes,
            max_packets=args.max_packets,
            max_view_bytes=args.max_view_bytes,
            timeout_seconds=args.timeout_seconds,
        )
    except KeyboardInterrupt:
        return 130
    except WatchStopped as error:
        print(f"live watch stopped: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError, KeyError, TypeError):
        # Never echo JSON values, file paths, filter text or producer diagnostics.
        print("live watch failed: invalid recording or I/O failure", file=sys.stderr)
        return 1
    return 0
