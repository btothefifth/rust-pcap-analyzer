"""Byte builders and the write-or-check step shared by every fixture generator.

Standard library only. Nothing here reads the Rust sources or their output, so fixtures
built with it stay independent of the code they test. The generators differ only in the
addresses, ports, clocks and payloads they choose; the wire layouts live here once.

A generator builds a mapping of relative path to bytes and hands it to `store`:

    return store(DIRECTORY, files, Mode.CHECK if arguments.check else Mode.WRITE)

`Mode.CHECK` compares with the checked-in bytes and never writes.
"""

from __future__ import annotations

import argparse
import enum
import struct
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Destination then source address, both locally administered.
ETHERNET_ADDRESSES = bytes.fromhex("020000000002020000000001")
ETHERTYPE_IPV4 = 0x0800
PROTOCOL_TCP = 6
PROTOCOL_UDP = 17

# A clock gives the (seconds, fraction) stamp of the packet at an index.
Clock = Callable[[int], tuple[int, int]]


def internet_checksum(data: bytes) -> int:
    """RFC 1071 ones'-complement sum of big-endian 16-bit words, odd lengths zero-padded."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def crc(data: bytes, width: int, polynomial: int, initial: int, reflected: bool, xor: int) -> int:
    """Bitwise CRC. For a reflected CRC `polynomial` is given already bit-reversed."""
    value = initial
    mask = (1 << width) - 1
    top = 1 << (width - 1)
    for byte in data:
        value ^= byte if reflected else byte << (width - 8)
        for _ in range(8):
            if reflected:
                value = (value >> 1) ^ polynomial if value & 1 else value >> 1
            else:
                value = (value << 1) ^ polynomial if value & top else value << 1
            value &= mask
    return value ^ xor


def dnp3_crc(data: bytes) -> int:
    """CRC-16/DNP (polynomial 0x3D65, reflected). The check value of b"123456789" is 0xEA82."""
    return crc(data, 16, 0xA6BC, 0, True, 0xFFFF)


def dnp3_frame(user: bytes, source: int, destination: int, control: int) -> bytes:
    """One DNP3 link frame: a CRC-protected header, then user data in 16-octet blocks."""
    if len(user) > 250:
        raise ValueError("DNP3 user data exceeds one link frame")
    header = bytes([0x05, 0x64, len(user) + 5, control]) + struct.pack("<HH", destination, source)
    frame = header + struct.pack("<H", dnp3_crc(header))
    for start in range(0, len(user), 16):
        block = user[start : start + 16]
        frame += block + struct.pack("<H", dnp3_crc(block))
    return frame


def modbus_adu(pdu: bytes, transaction: int = 42, unit: int = 1) -> bytes:
    """A Modbus/TCP application data unit: the MBAP header followed by the PDU."""
    return struct.pack("!HHHB", transaction, 0, len(pdu) + 1, unit) + pdu


def bgp_message(kind: int, body: bytes) -> bytes:
    """A BGP message: the all-ones marker, the length and the type, then `body`."""
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def ethernet(payload: bytes, ether_type: int = ETHERTYPE_IPV4) -> bytes:
    return ETHERNET_ADDRESSES + struct.pack("!H", ether_type) + payload


def ipv4(
    payload: bytes,
    protocol: int,
    source: bytes,
    destination: bytes,
    *,
    identification: int = 1,
    fragment: int = 0,
) -> bytes:
    """A 20-octet IPv4 header plus payload. `fragment` is the raw flags and offset word."""
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        identification,
        fragment,
        64,
        protocol,
        0,
        source,
        destination,
    )
    return header[:10] + struct.pack("!H", internet_checksum(header)) + header[12:] + payload


def pseudo_header(source: bytes, destination: bytes, protocol: int, length: int) -> bytes:
    """The IPv4 or IPv6 pseudo-header for a transport checksum, chosen by address size."""
    if len(source) == 16:
        return source + destination + struct.pack("!I", length) + bytes([0, 0, 0, protocol])
    return source + destination + struct.pack("!BBH", 0, protocol, length)


def tcp(
    payload: bytes,
    source: bytes,
    destination: bytes,
    source_port: int,
    destination_port: int,
    sequence: int,
    acknowledgement: int,
    flags: int,
    *,
    window: int,
) -> bytes:
    """A TCP segment with a 20-octet header and a correct checksum."""
    header = struct.pack(
        "!HHIIBBHHH",
        source_port,
        destination_port,
        sequence & 0xFFFFFFFF,
        acknowledgement & 0xFFFFFFFF,
        0x50,
        flags,
        window,
        0,
        0,
    )
    pseudo = pseudo_header(source, destination, PROTOCOL_TCP, len(header) + len(payload))
    check = internet_checksum(pseudo + header + payload)
    return header[:16] + struct.pack("!H", check) + header[18:] + payload


def udp(
    payload: bytes, source: bytes, destination: bytes, source_port: int, destination_port: int
) -> bytes:
    """A UDP datagram. A computed checksum of zero is sent as 0xFFFF (RFC 768)."""
    header = struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0)
    pseudo = pseudo_header(source, destination, PROTOCOL_UDP, len(header) + len(payload))
    check = internet_checksum(pseudo + header + payload) or 0xFFFF
    return header[:6] + struct.pack("!H", check) + payload


def pcap(
    packets: Iterable[bytes],
    clock: Clock,
    *,
    endian: str = "<",
    nanos: bool = False,
    link: int = 1,
) -> bytes:
    """A classic pcap file. Every packet is stored whole (captured length = original)."""
    magic = 0xA1B23C4D if nanos else 0xA1B2C3D4
    out = bytearray(struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, link))
    for index, packet in enumerate(packets):
        seconds, fraction = clock(index)
        out += struct.pack(endian + "IIII", seconds, fraction, len(packet), len(packet))
        out += packet
    return bytes(out)


def pad32(data: bytes) -> bytes:
    return data + b"\0" * (-len(data) % 4)


def pcapng_block(kind: int, body: bytes, endian: str = "<") -> bytes:
    body = pad32(body)
    length = 12 + len(body)
    return struct.pack(endian + "II", kind, length) + body + struct.pack(endian + "I", length)


def pcapng_option(code: int, value: bytes, endian: str = "<") -> bytes:
    return struct.pack(endian + "HH", code, len(value)) + pad32(value)


def pcapng_section_header(endian: str = "<", section_length: int = -1) -> bytes:
    body = struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, section_length)
    return pcapng_block(0x0A0D0D0A, body, endian)


class Mode(enum.Enum):
    CHECK = "check"  # compare with what is on disk; never write
    WRITE = "write"  # create or overwrite
    CREATE = "create"  # create; an existing file must already hold the same bytes


class FixtureDrift(ValueError):
    """Generated bytes and the bytes on disk disagree."""


def differences(
    directory: Path, files: Mapping[str, bytes], *, owned: Iterable[str] = ()
) -> list[str]:
    """Describe every way `directory` differs from `files`.

    `owned` lists subdirectories ("." for the directory itself) that hold nothing but
    generated files: any other file found there is reported as stale.
    """
    problems = []
    for name, data in sorted(files.items()):
        path = directory / name
        if not path.is_file():
            problems.append(f"missing: {name}")
        elif path.read_bytes() != data:
            problems.append(f"differs: {name}")
    for sub in owned:
        base = directory / sub
        if not base.is_dir():
            continue
        for path in sorted(base.iterdir()):
            relative = path.relative_to(directory).as_posix()
            if path.is_file() and relative not in files:
                problems.append(f"not generated: {relative}")
    return problems


def write_new_or_same(path: Path, data: bytes) -> None:
    """Create `path`; accept an existing file only if it already holds `data`."""
    for component in (path, *path.parents):
        if component.is_symlink():
            raise FixtureDrift(f"refusing symlink: {component}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.read_bytes() != data:
            raise FixtureDrift(f"refusing different existing content: {path}")
        return
    with path.open("xb") as stream:
        stream.write(data)


def store(
    directory: Path,
    files: Mapping[str, bytes],
    mode: Mode,
    *,
    owned: Iterable[str] = (),
    label: str = "fixtures",
) -> int:
    """Check, write or create `files` under `directory`. Returns a process exit status."""
    if mode is Mode.CHECK:
        problems = differences(directory, files, owned=owned)
        for problem in problems:
            print(f"{label}: {problem}")
        if problems:
            print(f"{label}: {len(problems)} difference(s) from the generator in {directory}")
            return 1
        print(f"{label}: verified {len(files)} files")
        return 0
    for name, data in files.items():
        path = directory / name
        if mode is Mode.CREATE:
            write_new_or_same(path, data)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    print(f"{label}: wrote {len(files)} files")
    return 0


def parser(description: str | None) -> argparse.ArgumentParser:
    """The command line every generator shares: write by default, `--check` to verify."""
    result = argparse.ArgumentParser(
        description=description, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    result.add_argument(
        "--check",
        action="store_true",
        help="compare the generated bytes with the checked-in files; write nothing",
    )
    return result
