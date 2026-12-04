#!/usr/bin/env python3
"""Generate deterministic synthetic fuzz seeds; no traffic capture or downloads.

    python3 -m scripts.build_hardening_corpus --output DIRECTORY
    python3 -m scripts.build_hardening_corpus --check

Every input has a construction note and SHA-256. Expected properties are authored
expectations, NOT assertions that the candidate Rust implementation passed them.
Writes are create-only and idempotent: conflicting existing bytes are refused.

The corpus itself is not checked in. `--check` generates it in memory and compares
the SHA-256 of its manifest, which hashes every seed, with MANIFEST_SHA256 below.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import struct
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path

from scripts import fixture_builder as build
from scripts.fixture_builder import modbus_adu as modbus
from scripts.fixture_builder import pcapng_block as block
from scripts.fixture_builder import pcapng_option as option
from scripts.fixture_builder import pcapng_section_header as shb

TARGETS = ("capture", "engine", "capture_parity", "wire", "tcp", "protocols", "provenance", "index")

# SHA-256 of the generated MANIFEST.json. A change to any seed changes it. Update it in
# the same commit as an intended change to the seeds, and say so in the commit message.
MANIFEST_SHA256 = "6a7375a5e108d9d95cf6f6403c5f1cf46dae625e818a8fec3969cefa4311fb49"

SOURCE = bytes([10, 0, 0, 1])
DESTINATION = bytes([10, 0, 0, 2])
SOURCE_V6 = ipaddress.IPv6Address("2001:db8::1").packed
DESTINATION_V6 = ipaddress.IPv6Address("2001:db8::2").packed


@dataclass(frozen=True)
class Seed:
    name: str
    data: bytes
    targets: tuple[str, ...]
    expectation: str
    container_valid: bool | None = None
    packet_count: int | None = None


def dnp_frame(user: bytes, source: int = 1, destination: int = 2) -> bytes:
    return build.dnp3_frame(user, source, destination, 0xC4)


def ipv4(
    payload: bytes, protocol: int, *, identification: int = 1, offset: int = 0, more: bool = False
) -> bytes:
    if offset % 8 or len(payload) + 20 > 65535:
        raise ValueError("invalid IPv4 construction operands")
    fragment = offset // 8 | (0x2000 if more else 0)
    return build.ipv4(
        payload, protocol, SOURCE, DESTINATION, identification=identification, fragment=fragment
    )


def udp(payload: bytes, destination: int = 20000, *, ipv6: bool = False) -> bytes:
    if ipv6:
        return build.udp(payload, SOURCE_V6, DESTINATION_V6, 12000, destination)
    return build.udp(payload, SOURCE, DESTINATION, 12000, destination)


def ipv6_fragment(payload: bytes, *, offset: int, more: bool, next_header: int = 17) -> bytes:
    if offset % 8:
        raise ValueError("unaligned fragment offset")
    header = struct.pack("!IHBB", 6 << 28, len(payload) + 8, 44, 64)
    header += SOURCE_V6 + DESTINATION_V6
    return header + struct.pack("!BBHI", next_header, 0, offset | int(more), 123) + payload


def pcap(packets: list[bytes], *, endian: str = "<", nanos: bool = False, link: int = 228) -> bytes:
    return build.pcap(
        packets, lambda index: (123 + index, 456), endian=endian, nanos=nanos, link=link
    )


def pcapng(
    packet: bytes,
    *,
    endian: str = "<",
    resolution: int = 6,
    offset: int = 0,
    ticks: int = 123000456,
    unknown: bool = False,
    simple: bool = False,
) -> bytes:
    idb = struct.pack(endian + "HHI", 228, 0, 65535)
    idb += (
        option(9, bytes([resolution]), endian)
        + option(14, struct.pack(endian + "q", offset), endian)
        + option(0, b"", endian)
    )
    if simple:
        record = block(3, struct.pack(endian + "I", len(packet)) + packet, endian)
    else:
        record = block(
            6,
            struct.pack(
                endian + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(packet), len(packet)
            )
            + packet,
            endian,
        )
    return (
        shb(endian)
        + block(1, idb, endian)
        + (block(0x12345678, b"opaque", endian) if unknown else b"")
        + record
    )


def timestamp_ns(ticks: int, resolution: int, offset: int) -> int | None:
    base = 2 if resolution & 0x80 else 10
    seconds = Fraction(ticks, base ** (resolution & 0x7F)) + offset
    ns = seconds * 1_000_000_000
    return ns.numerator if ns.denominator == 1 else None


def seeds() -> list[Seed]:
    output: list[Seed] = []
    capture_targets = ("capture", "engine", "capture_parity")

    def capture(name: str, data: bytes, valid: bool, packets: int | None, note: str) -> None:
        output.append(Seed(name, data, capture_targets, note, valid, packets))

    dnp = dnp_frame(bytes([0xC0, 0xC0, 1, 0x3C, 2, 6]))
    packet = ipv4(udp(dnp), 17)
    for endian, label in [("<", "le"), (">", "be")]:
        for nanos in [False, True]:
            raw = pcap([packet], endian=endian, nanos=nanos)
            name = f"pcap_{label}_{'ns' if nanos else 'us'}"
            capture(name, raw, True, 1, "one raw-IPv4 DNP3 UDP packet, exact packet preservation")
            for cut in [0, 1, 3, 4, 12, 23, 25, 39, len(raw) - 1]:
                capture(
                    f"{name}_truncated_{cut}",
                    raw[:cut],
                    False,
                    None,
                    "structural truncation must reject",
                )
            capture(f"{name}_header_only", raw[:24], True, 0, "valid empty legacy capture")
        for resolution in [0, 6, 9, 10, 18, 19, 127, 128, 129, 137, 138, 191, 255]:
            projection = timestamp_ns(123000456, resolution, -2)
            capture(
                f"ng_{label}_res_{resolution}",
                pcapng(packet, endian=endian, resolution=resolution, offset=-2),
                True,
                1,
                f"preserve raw clock; exact ns projection is {projection!r}",
            )
        capture(
            f"ng_{label}_spb",
            pcapng(packet, endian=endian, simple=True),
            True,
            1,
            "SPB time remains absent",
        )
        capture(
            f"ng_{label}_unknown",
            pcapng(packet, endian=endian, unknown=True),
            True,
            1,
            "unknown block preserved, not guessed",
        )
        for declared in [1, 2, 3, 5, -2]:
            capture(
                f"ng_{label}_bad_section_{declared}",
                shb(endian, declared),
                False,
                None,
                "invalid finite alignment or negative section length",
            )
        capture(
            f"ng_{label}_empty_finite_section",
            shb(endian, 0),
            True,
            0,
            "aligned empty finite section is valid",
        )
    capture(
        "mixed_endian_sections",
        pcapng(packet) + pcapng(packet, endian=">"),
        True,
        2,
        "section-local clocks and interfaces restart",
    )
    bad_trailer = bytearray(pcapng(packet))
    bad_trailer[-1] ^= 0x80
    capture(
        "ng_bad_trailer", bytes(bad_trailer), False, None, "leading/trailing block sizes disagree"
    )
    bad_interface = bytearray(pcapng(packet))
    struct.pack_into("<I", bad_interface, 28 + 44 + 8, 3)
    capture(
        "ng_undeclared_interface",
        bytes(bad_interface),
        False,
        None,
        "packet references a missing interface",
    )
    # Container-valid packet-semantic edge cases remain observations.
    datagram = udp(b"abcdefghijklmnop", destination=12001, ipv6=True)
    first = ipv6_fragment(datagram[:16], offset=0, more=True)
    last = ipv6_fragment(datagram[16:], offset=16, more=False, next_header=6)
    capture(
        "ipv6_next_header_variation",
        pcap([last, first], link=229),
        True,
        2,
        "one reassembly; offset-zero Next Header wins",
    )
    overlap = ipv6_fragment(b"XXXXXXXX", offset=8, more=True, next_header=6)
    capture(
        "ipv6_overlap_changed_next_header",
        pcap([first, overlap, last], link=229),
        True,
        3,
        "one quarantined set, not independent protocol-keyed sets",
    )
    gap = dnp_frame(bytes([0xC0, 0x8F, 0x81, 0, 0, 65]), 2, 1)
    gap += dnp_frame(bytes([0x41, 0x40, 0x81]), 2, 1) + dnp_frame(bytes([0x83, 0, 0, 88]), 2, 1)
    gap += dnp_frame(bytes([0xC4, 0x40, 0x81, 0, 0, 66]), 2, 1)
    for name, payload in [("dnp_valid", dnp), ("dnp_transport_application_gap", gap)]:
        output.append(
            Seed(
                name,
                payload,
                ("protocols", "provenance", "index"),
                "DNP3 state/CRC boundaries; do not bridge interrupted state",
            )
        )
        capture(
            name + "_udp",
            pcap([ipv4(udp(payload), 17)]),
            True,
            1,
            "configured UDP DNP3 reaches datagram-local analysis",
        )
    for length in [0, 1, 2, 15, 16, 17, 31, 32, 249, 250]:
        frame = dnp_frame(bytes([0xC0]) + bytes(range(length - 1)) if length else b"")
        output.append(
            Seed(
                f"dnp_block_length_{length}",
                frame,
                ("protocols",),
                "link CRC block boundaries, including link-only frames",
            )
        )
        if len(frame) > 10:
            bad = bytearray(frame)
            bad[-1] ^= 1
            output.append(
                Seed(
                    f"dnp_bad_crc_{length}",
                    bytes(bad),
                    ("protocols",),
                    "CRC failure must not authorize application reconstruction",
                )
            )
    pdus = {
        "read_valid": bytes([3, 0, 0, 0, 2]),
        "read_zero": bytes([3, 0, 0, 0, 0]),
        "read_max": bytes([3, 0, 0, 0, 125]),
        "read_too_many": bytes([3, 0, 0, 0, 126]),
        "address_wrap": bytes([3, 255, 255, 0, 2]),
        "coil_bad_value": bytes([5, 0, 0, 18, 52]),
        "coil_valid_value": bytes([5, 0, 0, 255, 0]),
        "write_coils_bad_count": bytes([15, 0, 0, 0, 9, 1, 255]),
        "write_regs_bad_count": bytes([16, 0, 0, 0, 2, 2, 0, 0]),
        "read_odd_response": bytes([3, 3, 0, 1, 2]),
        "read_valid_response": bytes([3, 4, 0, 1, 0, 2]),
        "exception_valid": bytes([0x83, 2]),
        "exception_zero": bytes([0x83, 0]),
        "unknown": bytes([0x41]),
    }
    for name, pdu in pdus.items():
        output.append(
            Seed(
                "modbus_" + name,
                modbus(pdu),
                ("protocols", "provenance", "index"),
                "common-function constraints; unknown functions remain opaque",
            )
        )
    # Wire fuzzer consumes a link-selector byte followed by actual packet bytes.
    ethernet = bytes(12) + b"\x08\x00" + packet
    sll = bytes(14) + b"\x08\x00" + packet
    sll2 = b"\x08\x00\x00\x00" + struct.pack("!I", 7) + bytes(12) + packet
    for selector, name, raw in [
        (0, "ethernet", ethernet),
        (1, "null", struct.pack("<I", 2) + packet),
        (2, "loop", struct.pack("!I", 2) + packet),
        (3, "raw", packet),
        (4, "ipv4", packet),
        (5, "ipv6_fragment", first),
        (6, "sll", sll),
        (7, "sll2", sll2),
    ]:
        output.append(
            Seed(
                "wire_" + name,
                bytes([selector]) + raw,
                ("wire",),
                "selector-specific link offsets and source provenance",
            )
        )
    for length in [0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 1024]:
        payload = bytes((i * 31 + 7) % 256 for i in range(length))
        output.append(
            Seed(
                f"bytes_{length}",
                payload,
                ("protocols", "provenance", "index"),
                "boundary-length hostile bytes",
            )
        )

    # TCP target: anchor u32 LE, then (delta i16, length u8, flags u8, bytes).
    def segment(delta: int, raw: bytes, flags: int = 0) -> bytes:
        return struct.pack("<hBB", delta, len(raw), flags) + raw

    for name, body in [
        ("reordered", segment(3, b"def") + segment(0, b"abc")),
        ("duplicate", segment(0, b"abc") * 2),
        ("conflict", segment(0, b"abc") + segment(1, b"XX")),
        ("gap", segment(0, b"abc") + segment(6, b"ghi")),
        ("fin_then_payload", segment(0, b"", 1) + segment(1, b"X")),
    ]:
        output.append(
            Seed(
                "tcp_" + name,
                struct.pack("<I", 1001 if name == "fin_then_payload" else 1000) + body,
                ("tcp",),
                "reconstruction policy/provenance invariants",
            )
        )
    return output


def generated() -> tuple[dict[str, bytes], dict]:
    """Every corpus file by relative path, and the manifest that describes the seeds."""
    files: dict[str, bytes] = {}
    records = []
    for seed in seeds():
        for target in seed.targets:
            if target not in TARGETS:
                raise ValueError(f"unknown target: {target}")
            files[f"{target}/{seed.name}.bin"] = seed.data
        records.append(
            {
                "name": seed.name,
                "sha256": hashlib.sha256(seed.data).hexdigest(),
                "bytes": len(seed.data),
                "targets": seed.targets,
                "expectation": seed.expectation,
                "container_valid": seed.container_valid,
                "packet_count": seed.packet_count,
            }
        )
    manifest = {
        "schema": "pcap-evidence.synthetic-corpus.v1",
        "real_world_captures": False,
        "candidate_rust_executed": False,
        "seed_count": len(records),
        "target_copies": sum(len(x["targets"]) for x in records),
        "seeds": records,
    }
    files["MANIFEST.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    return files, manifest


def generate(output: Path) -> dict:
    """Create the corpus under `output`; refuse to replace differing existing bytes."""
    files, manifest = generated()
    for name, data in files.items():
        build.write_new_or_same(Path(output) / name, data)
    return manifest


def check() -> int:
    files, manifest = generated()
    actual = hashlib.sha256(files["MANIFEST.json"]).hexdigest()
    if actual != MANIFEST_SHA256:
        print(f"hardening corpus: manifest SHA-256 is {actual}, pinned {MANIFEST_SHA256}")
        print("hardening corpus: the generated seeds changed; see MANIFEST_SHA256")
        return 1
    print(f"hardening corpus: verified {manifest['seed_count']} seeds against the pinned manifest")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build.parser(__doc__)
    parser.add_argument("--output", type=Path, help="new or matching corpus directory")
    arguments = parser.parse_args(argv)
    if arguments.check:
        return check()
    if arguments.output is None:
        parser.error("--output is required unless --check is given")
    manifest = generate(arguments.output)
    print(json.dumps({k: v for k, v in manifest.items() if k != "seeds"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
