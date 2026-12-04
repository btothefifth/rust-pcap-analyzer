"""Sealed history stores for the notice replay tests, and the captures they were built from.

    python3 -m scripts.history_stores [--check] [--binary PATH]

The two captures are built here byte for byte. Each store is then written by the
`pcap-history build` binary under test (default: target/debug, or CARGO_TARGET_DIR) into
a temporary directory and compared with, or copied to, `<capture>-vN/` (N the engine) beside the
capture. A store names its history engine; a new engine writes new `-vN` stores.

Traffic is synthetic documentation-address traffic, never transmitted.
"""

import os
import struct
import subprocess
import tempfile
from pathlib import Path

from scripts import fixture_builder as build
from scripts.fixture_builder import ROOT

DIRECTORY = ROOT / "crates" / "history" / "fixtures"
ENGINE = 4
STORE_FILES = ("journal.bin", "packets.idx", "ranges.idx")
CLIENT = bytes([192, 0, 2, 1])
SERVER = bytes([192, 0, 2, 2])
TUNNEL_CLIENT = bytes([198, 51, 100, 1])
TUNNEL_SERVER = bytes([198, 51, 100, 2])
PROTOCOL_GRE = 47
GRE_CHECKSUM_AND_KEY = 0xA000


def capture(packets):
    return build.pcap(packets, lambda index: (0x6553F100, 1000 * index))


def data_segment(payload, destination_port, sequence, acknowledgement):
    """An IPv4 TCP PSH+ACK segment from the client's port 41000."""
    segment = build.tcp(
        payload, CLIENT, SERVER, 41000, destination_port, sequence, acknowledgement, 0x18,
        window=0x8000,
    )  # fmt: skip
    return build.ipv4(segment, build.PROTOCOL_TCP, CLIENT, SERVER)


def gre(inner, reserved, valid):
    """GRE with checksum and key 7 (RFC 2890). `reserved` is the Reserved1 field."""
    header = struct.pack("!HHHHI", GRE_CHECKSUM_AND_KEY, build.ETHERTYPE_IPV4, 0, reserved, 7)
    check = build.internet_checksum(header + inner)
    if not valid:
        check = (check + 1) & 0xFFFF
    return header[:4] + struct.pack("!H", check) + header[6:] + inner


def gre_checksum():
    """A bad GRE checksum, a nonzero GRE reserved field under a valid checksum, then an
    ordinary Modbus/TCP data segment."""
    inner = data_segment(build.modbus_adu(bytes.fromhex("03000a0001"), 42), 502, 1013, 5012)
    tunneled = [
        build.ethernet(
            build.ipv4(
                gre(inner, reserved, valid),
                PROTOCOL_GRE,
                TUNNEL_CLIENT,
                TUNNEL_SERVER,
                identification=4,
            )
        )
        for reserved, valid in ((0, False), (1, True))
    ]
    ordinary = data_segment(build.modbus_adu(bytes.fromhex("0300110001"), 43), 1502, 1001, 5001)
    return capture([*tunneled, build.ethernet(ordinary)])


def short_ipv4(payload, total_length):
    """An IPv4 header claiming `total_length` with the reserved flag set, over fewer bytes."""
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_length, 1, 0x8000, 64, build.PROTOCOL_TCP, 0, CLIENT, SERVER
    )
    return header[:10] + struct.pack("!H", build.internet_checksum(header)) + header[12:] + payload


def ipv4_notices():
    """A data segment; a short IPv4 packet with a reserved flag; then three terminal
    fragment pairs: shorter, longer and byte-conflicting second terminals."""

    def terminal(identification, payload):
        return build.ethernet(
            build.ipv4(
                payload,
                build.PROTOCOL_TCP,
                CLIENT,
                SERVER,
                identification=identification,
                fragment=1,
            )
        )

    first = data_segment(b"abc", 502, 101, 201)
    return capture(
        [
            build.ethernet(first),
            build.ethernet(short_ipv4(b"ab", 28)),
            terminal(2, b"abcdefgh"),
            terminal(2, b"abcd"),
            terminal(3, b"abcd"),
            terminal(3, b"abcdefgh"),
            terminal(4, b"abcdefgh"),
            terminal(4, b"wxyz"),
        ]
    )


def captures():
    return {"gre-checksum": gre_checksum(), "ipv4-notices": ipv4_notices()}


def default_binary():
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    if not target.is_absolute():
        target = ROOT / target
    return target / "debug" / "pcap-history"


def built_store(binary, name, data, scratch):
    """Run `pcap-history build` with default options and return its sealed files."""
    source = scratch / f"{name}.pcap"
    source.write_bytes(data)
    workspace = scratch / name
    subprocess.run(
        [str(binary), "build", str(source), str(workspace)],
        check=True,
        stdout=subprocess.DEVNULL,
        timeout=120,
    )
    return {f: (workspace / f).read_bytes() for f in STORE_FILES}


def generated(binary):
    files = {}
    with tempfile.TemporaryDirectory(prefix="pcap-history-stores-") as scratch:
        for name, data in captures().items():
            files[f"{name}.pcap"] = data
            store = built_store(binary, name, data, Path(scratch))
            for f, content in store.items():
                files[f"{name}-v{ENGINE}/{f}"] = content
    return files


def main(argv=None):
    parser = build.parser(__doc__)
    parser.add_argument("--binary", type=Path, default=default_binary())
    arguments = parser.parse_args(argv)
    if not arguments.binary.is_file():
        print(f"history stores: missing {arguments.binary}; build the workspace first")
        return 1
    mode = build.Mode.CHECK if arguments.check else build.Mode.WRITE
    owned = [f"{name}-v{ENGINE}" for name in captures()]
    return build.store(
        DIRECTORY, generated(arguments.binary), mode, owned=owned, label="history stores"
    )


if __name__ == "__main__":
    raise SystemExit(main())
