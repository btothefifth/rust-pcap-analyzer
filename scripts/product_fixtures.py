"""Independent minimal byte constructors for framing contracts.

    python3 -m scripts.product_fixtures [--check]

Synthetic documentation ranges only. These fixtures establish the documented
subset, not valid whole-device transactions or proof of every normative rule.
No parser under test or external analyzer supplies expected values.
"""

from __future__ import annotations

import json
import struct

from scripts import fixture_builder as build
from scripts.fixture_builder import ROOT, crc
from scripts.fixture_builder import internet_checksum as checksum

__all__ = ["checksum", "crc", "examples", "generated", "links", "packet", "pcap", "tcp_capture"]

DIRECTORY = ROOT / "crates" / "product" / "tests" / "fixtures"
DONT_FRAGMENT = 0x4000


def packet(
    payload,
    transport,
    seq=1001,
    ack=5001,
    flags=0x18,
    reverse=False,
    src_port=40000,
    dst_port=41000,
):
    """One Ethernet frame carrying `payload` over TCP or UDP between documentation hosts."""
    a, b = bytes([192, 0, 2, 1]), bytes([198, 51, 100, 2])
    if reverse:
        a, b = b, a
        src_port, dst_port = dst_port, src_port
    if transport == "tcp":
        protocol = build.PROTOCOL_TCP
        body = build.tcp(payload, a, b, src_port, dst_port, seq, ack, flags, window=32768)
    else:
        protocol = build.PROTOCOL_UDP
        body = build.udp(payload, a, b, src_port, dst_port)
    return build.ethernet(build.ipv4(body, protocol, a, b, fragment=DONT_FRAGMENT))


def pcap(packets, link=1):
    return build.pcap(packets, lambda index: (7, index), link=link)


def tcp_capture(payload):
    return pcap(
        [
            packet(b"", "tcp", 1000, 0, 2),
            packet(b"", "tcp", 5000, 1001, 0x12, True),
            packet(b"", "tcp", 1001, 5001, 0x10),
            packet(payload, "tcp", 1001, 5001, 0x18),
            packet(b"", "tcp", 1001 + len(payload), 5001, 0x11),
            packet(b"", "tcp", 5001, 1002 + len(payload), 0x11, True),
            packet(b"", "tcp", 1002 + len(payload), 5002, 0x10),
        ]
    )


def ber(tag, value):
    n = len(value)
    if n < 128:
        length = bytes([n])
    else:
        width = (n.bit_length() + 7) // 8
        length = bytes([128 + width]) + n.to_bytes(width, "big")
    return bytes([tag]) + length + value


def examples():
    rows = {}

    def put(name, variant, t, body, feature="extensions"):
        rows[name] = (variant, t, body, feature)

    put(
        "netflow9",
        "Netflow9",
        "udp",
        struct.pack("!HHIIII", 9, 1, 0, 7, 1, 1) + struct.pack("!HHHHHH", 0, 12, 256, 1, 8, 4),
        "standard",
    )
    put("bgp", "Bgp", "tcp", bytes([255]) * 16 + struct.pack("!HB", 19, 4))
    binding = ber(0x30, ber(6, bytes.fromhex("2b06010201010100")) + ber(5, b""))
    snmp = ber(
        0x30,
        ber(2, b"\1")
        + ber(4, b"public")
        + ber(0xA0, ber(2, b"\1") + ber(2, b"\0") + ber(2, b"\0") + ber(0x30, binding)),
    )
    put("snmp", "Snmp", "udp", snmp)
    for name, variant, body in [
        ("ftp", "Ftp", b"NOOP\r\n"),
        ("pop3", "Pop3", b"+OK ready\r\n"),
        ("imap", "Imap", b"A1 NOOP\r\n"),
        ("telnet", "Telnet", bytes([255, 251, 1])),
    ]:
        put(name, variant, "tcp", body)
    put("tftp", "Tftp", "udp", b"\0\1example\0octet\0")
    put(
        "sip",
        "Sip",
        "tcp",
        (
            b"OPTIONS sip:example.test SIP/2.0\r\nVia: SIP/2.0/TCP example.test\r\n"
            b"Content-Length: 0\r\n\r\n"
        ),
    )
    put("rtp", "Rtp", "udp", struct.pack("!BBHII", 0x80, 96, 1, 1234, 1))
    put("pptp", "Pptp", "tcp", struct.pack("!HHIHH", 12, 1, 0x1A2B3C4D, 5, 0))
    put("bacnet_ip", "BacnetIp", "udp", bytes.fromhex("810a000801001008"), "industrial")
    put(
        "enip_cip",
        "Enip",
        "tcp",
        struct.pack("<HHII8sI", 0x65, 4, 0, 0, bytes(8), 0) + struct.pack("<HH", 1, 0),
        "industrial",
    )
    put("mms", "Mms", "tcp", ber(0xA0, ber(2, b"\1") + ber(0xA1, b"")), "industrial")
    put("iec104", "Iec104", "tcp", bytes.fromhex("680407000000"), "industrial-full")
    s7 = bytes.fromhex("32010000000100000000")
    put(
        "s7",
        "S7",
        "tcp",
        struct.pack("!BBH", 3, 0, 7 + len(s7)) + bytes.fromhex("02f080") + s7,
        "industrial-full",
    )
    put("hart_ip", "HartIp", "tcp", struct.pack("!BBBBHH", 1, 0, 1, 0, 1, 8), "industrial-full")
    fins = bytes.fromhex("800002000100000200010101")
    put("fins_udp", "FinsUdp", "udp", fins, "industrial-full")
    put("fins_tcp", "FinsTcp", "tcp", b"FINS" + struct.pack("!III", 8, 0, 0), "industrial-full")
    ams = bytearray(38)
    struct.pack_into("<I", ams, 2, 32)
    struct.pack_into("<H", ams, 22, 1)
    struct.pack_into("<I", ams, 34, 1)
    put("ads", "Ads", "tcp", bytes(ams), "industrial-full")
    put(
        "opcua_tcp",
        "OpcUa",
        "tcp",
        b"ACKF" + struct.pack("<IIIIII", 28, 0, 65536, 65536, 0, 0),
        "industrial-full",
    )
    melsec = bytes.fromhex("500000ffff0300") + struct.pack("<HHHH", 6, 16, 0x0401, 0)
    put("melsec_3e", "Melsec", "tcp", melsec, "industrial-full")
    c = bytes.fromhex("aa31") + struct.pack("!HHII", 16, 1, 7, 0)
    c += struct.pack("!H", crc(c, 16, 0x1021, 0xFFFF, False, 0))
    put("c37118", "Synchrophasor", "tcp", c, "industrial-full")
    return rows


def links():
    header = bytes.fromhex("020000000002020000000001")
    body = bytes([0, 1, 2, 0, 0])
    mstp = b"\x55\xff" + body + bytes([crc(body, 8, 0x81, 255, True, 255)])
    goose = ber(
        0x61,
        ber(0x80, b"example")
        + ber(0x81, b"\x03\xe8")
        + ber(0x82, b"dataset")
        + ber(0x83, b"goose")
        + ber(0x84, bytes(8))
        + ber(0x85, b"\1")
        + ber(0x86, b"\0")
        + ber(0x87, b"\0")
        + ber(0x88, b"\1")
        + ber(0x89, b"\0")
        + ber(0x8A, b"\0")
        + ber(0xAB, b""),
    )
    sv = ber(
        0x60,
        ber(0x80, b"\1")
        + ber(
            0xA2,
            ber(
                0x30,
                ber(0x80, b"example")
                + ber(0x82, bytes(2))
                + ber(0x83, bytes([0, 0, 0, 1]))
                + ber(0x85, b"\0")
                + ber(0x87, b"\0\0\0\0"),
            ),
        ),
    )

    def iec(ty, body):
        return header + struct.pack("!H", ty) + struct.pack("!HHHH", 1, len(body) + 8, 0, 0) + body

    # EtherCAT NOP with zero data and explicit WKC.
    ethercat = struct.pack("<H", 0x100C) + bytes(12)
    return {
        "bacnet_mstp": (mstp, 165, "industrial"),
        "goose": (iec(0x88B8, goose), 1, "industrial"),
        "sampled_values": (iec(0x88BA, sv), 1, "industrial"),
        "ethercat": (header + b"\x88\xa4" + ethercat, 1, "industrial-full"),
        "profinet_rt": (header + b"\x88\x92" + bytes.fromhex("800000018000"), 1, "industrial-full"),
        "powerlink": (header + b"\x88\xab" + bytes([1, 255, 240]), 1, "industrial-full"),
        "stp": (header + struct.pack("!H", 7) + bytes.fromhex("42420300000080"), 1, "standard"),
    }


def generated():
    """Every generated file by name, and the protocol inventory written beside them."""
    files = {}
    inventory = []
    for name, (variant, transport, body, feature) in examples().items():
        files[name + ".bin"] = body
        files[name + ".pcap"] = (
            tcp_capture(body) if transport == "tcp" else pcap([packet(body, transport)])
        )
        inventory.append(
            {"protocol": name, "variant": variant, "transport": transport, "feature": feature}
        )
    for name, (body, link, _feature) in links().items():
        files[name + ".pcap"] = pcap([body], link)
    # A service-bearing EtherNet/IP frame (SendRRData; a null address item and
    # an unconnected data item carrying CIP Get_Attribute_Single on class 1,
    # instance 1, attribute 1), so the structured service fields reach the
    # golden cases and the schema gate. Not a protocol of its own: no
    # inventory row.
    cip = bytes([0x0E, 0x03, 0x20, 0x01, 0x24, 0x01, 0x30, 0x01])
    data = struct.pack("<IHH", 0, 0, 2) + struct.pack("<HH", 0, 0)
    data += struct.pack("<HH", 0xB2, len(cip)) + cip
    files["enip_cip_service.pcap"] = tcp_capture(
        struct.pack("<HHII8sI", 0x6F, len(data), 0, 0, bytes(8), 0) + data
    )
    files["inventory.json"] = (json.dumps(inventory, indent=2) + "\n").encode()
    return files, inventory


def main(argv=None):
    arguments = build.parser(__doc__).parse_args(argv)
    files, _ = generated()
    mode = build.Mode.CHECK if arguments.check else build.Mode.WRITE
    return build.store(DIRECTORY, files, mode, label="product fixtures")


if __name__ == "__main__":
    raise SystemExit(main())
