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
NTP_REQUEST = bytes.fromhex("23 00 06 ec") + bytes(36) + bytes.fromhex("e9621a11 45670001")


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


def conversation(exchanges, server_port, close=True):
    return pcap(conversation_packets(exchanges, server_port, close))


def conversation_packets(exchanges, server_port, close=True):
    """One TCP flow: handshake, then each (from_client, payload) in order, then both FINs."""
    client, server = 1001, 5001

    def segment(payload, seq, ack, flags, reverse=False):
        return packet(payload, "tcp", seq, ack, flags, reverse, dst_port=server_port)

    packets = [
        segment(b"", client - 1, 0, 0x02),
        segment(b"", server - 1, client, 0x12, True),
        segment(b"", client, server, 0x10),
    ]
    for from_client, payload in exchanges:
        if from_client:
            packets.append(segment(payload, client, server, 0x18))
            client += len(payload)
        else:
            packets.append(segment(payload, server, client, 0x18, True))
            server += len(payload)
    if close:
        packets += [
            segment(b"", client, server, 0x11),
            segment(b"", server, client + 1, 0x11, True),
            segment(b"", client + 1, server + 1, 0x10),
        ]
    return packets


def enip_cip_connection():
    """A class 3 CIP connection: Forward Open, its reply, and one connected exchange.

    Layouts from CIP Vol 1 3-5.5.2 (Forward_Open request and successful reply)
    and Vol 2 2-4.7/2-4.8 and 2-6 (SendRRData, SendUnitData, CPF items).
    """
    session = 0x00000101

    def encapsulation(command, items):
        cpf = struct.pack("<H", len(items))
        for item_type, data in items:
            cpf += struct.pack("<HH", item_type, len(data)) + data
        # Interface handle 0 (CIP) and timeout 0 precede the CPF.
        body = struct.pack("<IH", 0, 0) + cpf
        return struct.pack("<HHII8sI", command, len(body), session, 0, bytes(8), 0) + body

    # Forward_Open (0x54) to the Connection Manager, class 6 instance 1.
    forward_open = bytes([0x54, 2, 0x20, 0x06, 0x24, 0x01])
    forward_open += bytes([0x0A, 0x0E])  # priority/time tick, time-out ticks
    forward_open += struct.pack("<II", 0x80000001, 0x00200001)  # O->T, T->O connection IDs
    forward_open += struct.pack("<HHI", 0x0101, 0x0001, 0xC0FFEE01)  # serial, vendor, originator
    forward_open += bytes([0, 0, 0, 0])  # time-out multiplier x4, three reserved octets
    # O->T and T->O: RPI in microseconds, then point-to-point, low priority,
    # variable size, 500 octets.
    forward_open += struct.pack("<IHIH", 500000, 0x43F4, 1000000, 0x43F4)
    # Server, application-object trigger, class 3; path to the Message Router.
    forward_open += bytes([0xA3, 2, 0x20, 0x02, 0x24, 0x01])
    # Successful reply: the target's O->T ID and the actual packet intervals.
    reply = bytes([0xD4, 0, 0, 0])
    reply += struct.pack("<IIHHI", 0x80FE0001, 0x00200001, 0x0101, 0x0001, 0xC0FFEE01)
    reply += struct.pack("<II", 512000, 1024000) + bytes([0, 0])  # APIs, no application reply
    # Get_Attribute_Single on the Identity object's vendor ID, over the
    # connection, and its response.
    request = struct.pack("<H", 1) + bytes([0x0E, 3, 0x20, 0x01, 0x24, 0x01, 0x30, 0x01])
    response = struct.pack("<H", 1) + bytes([0x8E, 0, 0, 0, 0x01, 0x00])
    null_address = (0x0000, b"")
    connected_address = (0xA1, struct.pack("<I", 0x80FE0001))
    # The sequenced address item (0x8002: connection ID, sequence number)
    # belongs to class 0/1 UDP I/O; here it addresses the T->O reply so its two
    # fields reach the depth decoder, which renders it wherever it appears.
    sequenced_address = (0x8002, struct.pack("<II", 0x00200001, 7))
    return conversation(
        [
            (True, encapsulation(0x6F, [null_address, (0xB2, forward_open)])),
            (False, encapsulation(0x6F, [null_address, (0xB2, reply)])),
            (True, encapsulation(0x70, [connected_address, (0xB1, request)])),
            (False, encapsulation(0x70, [sequenced_address, (0xB1, response)])),
        ],
        44818,
    )


def dnp3_file_status():
    """One outstation response carrying two Group 70 file-control status objects.

    A file command status (g70v4: handle, file size) and a file transport
    status (g70v6: handle, block number), layouts from IEEE 1815-2012, each
    under qualifier 0x5B (one-octet count, two-octet object size). Outstation
    1 to master 1024. One application message and no closing segments: each
    DNP3 message adds some 25 KB of depth output, and golden.py inlines events
    only up to 64 KiB.
    """
    handle, block = 0x89ABCDEF, 0x80000000  # block 0 with the last-block bit set

    def free_format(variation, body):
        return bytes([70, variation, 0x5B, 1]) + struct.pack("<H", len(body)) + body

    # Handle, file size, maximum block size, request ID, status 0 (success).
    objects = free_format(4, struct.pack("<IIHHB", handle, 4, 1024, 7, 0))
    objects += free_format(6, struct.pack("<IIB", handle, block, 0))
    # Transport FIR|FIN, application FIR|FIN, RESPONSE, empty IIN.
    user = bytes([0xC0, 0xC0, 0x81, 0, 0]) + objects
    return conversation([(False, build.dnp3_frame(user, 1, 1024, 0x44))], 20000, close=False)


def opcua_read():
    """An unsecured OPC UA Read and its response, each one final MSG chunk.

    UA Binary per OPC 10000-6 5.2 (built-in types, NodeId, Variant, DataValue,
    DiagnosticInfo) and 6.7 (chunks); service layouts per OPC 10000-4 5.11.2
    and 7.28/7.29 (request and response headers).
    """
    timestamp = 134116992000000000  # 2026-01-01T00:00:00Z in 100 ns units since 1601
    null_extension = bytes([0, 0, 0])

    def numeric(namespace, identifier):
        if namespace == 0 and identifier < 256:
            return bytes([0, identifier])
        if namespace < 256 and identifier < 65536:
            return struct.pack("<BBH", 1, namespace, identifier)
        return struct.pack("<BHI", 2, namespace, identifier)

    def chunk(sequence, body):
        size = 24 + len(body)
        # Secure channel 7, token 1, then sequence number and request ID 4.
        return b"MSGF" + struct.pack("<IIIII", size, 7, 1, sequence, 4) + body

    nodes = [
        numeric(0, 2267),  # Server ServiceLevel, Byte
        numeric(0, 2735),  # ServerCapabilities MaxBrowseContinuationPoints, UInt16
        numeric(0, 2992),  # ServerStatus SecondsTillShutdown, UInt32
        numeric(2, 70000),  # a StatusCode variable in an application namespace
        numeric(2, 70001),  # an unknown node
    ]
    # ReadRequest: token, timestamp, request handle 3, operation-level inner
    # status code diagnostics (0x100), no audit entry, 10 s timeout hint.
    read = numeric(0, 631) + numeric(1, 4096)  # encoding ID, server-assigned session token
    read += struct.pack("<qII", timestamp, 3, 0x100) + struct.pack("<iI", -1, 10000)
    read += null_extension
    read += bytes(8) + struct.pack("<I", 3)  # max age 0.0, timestamps to return: neither
    read += struct.pack("<i", len(nodes))
    for node in nodes:
        read += node + struct.pack("<IiHi", 13, -1, 0, -1)  # Value, no range, default encoding
    # ReadResponse: service result Good, no service diagnostics, no string table.
    results = [
        bytes([0x01, 3, 200]),  # Byte
        bytes([0x01, 5]) + struct.pack("<H", 1000),  # UInt16
        bytes([0x01, 7]) + struct.pack("<I", 3000000000),  # UInt32
        # StatusCode value BadUnexpectedError with DataValue status Uncertain.
        bytes([0x03, 19]) + struct.pack("<II", 0x80010000, 0x40000000),
        bytes([0x02]) + struct.pack("<I", 0x80340000),  # status only: BadNodeIdUnknown
    ]
    response = numeric(0, 634) + struct.pack("<qII", timestamp, 3, 0) + bytes([0])
    response += struct.pack("<i", -1) + null_extension
    response += struct.pack("<i", len(results)) + b"".join(results)
    # One DiagnosticInfo per result; the last carries an inner status code
    # (BadInternalError).
    response += struct.pack("<i", len(results)) + bytes(len(results) - 1)
    response += bytes([0x20]) + struct.pack("<I", 0x80020000)
    return conversation([(True, chunk(52, read)), (False, chunk(61, response))], 4840)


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
    put(
        "ipfix",
        "Ipfix",
        "udp",
        bytes.fromhex("000a 001c 00000007 00000001 00000001 0002 000c 0100 0001 0008 0004"),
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
    put("mqtt", "Mqtt", "tcp", bytes.fromhex("10 10 0004 4d515454 04 02 003c 0004 74657374"))
    for name, variant, body in [
        ("ftp", "Ftp", b"NOOP\r\n"),
        ("pop3", "Pop3", b"+OK ready\r\n"),
        ("imap", "Imap", b"A1 NOOP\r\n"),
        ("smtp", "Smtp", b"EHLO client.invalid\r\n"),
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
    put("pptp", "Pptp", "tcp", struct.pack("!HHIHHI", 16, 1, 0x1A2B3C4D, 5, 0, 0x1234ABCD))
    put("ptp", "Ptp", "udp", ptp_sync(), "standard")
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
        "lldp": (
            bytes.fromhex(
                "0180c200000e 020000000001 88cc"
                "0207 04 020000000001 0405 05 65746830 0602 0078"
                "0a06 737769746368 0e04 0014 0004 100c 05 01c0000211 02 00000007 00 0000"
            ),
            1,
            "standard",
        ),
        "bacnet_mstp": (mstp, 165, "industrial"),
        "goose": (iec(0x88B8, goose), 1, "industrial"),
        "sampled_values": (iec(0x88BA, sv), 1, "industrial"),
        "ethercat": (header + b"\x88\xa4" + ethercat, 1, "industrial-full"),
        "profinet_rt": (header + b"\x88\x92" + bytes.fromhex("800000018000"), 1, "industrial-full"),
        "powerlink": (header + b"\x88\xab" + bytes([1, 255, 240]), 1, "industrial-full"),
        "stp": (header + struct.pack("!H", 7) + bytes.fromhex("42420300000080"), 1, "standard"),
    }


def mstp_bpdu():
    """An MSTP BPDU (IEEE 802.1Q-2018 clause 14): CIST fields, the MST configuration
    identifier, CIST internal root path cost, bridge id and remaining hops, then one
    MSTI configuration message (version 3 length 64 + 16)."""
    root = bytes.fromhex("8000020000000001")
    bridge = bytes.fromhex("8000020000000002")
    bpdu = struct.pack("!HBBB", 0, 3, 2, 0x7C) + root + struct.pack("!I", 20000) + bridge
    bpdu += struct.pack("!HHHHH", 0x8001, 256, 5120, 512, 3840)
    bpdu += bytes([0]) + struct.pack("!H", 80)
    bpdu += bytes([0]) + b"example".ljust(32, b"\0") + struct.pack("!H", 1) + bytes(range(16))
    bpdu += struct.pack("!I", 3_000_000) + bridge + bytes([20])
    bpdu += bytes([0x7C]) + bytes.fromhex("8001020000000003") + struct.pack("!I", 2000)
    bpdu += bytes([0x80, 0x80, 20])
    assert len(bpdu) == 118
    return bpdu


def spanning_tree():
    def llc(payload, vlan=b""):
        packet = bytes.fromhex("424203") + payload
        return (
            bytes.fromhex("0180c2000000 020000000001")
            + vlan
            + len(packet).to_bytes(2, "big")
            + packet
        )

    multiple = bytearray(mstp_bpdu())
    multiple[93:101] = bytes.fromhex("90000200000000aa")
    multiple[36:38] = bytes.fromhex("0060")
    multiple.extend(bytes.fromhex("3c 9002020000000004 000003e8 9040 12"))
    return [
        llc(bytes.fromhex("00000080")),
        llc(bytes.fromhex("0000 0000 01") + multiple[5:35]),
        llc(bytes.fromhex("0000 0202") + multiple[4:36]),
        llc(multiple, bytes.fromhex("8100 0064")),
    ]


def powerlink():
    return [
        bytes.fromhex(dst + " 020000000001 88ab " + data)
        for dst, data in [
            ("01111e000001", "01 ff f0 00 80 00 41424344 01000000 40420f0000000000"),
            ("020000000002", "03 02 f0 00 01 00 21 00 0400 01020304"),
            ("01111e000002", "04 ff 02 fd 01 00 12 00 0200 0506"),
            ("01111e000003", "05 ff f0 fd 00 00 02 02 20"),
            ("01111e000004", "06 f0 02 ff 01020304"),
        ]
    ]


def tpkt(tpdu):
    return b"\x03\x00" + (4 + len(tpdu)).to_bytes(2, "big") + tpdu


def cotp_handshake():
    params = bytes.fromhex("c102 0100 c202 0102 c001 0a")
    return [
        (True, tpkt(bytes.fromhex("11 e0 0000 1234 00") + params)),
        (False, tpkt(bytes.fromhex("11 d0 1234 5678 00") + params)),
    ]


def confirmed_mms():
    def variable(name):
        domain = ber(0xA1, ber(26, b"Station") + ber(26, name))
        return ber(0x30, ber(0xA0, domain))

    variables = ber(0xA0, variable(b"Meter") + variable(b"Status"))

    def pdu(tag, invoke, service, body):
        return ber(tag, ber(2, bytes([invoke])) + ber(service, body))

    return [
        (True, pdu(0xA0, 17, 0xA4, ber(0x80, b"\xff") + ber(0xA1, variables))),
        (False, pdu(0xA1, 17, 0xA4, ber(0xA1, ber(0x85, b"\xff\x7f") + ber(0x80, b"\x03")))),
        (
            True,
            pdu(0xA0, 18, 0xA5, variables + ber(0xA0, ber(0x86, b"\x12\x34") + ber(0x83, b"\xff"))),
        ),
        (False, pdu(0xA1, 18, 0xA5, ber(0x81, b"") + ber(0x80, b"\x03"))),
    ]


def session_mms(pdu):
    pdv = ber(0x30, ber(2, b"\x03") + ber(0xA0, pdu))
    return tpkt(bytes.fromhex("02 f0 80 01000100") + ber(0x61, pdv))


def presentation_connection():
    # One proposed context, MMS abstract syntax 1.0.9506.2.1, BER 2.1.1.
    ctx = ber(
        0x30,
        ber(2, b"\x03")
        + ber(6, bytes.fromhex("28ca220201"))
        + ber(0x30, ber(6, bytes.fromhex("5101"))),
    )
    cp = ber(0x31, ber(0xA0, ber(0x80, b"\x01")) + ber(0xA2, ber(0xA4, ctx)))
    user = (
        bytes.fromhex("0506130100160102 14020002 33020001 34020001") + bytes([0xC1, len(cp)]) + cp
    )
    return tpkt(bytes.fromhex("02 f0 80") + bytes([0x0D, len(user)]) + user)


def mms_packets():
    exchanges = (
        cotp_handshake()
        + [(True, presentation_connection())]
        + [(c, session_mms(pdu)) for c, pdu in confirmed_mms()]
    )
    return conversation_packets(exchanges, 102, False)


def s7_setup_packets():
    def setup(ros, size):
        fixed = bytes([0x32, ros]) + bytes.fromhex("0000 1122 0008 0000")
        errors = b"\x00\x00" if ros == 3 else b""
        return tpkt(
            bytes.fromhex("02 f0 80")
            + fixed
            + errors
            + bytes.fromhex("f0 00 0001 0002")
            + size.to_bytes(2, "big")
        )

    return conversation_packets(
        cotp_handshake() + [(True, setup(1, 480)), (False, setup(3, 240))], 102, False
    )


def mstp_services():
    return [
        bytes.fromhex("55ff 06 ff 02 0004 2a 0100 1008 bcf9"),
        bytes.fromhex("55ff 05 01 02 000d 22 0104 0003070c 0c00000001 1955 3ec5"),
        bytes.fromhex("55ff 06 01 02 0013 a1 0100 30070c 0c00000001 1955 3e 444239999a 3f 7574"),
    ]


def socketcan_packets():
    """Synthetic LINKTYPE_CAN_SOCKETCAN records with opaque data and padding."""
    return [
        bytes.fromhex("00000123 08 00 00 0b") + bytes(8),
        bytes.fromhex("81234567 0c 07 00 00") + bytes(64),
        bytes.fromhex("40000123 04 00 00 00") + bytes(8),
        bytes.fromhex("000007ff 08 01 00 00") + bytes(64),
    ]


def ptp_sync():
    return bytes.fromhex(
        "0002 002c 0700 0000 0000000000018000 00000000 "
        "020000fffe000001 0003 1234 00fe 000100000002 075bcd15"
    )


def ptp_messages():
    sync = ptp_sync()
    announce = bytes.fromhex(
        "0b02 0040 0700 003c 0000000000000000 00000000 "
        "020000fffe000001 0003 1235 0501 000000000000 00000000 "
        "0025 00 80 06 20 1234 81 020000fffe000002 0002 20"
    )
    return [
        packet(sync, "udp", src_port=319, dst_port=319),
        bytes.fromhex("011b19000000 020000000001 88f7")
        + sync[:1]
        + b"\x12"
        + sync[2:]
        + b"\x00\x00",
        packet(announce, "udp", src_port=320, dst_port=320),
    ]


def radio_packets():
    return [bytes.fromhex("6198 2a 3412 cdab 7856 7181"), bytes.fromhex("0200 2a e03b")]


def framing_capture(name, transport, body):
    if name == "smtp":
        return conversation([(True, body)], 25)
    if transport == "tcp":
        return tcp_capture(body)
    if name == "ptp":
        return pcap([packet(body, "udp", src_port=319, dst_port=319)])
    return pcap([packet(body, transport)])


def generated():
    """Every generated file by name, and the protocol inventory written beside them."""
    files = {}
    inventory = []
    for name, (variant, transport, body, feature) in examples().items():
        files[name + ".bin"] = body
        files[name + ".pcap"] = framing_capture(name, transport, body)
        inventory.append(
            {"protocol": name, "variant": variant, "transport": transport, "feature": feature}
        )
    for name, (body, link, _feature) in links().items():
        files[name + ".pcap"] = pcap([body], link)
    files["mms_presentation.pcap"] = pcap(mms_packets())
    files["s7_setup.pcap"] = pcap(s7_setup_packets())
    files["bacnet_mstp_services.pcap"] = pcap(mstp_services(), 165)
    files["socketcan.pcap"] = pcap(socketcan_packets(), 227)
    files["ptp_timing.pcap"] = pcap(ptp_messages())
    files["ieee802154.pcap"] = pcap(radio_packets(), 195)
    files["ieee802154_nofcs.pcap"] = pcap([f[:-2] for f in radio_packets()], 230)
    files["stp_variants.pcap"] = pcap(spanning_tree())
    files["powerlink_control.pcap"] = pcap(powerlink())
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
    # Depth renderings of narrow wire integers no other capture reaches: a
    # CIP Forward Open, its reply and connected address items; DNP3 Group 70
    # file objects; OPC UA numeric NodeIds, Variants, DataValue status and
    # DiagnosticInfo (decoded with --ua-security-none). Not protocols of their
    # own: no inventory rows.
    files["enip_cip_connection.pcap"] = enip_cip_connection()
    files["dnp3_file_status.pcap"] = dnp3_file_status()
    files["opcua_read.pcap"] = opcua_read()
    files["stp_mstp.bin"] = mstp_bpdu()
    files["inventory.json"] = (json.dumps(inventory, indent=2) + "\n").encode()
    return files, inventory


def main(argv=None):
    arguments = build.parser(__doc__).parse_args(argv)
    files, _ = generated()
    mode = build.Mode.CHECK if arguments.check else build.Mode.WRITE
    return build.store(DIRECTORY, files, mode, label="product fixtures")


if __name__ == "__main__":
    raise SystemExit(main())
