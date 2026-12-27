"""Original minimal fixtures; no network, external captures, or Rust encoder use.

    python3 -m scripts.make_semantic_fixtures [--check] [--output DIRECTORY]

Modbus FC15/16 request bytes follow the published V1.1b3 worked examples.
DNP3 payloads are explicit project subset cases, not IEEE certification vectors.
Existing files are never overwritten: a differing file is an error.
"""

import hashlib
import json
import struct
from pathlib import Path

from scripts import baseline_fixture, timeline_fixture
from scripts import fixture_builder as build
from scripts import transaction_search_fixture as search
from scripts.fixture_builder import ROOT
from scripts.fixture_builder import modbus_adu as adu

DIRECTORY = ROOT / "fixtures" / "semantics"
CLIENT = bytes([192, 0, 2, 1])
SERVER = bytes([192, 0, 2, 2])


def tcp(payload, seq, ack, flags, *, reverse=False, port=502):
    src, dst, sp, dp = CLIENT, SERVER, 41000, port
    if reverse:
        src, dst, sp, dp = dst, src, dp, sp
    segment = build.tcp(payload, src, dst, sp, dp, seq, ack, flags, window=32768)
    return build.ethernet(build.ipv4(segment, build.PROTOCOL_TCP, src, dst))


def pcap(packets):
    return build.pcap(packets, lambda index: (1700000000, index * 1000))


def handshake(port):
    return [
        tcp(b"", 1000, 0, 2, port=port),
        tcp(b"", 5000, 1001, 0x12, reverse=True, port=port),
        tcp(b"", 1001, 5001, 0x10, port=port),
    ]


def link(user, reverse=False):
    source, destination = (2, 1) if reverse else (1, 2)
    return build.dnp3_frame(user, source, destination, 0x44 if reverse else 0xC4)


def fixtures():
    result = {}
    for name, last in [("modbus_bits_valid", 1), ("modbus_bits_bad_padding", 0x81)]:
        request = adu(bytes.fromhex("0100000009"))
        response = adu(bytes([1, 2, 255, last]))
        packets = handshake(502) + [
            tcp(request, 1001, 5001, 0x18),
            tcp(response[5:], 5006, 1001 + len(request), 0x18, reverse=True),
            tcp(response[:5], 5001, 1001 + len(request), 0x18, reverse=True),
        ]
        result[name + ".pcap"] = pcap(packets)
    # One complete read followed by a partial ADU, either in its group or a sibling.
    request = adu(bytes.fromhex("0300090001"))
    response = adu(bytes.fromhex("03021234"))
    for name, tail in [("same", request[:8]), ("sibling", request[:7] + bytes([4]))]:
        result[f"modbus_partial_{name}.pcap"] = pcap(
            handshake(502)
            + [
                tcp(request, 1001, 5001, 0x18),
                tcp(response, 5001, 1001 + len(request), 0x18, reverse=True),
                tcp(tail, 1001 + len(request), 5001 + len(response), 0x18),
            ]
        )
    complete = handshake(502) + [
        tcp(request, 1001, 5001, 0x18),
        tcp(response, 5001, 1001 + len(request), 0x18, reverse=True),
    ]
    repeated = tcp(request, 1013, 5012, 0x18)
    result["modbus_generation_overlap.pcap"] = pcap(
        complete
        + [
            # What follows can be a late packet of the connection that was reset, or belong to
            # one of which only the SYN was captured.
            tcp(b"", 5012, 0, 4, reverse=True),
            tcp(b"", 1012, 0, 2),
            repeated,
            # Distant sequence anchors establish an unaffected successor generation.
            tcp(b"", 1000000000, 0, 2),
            tcp(b"", 2000000000, 1000000001, 0x12, reverse=True),
            tcp(request, 1000000001, 2000000001, 0x18),
            tcp(response, 2000000001, 1000000013, 0x18, reverse=True),
        ]
    )
    read_write = adu(bytes.fromhex("17abcd000200070001029abc"))
    registers = adu(bytes.fromhex("170412345678"))
    result["modbus_fc23_split.pcap"] = pcap(
        handshake(502)
        + [
            tcp(read_write[:9], 1001, 5001, 0x18),
            tcp(read_write[9:], 1010, 5001, 0x18),
            tcp(registers[:10], 5001, 1001 + len(read_write), 0x18, reverse=True),
            tcp(registers[10:], 5011, 1001 + len(read_write), 0x18, reverse=True),
        ]
    )
    # Separate transaction IDs keep every expected disagreement independent.
    mixed = handshake(502)
    seq = [1001, 5001]
    page = "2b0e0101000003000141010142020143"
    for tx, observations in enumerate(
        [
            [(0, "1000010001021234"), (1, "1000020001")],
            [(0, "1509060001000200011234"), (1, "1509060001000200011235")],
            [(0, "2b0e0100"), (1, page.replace("2b0e01", "2b0e02"))],
            [(0, "2b0e0101"), (1, page)],
            [(0, "2b0e0107"), (1, page)],
            [(0, "2b0e0100"), (0, "2b0d00"), (1, "2b0d00"), (1, page)],
            [(0, "2b0e0100"), (0, "2b0d00"), (1, "ab01")],
            [(0, "2b0e0100"), (0, "2b0d00"), (1, page)],
        ],
        1,
    ):
        for side, pdu in observations:
            wire = struct.pack("!H", tx) + adu(bytes.fromhex(pdu))[2:]
            if tx == 8 and pdu == "2b0d00":
                wire = wire[:-1]
            mixed.append(tcp(wire, seq[side], seq[1 - side], 0x18, reverse=bool(side)))
            seq[side] += len(wire)
    result["modbus_interleaved.pcap"] = pcap(mixed)
    device = adu(bytes.fromhex("2b0e0100"))
    opaque = adu(bytes.fromhex("2b0d"))
    result["modbus_mei_exception_reuse.pcap"] = pcap(
        handshake(502)
        + [
            tcp(opaque, 1001, 5001, 0x18),
            tcp(device, 1001 + len(opaque), 5001, 0x18),
            tcp(
                adu(bytes.fromhex("ab01")),
                5001,
                1001 + len(opaque) + len(device),
                0x18,
                reverse=True,
            ),
        ]
    )
    req = link(bytes.fromhex("c0c0010101000009"))
    rsp = link(bytes.fromhex("c0c081000001010000094d03"), True)
    base = handshake(20000) + [tcp(req, 1001, 5001, 0x18, port=20000)]
    for mode in ("valid", "gap", "conflict"):
        tail_start = 11 if mode == "gap" else 10
        packets = base + [
            tcp(
                rsp[tail_start:], 5001 + tail_start, 1001 + len(req), 0x18, reverse=True, port=20000
            ),
            tcp(rsp[:10], 5001, 1001 + len(req), 0x18, reverse=True, port=20000),
        ]
        if mode == "valid":
            packets.append(tcp(rsp[:10], 5001, 1001 + len(req), 0x18, reverse=True, port=20000))
        elif mode == "conflict":
            bad = bytearray(rsp[:10])
            bad[8] ^= 1
            packets.append(tcp(bytes(bad), 5001, 1001 + len(req), 0x18, reverse=True, port=20000))
        result["dnp3_split_" + mode + ".pcap"] = pcap(packets)
    # An in-order DNP3 read and response whose response link frame is split
    # between the two octets of the internal indications (IIN1 0x90, IIN2 0x08):
    # link octets 0-13 end with IIN1, link octets 14.. start with IIN2. A
    # rotation between the two response segments puts one IIN octet in each file.
    iin = link(bytes.fromhex("c0c081900801010000094d03"), True)
    iin_split = 14
    result["dnp3_iin_split.pcap"] = pcap(
        handshake(20000)
        + [
            tcp(req, 1001, 5001, 0x18, port=20000),
            tcp(iin[:iin_split], 5001, 1001 + len(req), 0x18, reverse=True, port=20000),
            tcp(
                iin[iin_split:],
                5001 + iin_split,
                1001 + len(req),
                0x18,
                reverse=True,
                port=20000,
            ),
        ]
    )
    # Multi-frame IEC 104 session on port 2404: STARTDT act/con, C_IC_NA_1
    # interrogation act/actcon/response/actterm, C_SC_NA_1 command act/actcon,
    # M_ST_NA_1 step position, M_BO_NA_1 bitstring, M_ME_TF_1 float32+CP56,
    # S-frame ack, and TESTFR act/con.
    iec_packets = handshake(2404)
    iec_seq = [1001, 5001]
    iec_frames = [
        (0, bytes.fromhex("680407000000")),  # STARTDT act
        (1, bytes.fromhex("68040b000000")),  # STARTDT con
        # C_IC_NA_1 (type 100), COT=6 (act), CA=1, IOA=0, QOI=20
        (0, bytes.fromhex("680e0000000064010600010000000014")),
        # C_IC_NA_1, COT=7 (actcon)
        (1, bytes.fromhex("680e0000020064010700010000000014")),
        # M_SP_NA_1 (type 1), SQ=1 count=2, COT=20, CA=1, IOA=100, vals=[0x01, 0x00]
        (1, bytes.fromhex("680f020002000182140001006400000100")),
        # C_IC_NA_1, COT=10 (actterm)
        (1, bytes.fromhex("680e0400020064010a00010000000014")),
        # C_SC_NA_1 (type 45), COT=6 (act), CA=1, IOA=500, SCO=0x01
        (0, bytes.fromhex("680e020006002d0106000100f4010001")),
        # C_SC_NA_1, COT=7 (actcon)
        (1, bytes.fromhex("680e060004002d0107000100f4010001")),
        # M_ST_NA_1 (type 5), COT=3 (spont), CA=1, IOA=200, VTI=0xff (-1, transient), QDS=0
        (1, bytes.fromhex("680f08000400050103000100c80000ff00")),
        # M_BO_NA_1 (type 7), COT=3, CA=1, IOA=201, BSI=0x01020304, QDS=0
        (1, bytes.fromhex("68120a000400070103000100c900000403020100")),
        # M_ME_TF_1 (type 36), COT=3, CA=1, IOA=202, float=1.0 (0000803f), QDS=0, CP56Time2a
        (1, bytes.fromhex("68190c000400240103000100ca00000000803f00e8030a0c05061a")),
        # S-frame ack
        (0, bytes.fromhex("680401000e00")),
        # TESTFR act / con
        (0, bytes.fromhex("680443000000")),
        (1, bytes.fromhex("680483000000")),
    ]
    for side, apdu in iec_frames:
        iec_packets.append(
            tcp(apdu, iec_seq[side], iec_seq[1 - side], 0x18, reverse=bool(side), port=2404)
        )
        iec_seq[side] += len(apdu)
    result["iec104_session.pcap"] = pcap(iec_packets)
    # IEC 104 evidence that must not pair: a C_SC_NA_1 activation framed whole
    # but missing its command octet, its full confirmation, and a client APDU
    # cut off at the end of the capture.
    cut_packets = handshake(2404)
    cut_seq = [1001, 5001]
    cut_frames = [
        (0, bytes.fromhex("680407000000")),  # STARTDT act
        (1, bytes.fromhex("68040b000000")),  # STARTDT con
        # C_SC_NA_1 act, CA=1, IOA=500; the SCO octet is missing.
        (0, bytes.fromhex("680d000000002d0106000100f40100")),
        # C_SC_NA_1 actcon, CA=1, IOA=500, SCO=0x01
        (1, bytes.fromhex("680e000002002d0107000100f4010001")),
        # The first four octets of a 16-octet APDU.
        (0, bytes.fromhex("680e0200")),
    ]
    for side, apdu in cut_frames:
        cut_packets.append(
            tcp(apdu, cut_seq[side], cut_seq[1 - side], 0x18, reverse=bool(side), port=2404)
        )
        cut_seq[side] += len(apdu)
    result["iec104_incomplete.pcap"] = pcap(cut_packets)
    return result


def cases():
    # Expected named field values are immutable assertions, not copied tool output.
    raw = [
        ("dnp-read", "dnp3", "read", "3c02063c03063c0406", "decoded_subset", [], []),
        (
            "dnp-packed",
            "dnp3",
            "response",
            "01010000094d03",
            "decoded_subset",
            [("value", 0, True), ("value", 1, False), ("point_index", 9, "9")],
            [],
        ),
        (
            "dnp-counter",
            "dnp3",
            "response",
            "14020702010a00011400",
            "decoded_subset",
            [("value", 0, "10"), ("value", 1, "20")],
            [],
        ),
        (
            "dnp-duplicate-index",
            "dnp3",
            "response",
            "1402170205010a0005011400",
            "decoded_subset",
            [("point_index", 0, "5"), ("point_index", 1, "5"), ("value", 1, "20")],
            [],
        ),
        (
            "dnp-signed",
            "dnp3",
            "response",
            "1e0100010201feffffff0100000080",
            "decoded_subset",
            [("value", 0, "-2"), ("value", 1, "-2147483648")],
            [],
        ),
        (
            "dnp-float-bits",
            "dnp3",
            "response",
            "1e05000001010100c07f0100000080",
            "decoded_subset",
            [("value", 0, "7fc00001"), ("value", 1, "80000000")],
            [],
        ),
        (
            "dnp-relative",
            "dnp3",
            "response",
            "0203170104813412",
            "decoded_subset",
            [("time", 0, 4660)],
            [],
        ),
        ("dnp-unknown", "dnp3", "response", "63630701010200000081", "unsupported", [], []),
        (
            "dnp-truncated",
            "dnp3",
            "response",
            "14020702010a0001",
            "incomplete",
            [("value", 0, "10")],
            [],
        ),
        ("dnp-inverted", "dnp3", "response", "0102000807", "rejected", [], []),
        (
            "modbus-fc15-example",
            "modbus",
            "request",
            "0f0013000a02cd01",
            "decoded_subset",
            [
                ("starting_address_zero_based", 0, "19"),
                ("quantity", 0, "10"),
                ("address_zero_based", 9, "28"),
            ],
            [],
        ),
        (
            "modbus-fc16-example",
            "modbus",
            "request",
            "100001000204000a0102",
            "decoded_subset",
            [("register_u16", 0, "10"), ("register_u16", 1, "258")],
            [],
        ),
        (
            "modbus-read",
            "modbus",
            "request",
            "030000007d",
            "decoded_subset",
            [("quantity", 0, "125")],
            [],
        ),
        ("modbus-read-over", "modbus", "request", "030000007e", "rejected", [], []),
        (
            "modbus-register-response",
            "modbus",
            "response",
            "0304000a0102",
            "decoded_subset",
            [("register_u16", 0, "10"), ("register_u16", 1, "258")],
            ["address_zero_based"],
        ),
        (
            "modbus-bit-response",
            "modbus",
            "response",
            "0102ffff",
            "decoded_subset",
            [("packed_lsb_first", 0, "255")],
            ["value", "address_zero_based"],
        ),
        (
            "modbus-exception",
            "modbus",
            "response",
            "8302",
            "decoded_subset",
            [("exception_code", 0, "2")],
            [],
        ),
        (
            "modbus-mask-write",
            "modbus",
            "request",
            "16000100ff0100",
            "decoded_subset",
            [("address_zero_based", 0, "1"), ("and_mask", 0, "255"), ("or_mask", 0, "256")],
            [],
        ),
        ("modbus-unsupported", "modbus", "request", "0700", "unsupported", [], []),
    ]
    out = []
    for ident, protocol, context, hex_data, status, fields, absent in raw:
        payload = bytes.fromhex(hex_data)
        if protocol == "modbus":
            payload = adu(payload)
        out.append(
            dict(
                id=ident,
                protocol=protocol,
                context=context,
                path=ident + ".bin",
                bytes=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
                hex=payload.hex(),
                expected=dict(
                    status=status,
                    fields=[dict(name=n, ordinal=i, value=v) for n, i, v in fields],
                    absent_fields=absent,
                ),
                basis="modbus-v1.1b3"
                if protocol == "modbus"
                else "dnp3-project-subset-cross-checked-reference",
                normative_review="NOT_RUN",
            )
        )
    return out


def generated():
    """Every generated file by name, and the manifest that describes them."""
    values = fixtures()
    capture, answers = search.generate()
    values[search.NAME + ".pcap"] = capture
    values[search.NAME + ".expected.json"] = (json.dumps(answers, indent=2) + "\n").encode()
    values.update(timeline_fixture.files())
    values.update(baseline_fixture.files())
    cases_list = cases()
    for case in cases_list:
        values[case["path"]] = bytes.fromhex(case["hex"])
    manifest = dict(
        schema="pcap-evidence.semantic-cases.v1",
        cases=cases_list,
        captures=[
            dict(path=n, bytes=len(d), sha256=hashlib.sha256(d).hexdigest())
            for n, d in values.items()
            if n.endswith(".pcap")
        ],
        rights="original synthetic test bytes; MIT project license",
        source="scripts/make_semantic_fixtures.py",
        qualified=False,
    )
    values["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    return values, manifest


def write(destination):
    """Create the fixtures; refuse to replace a file that holds different bytes."""
    values, manifest = generated()
    for name, data in values.items():
        build.write_new_or_same(Path(destination) / name, data)
    return manifest


def main(argv=None):
    parser = build.parser(__doc__)
    parser.add_argument("--output", type=Path, default=DIRECTORY)
    arguments = parser.parse_args(argv)
    values, _ = generated()
    mode = build.Mode.CHECK if arguments.check else build.Mode.CREATE
    return build.store(arguments.output, values, mode, owned=(".",), label="semantic fixtures")


if __name__ == "__main__":
    raise SystemExit(main())
