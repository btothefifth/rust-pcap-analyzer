"""Check selected public wire fields on a tiny synthetic capture with the product and TShark."""

import argparse
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from scripts import fixture_builder as build
from scripts.demo import require
from scripts.product_fixtures import packet, pcap

REQUEST = bytes.fromhex("23 00 06 ec") + bytes(36) + bytes.fromhex("e9621a11 45670001")
ANSWER = (
    bytes.fromhex("24 02 06 ea 00010000 00000080 c0000201 e9621a00 00000000")
    + REQUEST[-8:]
    + bytes.fromhex("e9621a11 45670002 e9621a11 45670003")
)


def ipv6_udp(payload, src_port=547, dst_port=546):
    src = bytes.fromhex("20010db8000000000000000000000001")
    dst = bytes.fromhex("20010db8000000000000000000000002")
    udp = build.udp(payload, src, dst, src_port, dst_port)
    return build.ethernet(struct.pack("!IHBB", 6 << 28, len(udp), 17, 64) + src + dst + udp, 0x86DD)


def fixtures():
    ack = bytearray(240)
    ack[:8] = bytes.fromhex("02010600 11121314")
    ack[16:20] = bytes([192, 0, 2, 80])
    ack[236:] = bytes.fromhex("63825363 350105 3604c0000201 330400000e10 0604c0000207 ff")
    reply = bytes.fromhex(
        "07 011223 0003 0028 00000019 00000005 00000009"
        "0005 0018 20010db8000000000000000000000077 0000000a 00000014"
    )
    negotiation = bytes.fromhex(
        "ef 00000000 08 0102030405060708 08 1112131415161718 00000001 6b3343cf"
    )
    return [
        packet(REQUEST, "udp", dst_port=123),
        packet(ANSWER, "udp", dst_port=123, reverse=True),
        packet(bytes(ack), "udp", src_port=67, dst_port=68),
        ipv6_udp(reply),
        packet(negotiation, "udp", src_port=443, dst_port=44678),
    ]


def analyze(binary, root, packets):
    source = root / "services.pcap"
    source.write_bytes(pcap(packets))
    result = subprocess.check_output(
        [
            binary,
            "analyze",
            source,
            "--max-source-bytes",
            "65536",
            "--max-output-bytes",
            "1048576",
            "--max-packets",
            "16",
            "--strict-checksums",
        ],
        timeout=10,
    )
    return [json.loads(line)["event"] for line in result.splitlines()]


def fields(events):
    names = ("ntp", "ntp", "dhcp", "dhcpv6", "quic")
    messages = [r for r in events if r["kind"] == "protocol.message" and r["protocol"] in names]
    require(tuple(r["protocol"] for r in messages) == names, "services", "message order")
    request, answer, dhcp, dhcp6, quic = (r["data"] for r in messages)
    v4 = {item["code"]: item["value"] for item in dhcp["options"]}
    identity = dhcp6["options"][0]["value"]
    lease = identity["options"][0]["value"]
    return [
        *[
            {
                "ntp.flags.vn": d["version"],
                "ntp.flags.mode": d["mode"],
                "ntp.stratum": d["stratum"],
                "ntp.ppoll": int(d["poll_exponent"]),
                "ntp.precision": int(d["precision_exponent"]),
            }
            for d in (request, answer)
        ],
        {
            "dhcp.id": dhcp["transaction_id"],
            "dhcp.ip.your": dhcp["your_address"],
            "dhcp.option.dhcp": v4[53]["message_type"],
            "dhcp.option.ip_address_lease_time": v4[51]["lease_seconds"],
            "dhcp.option.domain_name_server": v4[6]["addresses"][0],
        },
        {
            "dhcpv6.msgtype": dhcp6["type"],
            "dhcpv6.xid": dhcp6["transaction_id"],
            "dhcpv6.iaid.t1": identity["renewal_seconds"],
            "dhcpv6.iaid.t2": identity["rebinding_seconds"],
            "dhcpv6.iaaddr.ip": lease["address"],
            "dhcpv6.iaaddr.pref_lifetime": lease["preferred_seconds"],
            "dhcpv6.iaaddr.valid_lifetime": lease["valid_seconds"],
        },
        {
            "quic.version": quic["version"],
            "quic.supported_version": quic["packets"][0]["supported_versions"],
            "quic.dcid": quic["destination_cid"],
            "quic.scid": quic["source_cid"],
        },
    ]


def compare(binary, tshark, directory):
    packets = fixtures()
    rows = fields(analyze(binary, directory, packets))
    names = list(dict.fromkeys(k for row in rows for k in row))
    selectors = [part for name in names for part in ("-e", name)]
    output = subprocess.check_output(
        [
            tshark,
            "-n",
            "-r",
            "-",
            "-c",
            "5",
            "-d",
            "udp.port==443,quic",
            "-T",
            "fields",
            *selectors,
        ],
        input=pcap(packets),
        timeout=15,
    ).decode()
    for frame, (line, expected) in enumerate(zip(output.splitlines(), rows, strict=True), 1):
        actual = dict(zip(names, line.split("\t"), strict=True))
        for name, value in expected.items():
            observed = actual[name]
            if isinstance(value, int):
                observed = int(observed, 0)
            elif isinstance(value, list):
                observed = [int(v, 0) for v in observed.split(",")]
            require(
                value == observed,
                "comparison",
                f"{frame} {name}: native {value!r}, tshark {observed!r}",
            )
    return {
        "frames": len(rows),
        "fields_matched": sum(len(r) for r in rows),
        "quic_dispatch": "udp.port==443,quic",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", type=Path, required=True)
    parser.add_argument("--tshark", default="tshark")
    parser.add_argument("--scratch", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.scratch) as temp:
        print(json.dumps(compare(args.product, args.tshark, Path(temp))))
