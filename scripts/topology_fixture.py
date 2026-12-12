"""Generate the two-observer graph fixture with python3 -m scripts.topology_fixture."""

import json
from hashlib import sha256
from ipaddress import IPv4Address
from pathlib import Path
from struct import pack

from scripts import fixture_builder as build
from scripts.make_rotated_fixtures import declaration, sized

ROOT = Path(__file__).resolve().parents[1] / "fixtures/topology"
POINTS = ("alpha", "bravo")
START = 1_700_000_000
CLIENT, NAT = "192.0.2.1", "192.0.2.2"
# One connection each second. Ports are unique so the fixture can serve as
# an independent oracle even when the ledger rotates a TCP generation.
FLOWS = {
    "nat_1": (CLIENT, NAT, 10, 1),
    "nat_2": (CLIENT, NAT, 10, 2),
    "other_vlan": (CLIENT, NAT, 20, 1),
    "normal": (CLIENT, "192.0.2.3", 10, None),
    "simultaneous": (CLIENT, "192.0.2.4", 10, None),
    "midstream": (CLIENT, "192.0.2.5", 10, None),
    "late_syn": (CLIENT, "192.0.2.6", 10, None),
    "reused": (CLIENT, "192.0.2.3", 10, None),
    "forward": (CLIENT, "192.0.2.7", 10, None),
    "reverse": ("192.0.2.7", CLIENT, 10, None),
    "udp": (CLIENT, "192.0.2.8", 10, None),
}


def port(name):
    return 41000 + list(FLOWS).index(name)


def interval(name):
    start = (START + list(FLOWS).index(name)) * 1_000_000_000
    return [str(start), str(start + 1_000_000_000)]


def _packets(name, client, server, vlan, unit):
    src, dst = IPv4Address(client).packed, IPv4Address(server).packed
    sp, dp = port(name), 502

    def packet(data, reverse=False, protocol=build.PROTOCOL_TCP):
        a, b = (dst, src) if reverse else (src, dst)
        ip = build.ipv4(data, protocol, a, b)
        return build.ethernet(pack("!HH", vlan, build.ETHERTYPE_IPV4) + ip, 0x8100)

    def tcp(seq, ack, flags, data=b"", reverse=False):
        endpoints = (dst, src, dp, sp) if reverse else (src, dst, sp, dp)
        return packet(build.tcp(data, *endpoints, seq, ack, flags, window=32768), reverse)

    if name == "udp":
        yield packet(build.udp(b"test", src, dst, sp, dp), protocol=build.PROTOCOL_UDP)
        return
    if name in ("midstream", "late_syn"):
        yield tcp(1001, 5001, 0x18, b"x")
        if name == "late_syn":
            yield tcp(1000, 5001, 0x12)
        return
    yield tcp(1000, 0, 0x02)
    if name == "simultaneous":
        yield tcp(5000, 0, 0x02, reverse=True)
    yield tcp(5000, 1001, 0x12, reverse=True)
    yield tcp(1001, 5001, 0x10)
    if unit is not None:
        adu = build.modbus_adu(bytes.fromhex("06 0005 0017"), 100, unit)
        yield tcp(1001, 5001, 0x18, adu)
        yield tcp(5001, 1001 + len(adu), 0x18, adu, True)


def generate():
    packets, clock = [], []
    for i, (name, values) in enumerate(FLOWS.items()):
        for j, frame in enumerate(_packets(name, *values)):
            packets.append(frame)
            clock.append((START + i, j * 1000))
    raw = build.pcap(packets, clock.__getitem__)
    files = {"1.pcap": raw}
    for point in POINTS:
        chain = declaration(f"topology-{point}", [raw])
        header = chain["header"]
        header["capture_point"] = point
        wire = b"pcap-evidence.capture-chain.header.v1\0" + sized(point.encode())
        wire += bytes.fromhex(header["epoch"]) + pack("<I", len(header["interfaces"]))
        for iface in header["interfaces"]:
            wire += pack("<IIB", iface["id"], iface["link_type"], 0)
        header["sha256"] = sha256(wire).hexdigest()
        files[f"{point}.json"] = (json.dumps(chain, indent=2) + "\n").encode()
    return files


if __name__ == "__main__":
    ROOT.mkdir(exist_ok=True)
    for name, data in generate().items():
        (ROOT / name).write_bytes(data)
