"""Passive ICMPv6 wire metadata on five synthetic documentation examples."""

import struct
from ipaddress import IPv6Address

from scripts.product_fixtures import checksum
from scripts.wire_comparison import Profile


def _packet(kind, source, destination, body):
    src = IPv6Address(source).packed
    dst = IPv6Address(destination).packed
    message = struct.pack("!BBH", kind, 0, 0) + body
    pseudo = src + dst + struct.pack("!I3xB", len(message), 58)
    message = message[:2] + struct.pack("!H", checksum(pseudo + message)) + body
    ethernet = bytes.fromhex("02000000000202000000000186dd")
    ip = struct.pack("!IHBB", 6 << 28, len(message), 58, 255) + src + dst
    return ethernet + ip + message


def packets():
    station = "fe80::2"
    router = "fe80::1"
    target = IPv6Address(router).packed
    source_ll = bytes.fromhex("0101 020000000002")
    target_ll = bytes.fromhex("0201 020000000001")
    return [
        _packet(133, station, router, bytes(4) + source_ll),
        _packet(
            134,
            router,
            station,
            struct.pack("!BBHII", 64, 0x80, 1800, 30000, 1000) + bytes.fromhex("05010000000005dc"),
        ),
        _packet(135, station, router, bytes(4) + target + source_ll),
        _packet(136, router, station, bytes.fromhex("e0000000") + target + target_ll),
        _packet(
            137,
            router,
            station,
            bytes(4) + IPv6Address("fe80::3").packed + IPv6Address("2001:db8::42").packed,
        ),
    ]


def fields(data):
    m = data["metadata"]
    nd = m["neighbor_discovery"]
    kind = int(m["type"])
    result = {"icmpv6.type": kind, "icmpv6.code": int(m["code"])}
    if nd["options"]:
        (option,) = nd["options"]
        result["icmpv6.opt.type"] = int(option["type"])
        result["icmpv6.opt.length"] = int(option["length_bytes"]) // 8
    if kind == 134:
        result.update(
            {
                "icmpv6.nd.ra.cur_hop_limit": int(nd["current_hop_limit"]),
                "icmpv6.nd.ra.flag.m": str(nd["managed"]),
                "icmpv6.nd.ra.flag.o": str(nd["other_configuration"]),
                "icmpv6.nd.ra.router_lifetime": int(nd["router_lifetime_seconds"]),
                "icmpv6.nd.ra.reachable_time": int(nd["reachable_time_ms"]),
                "icmpv6.nd.ra.retrans_timer": int(nd["retrans_timer_ms"]),
                "icmpv6.opt.mtu": int(option["mtu"]),
            }
        )
    if kind in (135, 136, 137):
        tag = {135: "ns", 136: "na", 137: "rd"}[kind]
        result[f"icmpv6.nd.{tag}.target_address"] = nd["target_address"]
    if kind == 136:
        result.update(
            {
                "icmpv6.nd.na.flag.r": str(nd["router"]),
                "icmpv6.nd.na.flag.s": str(nd["solicited"]),
                "icmpv6.nd.na.flag.o": str(nd["override"]),
            }
        )
    if kind == 137:
        result["icmpv6.rd.na.destination_address"] = nd["destination_address"]
    return result


DISCOVERY = Profile(packets, fields, range(1, 6), 32)
