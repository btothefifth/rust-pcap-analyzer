"""Synthetic Modbus observations and independent expected register answers.

The requested .pcap filename contains PCAPNG. The timeline uses tenths of
nanoseconds to exercise null Unix nanoseconds without rounding. The companion
contains Simple Packet Blocks, which cannot be written by the session exporter.
"""

import hashlib
import json
import struct

from scripts import fixture_builder as build

NAME = "modbus_setpoint_timeline"
SECOND = 10**9
START = 1_700_000_000 * SECOND
CHANGE = START + 15 * SECOND
CLIENT = bytes([192, 0, 2, 1])
SERVER = bytes([192, 0, 2, 2])


def field(name, address, unit="psi", scalar="u16", denominator=100):
    return dict(
        name=name,
        address=address,
        type=scalar,
        word_order=["0"] if scalar == "u16" else ["1", "0"],
        swap_bytes_in_word=False,
        scale_numerator="1",
        scale_denominator=str(denominator),
        offset_numerator="0",
        offset_denominator="1",
        unit=unit,
    )


def model():
    def interval(start, end):
        return dict(start_unix_ns=str(start), end_unix_ns=str(end))

    def version(unit, identifier, version="1", validity="all_time", *, holding=None, **scope):
        pattern = dict(capture_point="*", interface="*", vlans="*", tunnel_path="*")
        return dict(
            identifier=identifier,
            version=version,
            server=dict(address="192.0.2.2", port=502),
            unit_id=unit,
            scope=pattern | scope,
            validity=validity,
            holding=holding
            or [
                field("setpoint", 100),
                field("command", 7),
                field("counter", 110, "cycles", "u32", 1),
            ],
            input=[field("pressure", 200)],
        )

    return dict(
        schema="pcap-evidence.register-model.v2",
        maps=[
            version(1, "pump", "1", interval(START, CHANGE)),
            version(1, "pump", "2", interval(CHANGE, CHANGE + SECOND * 100)),
            version(2, "fallback"),
            version(2, "expired", validity=interval(START - SECOND, START), capture_point="local"),
            version(3, "ambiguous-point", capture_point="local"),
            version(3, "ambiguous-vlan", vlans=[]),
            version(
                4,
                "partial",
                holding=[
                    field("wide", 100, "rpm", "ieee754_binary32", 1),
                    field("head", 102),
                    field("temperature", 103, "degC", denominator=10),
                ],
            ),
            version(5, "permanent"),
        ],
    )


class Capture:
    def __init__(self):
        self.raw = bytearray(build.pcapng_section_header("<"))
        idb = struct.pack("<HHI", 1, 0, 65535) + build.pcapng_option(9, bytes([10])) + bytes(4)
        self.raw.extend(build.pcapng_block(1, idb))
        self.absent = self.raw.copy()
        self.packets = []
        self.answers = {}
        self.flows = {}
        self.now = START

    def packet(self, name, side, flags, data=b"", *, untimed=False, fine=False, repeat=False):
        port, seq = self.flows[name]
        src, dst, sp, dp = CLIENT, SERVER, port, 502
        if side:
            src, dst, sp, dp = dst, src, dp, sp
        start = seq[side] - (len(data) if repeat else 0)
        tcp = build.tcp(
            data, src, dst, sp, dp, start, seq[1 - side] if flags & 16 else 0, flags, window=32768
        )
        frame = build.ethernet(build.ipv4(tcp, build.PROTOCOL_TCP, src, dst))
        if not repeat:
            seq[side] += len(data) + int(bool(flags & 3))
        ticks = self.now * 10 + int(untimed or fine)
        head = struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(frame), len(frame))
        record = build.pcapng_block(6, head + frame)
        self.raw.extend(record)
        self.absent.extend(
            build.pcapng_block(3, struct.pack("<I", len(frame)) + frame) if untimed else record
        )
        self.packets.append(
            dict(
                flow=name,
                unix_ns=None if untimed or fine else str(self.now),
                sha256=hashlib.sha256(frame).hexdigest(),
            )
        )
        self.now += 1_000_000
        return str(len(self.packets))

    def start(self, name):
        self.flows[name] = (42000 + len(self.flows), [1000, 5000])
        self.packet(name, 0, 2)
        self.packet(name, 1, 18)
        self.packet(name, 0, 16)

    def end(self, name):
        self.packet(name, 0, 17)
        self.packet(name, 1, 17)
        self.packet(name, 0, 16)

    def exchange(self, flow, label, req, rsp, *, unit=1, answer=None, absent=None, fine=False):
        tid = len(self.answers) + 1
        frames = []
        for side, raw in enumerate((req, rsp)):
            if not raw:
                frames.append(None)
                continue
            adu = build.modbus_adu(bytes.fromhex(raw), tid, unit)
            frames.append(
                self.packet(flow, side, 24, adu, untimed=absent == side, fine=fine and side == 0)
            )
            if label == "cross" and side == 0:
                self.now = CHANGE
            if flow == "conflict":
                self.packet(flow, side, 24, adu[:-1] + bytes([adu[-1] ^ 1]), repeat=True)
        self.answers[label] = dict(
            flow=flow, tid=tid, unit=unit, request=frames[0], response=frames[1], expected=answer
        )


def files():
    c = Capture()
    c.start("setpoint")
    read = "0300640001"
    write = "06006409c4"
    c.exchange("setpoint", "prior", read, "030207d0", answer=[100, 2000, 20])
    c.exchange("setpoint", "set", write, write, answer=[100, 2500, 25])
    for index, name in enumerate(("before", "gap", "after")):
        c.now = START + (index * 3 + 1) * SECOND
        c.start(name)
        for i in range(4):
            if name == "gap" and i == 2:
                # Two unobserved exchanges leave known byte edges in each direction.
                c.flows[name][1][0] += 2 * 12
                c.flows[name][1][1] += 2 * 11
                c.now += SECOND
            value = [2311, 2512, 1975, 2301][i] + index
            c.exchange(
                name,
                name + str(i),
                "0400c80001",
                f"0402{value:04x}",
                answer="transport_discontinuity" if name == "gap" else [200, value],
            )
            c.now += 100_000_000
        c.end(name)
    c.exchange("setpoint", "readback", read, "030209c4", answer=[100, 2500, 25])
    c.end("setpoint")
    c.start("conflict")
    c.exchange("conflict", "disagree", write, None, answer="conflicting_capture_bytes")
    c.end("conflict")
    c.start("other")

    def other(*args, **kw):
        c.exchange("other", *args, **kw)

    other("unpaired", None, "030207d0", answer="address_not_established")
    other("short", "0300640002", "030207d0", answer="inconsistent_response")
    other("fc23", "170064000100070001020bb8", "170209c4", answer=[[7, 3000], [100, 2500]])
    other("multiple", "10006e00020400020001", "10006e0002", answer=[110, 65538])
    other("rejected", "0600070005", "8602", answer="write_rejected")
    other("expired", read, "030209c4", unit=2, answer="no_map_version")
    other("ambiguous", read, "030209c4", unit=3, answer="map_scope_ambiguous")
    other(
        "partial",
        "0300650003",
        "03060001123400fa",
        unit=4,
        answer=["model_field_not_fully_observed", 4660, 250],
    )
    other("unanswered", "0600070003", None, unit=5, answer="write_unconfirmed")
    # Bracket the exact half-open boundary with a response at end - 1 ns
    # and the next version's request at end. The crossing ADU straddles both.
    c.now = CHANGE - 1_000_001
    other("before_change", read, "030209c4", answer="1")
    c.now = CHANGE - 1
    other("cross", read, "030209c4", answer="map_version_changed_within_transaction")
    c.now = CHANGE
    other("after_change", read, "030209c4", answer="2")
    c.end("other")
    for name in ("untimed", "permanent", "fine"):
        c.start(name)
        c.exchange(
            name,
            name + "-write",
            write,
            None,
            unit=5 if name == "permanent" else 1,
            absent=None if name == "fine" else 0,
            fine=name == "fine",
            answer="25" if name == "permanent" else "map_time_unknown",
        )
        if name == "untimed":
            c.exchange(
                name, "untimed-read", read, "030209c4", absent=1, answer="address_not_established"
            )
        c.end(name)
    raw = bytes(c.raw)
    oracle = dict(
        capture=NAME + ".pcap",
        format="pcapng",
        sha256=hashlib.sha256(raw).hexdigest(),
        packets=c.packets,
        exchanges=c.answers,
    )
    return {
        NAME + ".pcap": raw,
        NAME + ".untimed.pcapng": bytes(c.absent),
        NAME + ".expected.json": (json.dumps(oracle, indent=2) + "\n").encode(),
        NAME + ".map.json": (json.dumps(model(), indent=2) + "\n").encode(),
    }
