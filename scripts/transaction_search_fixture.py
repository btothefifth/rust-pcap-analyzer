"""A small transaction-search oracle specified independently of the analyzers."""

import hashlib
import struct

from scripts import fixture_builder as build

NAME = "modbus_transaction_search"
CLIENT = "192.0.2.1"
SERVER = "192.0.2.2"
START = 1_700_000_000
# Ethernet including one 802.1Q tag, IPv4 and TCP, all without options.
ADU = 18 + 20 + 20


def _ip(address):
    return bytes(map(int, address.split(".")))


def _flow(client_port, server, port, vlan, request, response, name):
    def segment(seq, ack, flags, data=b"", reverse=False):
        src, dst, sp, dp = _ip(CLIENT), _ip(server), client_port, port
        if reverse:
            src, dst, sp, dp = dst, src, dp, sp
        tcp = build.tcp(data, src, dst, sp, dp, seq, ack, flags, window=32768)
        ip = build.ipv4(tcp, build.PROTOCOL_TCP, src, dst)
        return build.ethernet(struct.pack("!HH", vlan, build.ETHERTYPE_IPV4) + ip, 0x8100)

    yield segment(1000, 0, 2)
    yield segment(5000, 1001, 0x12, reverse=True)
    yield segment(1001, 5001, 0x10)
    c, s = 1001 + len(request), 5001 + len(response)
    if name == "gap":
        # Bound the two unobserved value octets with one byte of a subsequent ADU.
        yield segment(1001, 5001, 0x18, request[:-2])
        yield segment(c, 5001, 0x18, b"\0")
        c += 1
    elif request:
        yield segment(1001, 5001, 0x18, request)
        if name == "conflict":
            yield segment(1001, 5001, 0x18, request[:-2] + b"\x12\x34")
    if response:
        yield segment(5001, c, 0x18, response, True)
    yield segment(c, s, 0x11)
    yield segment(s, c + 1, 0x11, reverse=True)
    yield segment(c + 1, s + 1, 0x10)


def _rows(function, request, response, writes, reads):
    for operation, items in (("write", writes), ("read", reads)):
        if not items:
            continue
        start, *values = items
        if operation == "read":
            frame, word, base = response, 9, 8
            basis = "pairing_read_mapping" if request else None
        elif function == 6:
            frame, word, base = request, 10, 8
            basis = "direct_wire_field"
        else:
            frame, word, base = request, 13 if function == 16 else 17, 8 if function == 16 else 12
            basis = "starting_address_plus_record_ordinal"
        for i, value in enumerate(values):
            yield dict(
                operation=operation,
                space="input_register" if function == 4 else "holding_register",
                address=None if start is None else start + i,
                address_basis=basis,
                value=value,
                ordinal=i,
                frame=frame,
                value_offset=ADU + word + 2 * i,
                address_frame=request,
                address_offset=ADU + base if request else None,
            )


def generate():
    sessions = {}
    packets = []
    clocks = []
    frames = []
    offset = 24

    def add(
        name,
        req,
        rsp,
        *,
        writes=(),
        reads=(),
        unit=1,
        server=SERVER,
        port=502,
        vlan=10,
        reason=None,
    ):
        nonlocal offset
        # One independent connection per example keeps an undecoded write
        # from changing the pairing verdict in any gap-free connection.
        number = len(sessions)
        client_port = 41000 + number
        tid = 100 + number
        request = build.modbus_adu(bytes.fromhex(req), tid, unit) if req else b""
        response = build.modbus_adu(bytes.fromhex(rsp), tid, unit) if rsp else b""
        function = (request or response)[7]
        indexes = []
        for i, packet in enumerate(_flow(client_port, server, port, vlan, request, response, name)):
            clock = (START, number * 10000 + i * 1000)
            clocks.append(clock)
            packets.append(packet)
            frame = str(len(packets))
            indexes.append(frame)
            record = struct.pack("<IIII", *clock, len(packet), len(packet)) + packet
            frames.append(
                dict(
                    frame=frame,
                    session=name,
                    record_offset=str(offset),
                    record_length=len(record),
                    record_sha256=hashlib.sha256(record).hexdigest(),
                    packet_sha256=hashlib.sha256(packet).hexdigest(),
                    unix_ns=str(clock[0] * 1_000_000_000 + clock[1] * 1000),
                )
            )
            offset += len(record)
        q = indexes[3] if req else None
        r = indexes[4 if req else 3] if rsp else None
        sessions[name] = dict(
            client_port=client_port,
            server=server,
            server_port=port,
            vlan=vlan,
            unit_id=unit,
            transaction_id=tid,
            function=function,
            request_frame=q,
            response_frame=r,
            frames=indexes,
            request_time_ns=frames[int(q) - 1]["unix_ns"] if q else None,
            rows=list(_rows(function, q, r, writes, reads)),
            undecoded=[reason] if reason else [],
        )

    # Raw PDUs on the left and independent decimal answers on the right.
    write = "0600640a28"
    add("fc6", write, write, writes=(100, 2600))
    add("threshold", "06006409c4", "06006409c4", writes=(100, 2500))
    add("fc16", "100063000306044c0bb805dc", "1000630003", writes=(99, 1100, 3000, 1500))
    add("fc23_read", "170064000100070001020bb8", "17020bb8", writes=(7, 3000), reads=(100, 3000))
    add("fc23_write", "170007000100640001020a28", "1702044c", writes=(100, 2600), reads=(7, 1100))
    add("fc3", "0300640001", "03020bb8", reads=(100, 3000))
    add("other_unit", write, write, writes=(100, 2600), unit=2)
    add("other_server", write, write, writes=(100, 2600), server="192.0.2.3")
    add("other_vlan", write, write, writes=(100, 2600), vlan=20)
    add("gap", write, None, reason="missing_capture_bytes")
    add("conflict", write, None, reason="conflicting_capture_bytes")
    add("unpaired", None, "03020bb8", reads=(None, 3000))
    # Identical FC4 exchange on two ports. The nonstandard port stays a
    # candidate, although the current decoder cannot establish endpoint roles.
    add("nonstandard", "0400c80001", "040209c4", port=1502)
    add("fc4", "0400c80001", "040209c4", reads=(200, 2500))
    raw = build.pcap(packets, clocks.__getitem__)
    return raw, dict(
        capture=NAME + ".pcap",
        sha256=hashlib.sha256(raw).hexdigest(),
        client=CLIENT,
        sessions=sessions,
        packets=frames,
        query=dict(
            server=SERVER,
            server_port=502,
            vlan=10,
            unit_id=1,
            operation="write",
            address=100,
            value_gt=2500,
        ),
        matches=[
            dict(session=name, ordinal=ordinal)
            for name, ordinal in (("fc6", 0), ("fc16", 1), ("fc23_write", 0))
        ],
        gap_free=["fc6", "threshold", "fc16", "fc23_read", "fc23_write"],
        gap_free_time_ns=[str(START * 10**9), str(START * 10**9 + 50_000_000)],
    )
