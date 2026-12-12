"""Build the offline rotation cases and their expected answers.

    python3 -m scripts.make_rotated_fixtures [--check]

The writer records packet membership, original record coordinates, clocks and
field byte ranges as it builds each PCAPNG. The independent Python container
reader then checks every packet. No analyzer or golden files are used.
"""

import io
import json
from hashlib import sha256
from ipaddress import IPv4Address
from pathlib import Path
from struct import pack, unpack_from

from scripts import fixture_builder as build
from scripts.make_semantic_fixtures import CLIENT, SERVER, handshake, tcp
from tools.evidence.containers import Reader

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
CAPTURE_POINT = "local"
VLAN = 42
# Each entry gives the field's name and half-open range in its FC23 ADU.
MBAP = [
    ("transaction_id", 0, 2),
    ("protocol_id", 2, 4),
    ("length", 4, 6),
    ("unit_id", 6, 7),
    ("function", 7, 8),
]
REQUEST = MBAP + [
    ("read_start_zero_based", 8, 10),
    ("read_quantity", 10, 12),
    ("write_start_zero_based", 12, 14),
    ("write_quantity", 14, 16),
    ("byte_count", 16, 17),
    ("register_u16", 17, 19),
]
RESPONSE = MBAP + [("byte_count", 8, 9), ("register_u16", 9, 11), ("register_u16", 11, 13)]


def digest(data):
    return sha256(data).hexdigest()


def sized(data):
    return pack("<I", len(data)) + data


def declaration(name, files, *, apart=False):
    """Seal one chain using the little-endian capture-chain.v1 encoding."""
    return sealed_declaration(name, (sha256(data).digest() for data in files), apart=apart)


def sealed_declaration(name, digests, *, apart=False):
    epoch = sha256(f"rotated/{name}/{'apart' if apart else 'joined'}".encode()).digest()
    ids = [7, 8, 9] if apart else [7, 8]
    header = b"pcap-evidence.capture-chain.header.v1\0" + sized(CAPTURE_POINT.encode()) + epoch
    header += pack("<I", len(ids)) + b"".join(pack("<IIB", i, 1, 0) for i in ids)
    chain = dict(
        schema="pcap-evidence.capture-chain.v1",
        header=dict(
            capture_point=CAPTURE_POINT,
            epoch=epoch.hex(),
            interfaces=[dict(id=i, link_type=1, name=None) for i in ids],
            sha256=digest(header),
        ),
        members=[],
    )
    for member, checksum in enumerate(digests, 1):
        targets = [7] if member == 1 else [8, 9 if apart else 7]
        obj = dict(store="local", key=f"{name}.pcap", version=f"v{member}")
        raw = b"pcap-evidence.capture-chain.member.v1\0" + pack("<I", member)
        raw += b"".join(sized(v.encode()) for v in (obj["store"], obj["key"], obj["version"]))
        raw += b"\1" + checksum + pack("<I", len(targets))
        mappings = []
        for i, logical in enumerate(targets):
            raw += pack("<III", 0, i, logical)
            mappings.append(dict(section=0, interface=i, logical=logical))
        chain["members"].append(
            dict(
                sequence=member,
                object=obj,
                expected_sha256=checksum.hex(),
                mappings=mappings,
                sha256=digest(raw),
            )
        )
    return chain


def identity(chain, session, birth):
    """session-identity.v1 for these Ethernet/IPv4 flows, in endpoint order."""
    header = chain["header"]
    member = chain["members"][birth["member"] - 1]
    logical = member["mappings"][birth["interface"]]["logical"]
    vlans = session["scope"]["vlans"]
    scope = pack("<BIIBI", session["protocol"], 0, logical, 0, len(vlans))
    scope += b"".join(pack("<H", v) for v in vlans) + pack("<I", 0)
    for endpoint in (session["initiator"], session["responder"]):
        scope += pack("<B4sH", 4, IPv4Address(endpoint["address"]).packed, endpoint["port"])
    return digest(
        sized(b"pcap-evidence.session-identity.v1")
        + sized(b"\1" + sized(header["capture_point"].encode()))
        + bytes.fromhex(header["epoch"])
        + pack("<I", member["sequence"])
        + bytes.fromhex(member["expected_sha256"])
        + pack("<Q", int(birth["frame"]))
        + sized(scope)
    )


def session(port=502, *, client=41000, vlan=False, udp=False):
    return dict(
        transport="udp" if udp else "tcp",
        protocol=17 if udp else 6,
        scope=dict(
            section=0,
            interface=7,
            link_interface=None,
            vlans=[VLAN] if vlan else [],
            tunnel_path=[],
        ),
        initiator=dict(address=str(IPv4Address(CLIENT)), port=client),
        responder=dict(address=str(IPv4Address(SERVER)), port=port),
        packets=[],
    )


def verify(data, rows, spans):
    """Check each EPB including its framing, padding, clock and packet contents."""
    records = Reader(io.BytesIO(data), block_limit=256, packet_limit=128, interface_limit=2)
    for record, row in zip((r for r in records.records() if r.packet), rows, strict=True):
        actual = record.packet.row()
        actual["data_offset"] = record.packet.data_offset - record.offset
        actual.update(record_sha256=digest(record.raw), record_length=len(record.raw))
        if any(row[key] != value for key, value in actual.items()):
            raise ValueError(f"container disagrees at member {row['member']} frame {row['frame']}")
        for part in spans.pop((row["member"], row["frame"]), []):
            start = part["packet_offset"]
            wire = record.packet.data[start : start + part["length"]]
            if (
                part["label"] != row["label"]
                or wire.hex() != part["hex"]
                or digest(wire) != part["bytes_sha256"]
            ):
                raise ValueError(f"incorrect field span in {row['label']}")


class Rotation:
    def __init__(self, name, port=502):
        self.name = name
        self.sessions = {"target": session(port)}
        self.answers = dict(sessions=self.sessions)
        self.files = []
        self.labels = {}
        self.rows = []
        self.fields = []
        self.sessions["target"]["fields"] = self.fields

    def member(self):
        # The second interface uses nanoseconds, even for the same logical tap.
        self.rows = []
        data = bytearray(build.pcapng_section_header())
        self.files.append(data)
        for resolution in [6] if len(self.files) == 1 else [6, 9]:
            options = build.pcapng_option(9, bytes([resolution])) + build.pcapng_option(0, b"")
            data.extend(build.pcapng_block(1, pack("<HHI", 1, 0, 65535) + options))

    def add(self, label, packet, owner="target"):
        if label in self.labels:
            raise ValueError(f"duplicate packet label {label}")
        member = len(self.files)
        interface = 0 if member == 1 else 1
        resolution = 6 if member == 1 else 9
        ns = 1_700_000_000_000_000_000 + len(self.labels) * 1_000_000 + 123 * interface
        if owner == "reused":
            ns += 1_000_000_000
        ticks = ns // 10 ** (9 - resolution)
        size = len(packet)
        header = pack("<IIIII", interface, ticks >> 32, ticks & 0xFFFFFFFF, size, size)
        record = build.pcapng_block(6, header + packet)
        data = self.files[-1]
        row = dict(
            label=label,
            member=member,
            frame=str(len(self.rows) + 1),
            record_offset=str(len(data)),
            record_length=len(record),
            record_sha256=digest(record),
            data_offset=28,
            packet_sha256=digest(packet),
            captured_length=size,
            original_length=size,
            section=0,
            interface=interface,
            link_type=1,
            timestamp_ns=str(ns),
            ticks=str(ticks),
            resolution=resolution,
            offset_seconds="0",
        )
        self.labels[label] = (row, packet)
        self.sessions[owner]["packets"].append(row)
        self.rows.append(row)
        data.extend(record)

    def fields_for(self, transaction, role, labels, ranges, *, endian="big"):
        # All target packets have 14 Ethernet + 20 IPv4 + 20 TCP header bytes.
        for name, start, end in ranges:
            spans = []
            base = 0
            wire = b""
            for label in labels:
                row, packet = self.labels[label]
                payload = packet[54:]
                part = payload[max(0, start - base) : max(0, end - base)]
                if part:
                    spans.append(
                        dict(
                            label=label,
                            member=row["member"],
                            frame=row["frame"],
                            packet_offset=54 + max(0, start - base),
                            length=len(part),
                            hex=part.hex(),
                            bytes_sha256=digest(part),
                        )
                    )
                    wire += part
                base += len(payload)
            if len(wire) != end - start:
                raise ValueError(f"missing bytes for {name}")
            self.fields.append(
                dict(
                    name=name,
                    role=role,
                    transaction=transaction,
                    value=int.from_bytes(wire, endian),
                    spans=spans,
                )
            )

    def output(self):
        chain = declaration(self.name, self.files)
        outputs = {f"{i}.pcap": bytes(data) for i, data in enumerate(self.files, 1)}
        outputs["chain.json"] = encode(chain)
        self.answers.update(capture_point=CAPTURE_POINT, epoch=chain["header"]["epoch"])
        rows = []
        for item in self.sessions.values():
            packets = item["packets"]
            birth = packets[0]
            item.update(
                birth_member=birth["member"],
                birth_frame=birth["frame"],
                identity=identity(chain, item, birth),
                first_timestamp_ns=birth["timestamp_ns"],
                last_timestamp_ns=packets[-1]["timestamp_ns"],
            )
            for row in packets:
                member = chain["members"][row["member"] - 1]
                row.update(object=member["object"], source_sha256=member["expected_sha256"])
                rows.append(row)
        target = self.sessions["target"]
        resume = next(p for p in target["packets"] if p["member"] > 1)
        target["resume_identity"] = identity(chain, target, resume)
        if self.name == "modbus":
            apart = declaration(self.name, self.files, apart=True)
            outputs["apart.json"] = encode(apart)
            target["apart_identities"] = [
                identity(apart, target, p) for p in [target["packets"][0], resume]
            ]
        spans = {}
        for field in self.fields:
            for part in field["spans"]:
                spans.setdefault((part["member"], part["frame"]), []).append(part)
        for member, data in enumerate(self.files, 1):
            local = [r for r in rows if r["member"] == member]
            verify(data, sorted(local, key=lambda r: int(r["frame"])), spans)
        if spans:
            raise ValueError("field spans refer to unknown packets")
        outputs["expected.json"] = encode(self.answers)
        return {f"{self.name}/{name}": data for name, data in outputs.items()}


def encode(value):
    return (json.dumps(value, indent=2) + "\n").encode()


def unrelated(data, seq, ack, flags, *, reverse=False):
    src, dst, sp, dp = CLIENT, SERVER, 41001, 502
    if reverse:
        src, dst, sp, dp = dst, src, dp, sp
    segment = build.tcp(data, src, dst, sp, dp, seq, ack, flags, window=32768)
    return build.ethernet(build.ipv4(segment, 6, src, dst))


def rotated(name, port, seed, split):
    """Interleave the connection with four independently excluded decoys."""
    case = Rotation(name, port)
    case.sessions.update(
        vlan=session(port, vlan=True),
        udp=session(port, udp=True),
        unrelated=session(client=41001),
        reused=session(port),
    )
    with (FIXTURES / "semantics" / seed).open("rb") as source:
        packets = [p.data for p in Reader(source, block_limit=256, packet_limit=128).packets()]
    if name == "modbus":
        request, response = exchange(42)
        payloads = [request[:9], request[9:], response[:10], response[10:]]
        if [p[54:] for p in packets[3:]] != payloads:
            raise ValueError("FC23 seed changed")
    elif len(packets) != 6 or packets[4][67:] + packets[5][54:55] != bytes.fromhex("9008"):
        raise ValueError("DNP3 seed changed")
    tagged = [p[:12] + pack("!HH", 0x8100, VLAN) + p[12:] for p in packets[:3]]
    case.member()
    case.add("F1", packets[0])
    case.add("V1", tagged[0], "vlan")
    case.add("U1", unrelated(b"", 1000, 0, 2), "unrelated")
    case.add("F2", packets[1])
    case.add("V2", tagged[1], "vlan")
    case.add("F3", packets[2])
    case.add("U2", unrelated(b"", 5000, 1001, 0x12, reverse=True), "unrelated")
    for i in range(3, split):
        case.add(f"F{i + 1}", packets[i])
    case.member()
    case.add("U3", unrelated(b"", 1001, 5001, 0x10), "unrelated")
    case.add(f"F{split + 1}", packets[split])
    datagram = build.udp(b"test", CLIENT, SERVER, 41000, port)
    case.add("D1", build.ethernet(build.ipv4(datagram, 17, CLIENT, SERVER)), "udp")
    case.add("V3", tagged[2], "vlan")
    if name == "modbus":
        case.add("F6", packets[5])
    read = build.modbus_adu(bytes.fromhex("0300090001"))
    case.add("U4", unrelated(read, 1001, 5001, 0x18), "unrelated")
    reply = build.modbus_adu(bytes.fromhex("03021234"))
    case.add("U5", unrelated(reply, 5001, 1001 + len(read), 0x18, reverse=True), "unrelated")
    if name == "modbus":
        case.add("F7", packets[6])
        case.fields_for(42, "request", ["F4", "F5"], REQUEST)
        case.fields_for(42, "response", ["F6", "F7"], RESPONSE)
    else:
        case.fields_for(None, "response", ["F5", "F6"], [("iin", 13, 15)], endian="little")
    # Close both halves using the actual ends of the unrotated data streams.
    seq = 1001 + sum(len(p) - 54 for p in packets if p[26:30] == CLIENT)
    ack = 5001 + sum(len(p) - 54 for p in packets if p[26:30] == SERVER)
    case.add("FIN1", tcp(b"", seq, ack, 0x11, port=port))
    case.add("FIN2", tcp(b"", ack, seq + 1, 0x11, port=port, reverse=True))
    case.add("ACK", tcp(b"", seq + 1, ack + 1, 0x10, port=port))
    case.add("R1", tcp(b"", 1000000000, 0, 2, port=port), "reused")
    case.add("R2", tcp(b"", 2000000000, 1000000001, 0x12, reverse=True, port=port), "reused")
    case.add("R3", tcp(b"", 1000000001, 2000000001, 0x10, port=port), "reused")
    return case


def start(name):
    case = Rotation(name)
    case.member()
    for index, packet in enumerate(handshake(502), 1):
        case.add(f"S{index}", packet)
    return case


def exchange(tx, address=0xABCD):
    request = build.modbus_adu(pack("!BHHHHBH", 23, address, 2, 7, 1, 2, 0x9ABC), tx)
    return request, build.modbus_adu(bytes.fromhex("170412345678"), tx)


def boundary():
    case = start("boundary")
    request, response = exchange(42)
    second, _ = exchange(43, 0xDEAD)
    seq = 1001 + len(request)
    case.add("Q42", tcp(request, 1001, 5001, 0x18))
    case.add("Q43a", tcp(second[:9], seq, 5001, 0x18))
    case.member()
    # Withhold this member for a gap, or ingest it under a one-session cut budget.
    case.sessions["pressure"] = session(client=41001)
    case.add("P", unrelated(b"", 1000, 0, 2), "pressure")
    case.member()
    case.add("Q43b", tcp(second[9:], seq + 9, 5001, 0x18))
    case.add("A42", tcp(response, 5001, seq + len(second), 0x18, reverse=True))
    case.fields_for(42, "request", ["Q42"], REQUEST)
    case.fields_for(43, "request", ["Q43a", "Q43b"], REQUEST)
    case.fields_for(42, "response", ["A42"], RESPONSE)
    return case


def long_connection():
    case = start("long")
    limits = dict(window_packets=5, window_bytes=64, stream_span=32)
    seq = [1001, 5001]
    frontier = seq.copy()
    progress = [0, 0]
    for transaction in range(100, 106):
        if transaction == 103:
            case.member()
        for side, data in enumerate(exchange(transaction)):
            label = ("Q" if side == 0 else "A") + str(transaction)
            packet = tcp(data, seq[side], seq[1 - side], 0x18, reverse=bool(side))
            case.add(label, packet)
            case.fields_for(
                transaction,
                "request" if side == 0 else "response",
                [label],
                REQUEST if side == 0 else RESPONSE,
            )
            # Count only new payload after the previous high end in this direction.
            start_seq = unpack_from("!I", packet, 38)[0]
            end = start_seq + len(packet) - 54
            progress[side] += max(0, end - max(frontier[side], start_seq))
            frontier[side] = max(frontier[side], end)
            seq[side] += len(data)
    if (
        min(progress) < 2 * limits["stream_span"]
        or sum(progress) < 2 * limits["window_bytes"]
        or len(case.labels) < 2 * limits["window_packets"]
    ):
        raise ValueError("long fixture no longer exceeds all windows by a factor of two")
    case.answers.update(limits=limits, progress=dict(initiator=progress[0], responder=progress[1]))
    return case


def main():
    args = build.parser(__doc__).parse_args()
    cases = [
        rotated("modbus", 502, "modbus_fc23_split.pcap", 4),
        rotated("dnp3", 20000, "dnp3_iin_split.pcap", 5),
        boundary(),
        long_connection(),
    ]
    files = {k: v for case in cases for k, v in case.output().items()}
    return build.store(
        FIXTURES / "rotated",
        files,
        build.Mode.CHECK if args.check else build.Mode.CREATE,
        owned=[".", *(case.name for case in cases)],
        label="rotated fixtures",
    )


if __name__ == "__main__":
    raise SystemExit(main())
