"""Compare flow exports, management PDUs and routing messages on synthetic traffic."""

import struct
from ipaddress import IPv4Address, IPv6Address

from scripts.fixture_builder import bgp_message
from scripts.product_fixtures import ber, conversation_packets, packet
from scripts.wire_comparison import Profile


def flow(ipfix):
    if ipfix:
        types = [(27, 16), (28, 16)]
        addresses = (IPv6Address("2001:db8::7"), IPv6Address("2001:db8:1::8"))
        counters = [(1, 8), (2, 8)]
        layout = "!HHBBQQ"
        amounts = (2**36 + 125, 2**32 + 17)
    else:
        types = [(8, 4), (12, 4)]
        addresses = (IPv4Address("192.0.2.7"), IPv4Address("198.51.100.8"))
        counters = [(1, 4), (2, 4)]
        layout = "!HHBBII"
        amounts = (2048, 17)
    fields = types + [(7, 2), (11, 2), (4, 1), (5, 1)] + counters
    template = struct.pack("!HH", 314, len(fields))
    template += b"".join(struct.pack("!HH", *spec) for spec in fields)
    a, b = addresses
    records = a.packed + b.packed + struct.pack(layout, 40511, 443, 6, 32, *amounts)
    records += b.packed + a.packed + struct.pack(layout, 53, 40125, 17, 0, 251, 3)
    sets = struct.pack("!HH", 2 if ipfix else 0, 4 + len(template)) + template
    sets += struct.pack("!HH", 314, 4 + len(records)) + records
    if ipfix:
        header = struct.pack("!HHIII", 10, 16 + len(sets), 1700000000, 43, 902)
    else:
        header = struct.pack("!HHIIII", 9, 3, 12345, 1700000001, 52, 903)
    return [packet(header + sets, "udp", dst_port=4739 if ipfix else 2055)]


def snmp():
    def message(tag, request_id, status, index, ticks, interfaces):
        bindings = ber(0x30, ber(6, bytes.fromhex("2b06010201010300")) + ticks)
        bindings += ber(0x30, ber(6, bytes.fromhex("2b06010201020100")) + interfaces)
        controls = ber(2, struct.pack("!b", request_id))
        controls += ber(2, bytes([status])) + ber(2, bytes([index]))
        pdu = ber(tag, controls + ber(0x30, bindings))
        body = ber(0x30, ber(2, b"\1") + ber(4, b"") + pdu)
        return packet(body, "udp", dst_port=161, reverse=tag == 0xA2)

    empty = ber(5, b"")
    return [
        message(0xA0, 127, 0, 0, empty, empty),
        message(0xA2, 127, 0, 0, ber(0x43, bytes.fromhex("010203")), ber(2, b"\x0c")),
        message(0xA0, -1, 0, 0, empty, empty),
        message(0xA2, -1, 5, 2, empty, empty),
    ]


def bgp():
    # Each OPEN advertises Route Refresh and IPv6 unicast.
    left = bgp_message(1, bytes.fromhex("04 fc00 005a c0000201 0a 0208 0200 0104 0002 0001"))
    right = bgp_message(1, bytes.fromhex("04 fc01 0078 c6336402 0a 0208 0200 0104 0002 0001"))
    keepalive = bgp_message(4, b"")
    update = bgp_message(2, bytes.fromhex("0004 18 cb0071 0000"))
    refresh = bgp_message(5, bytes.fromhex("0002 00 01"))
    cease = bgp_message(3, bytes.fromhex("06 02"))
    return conversation_packets(
        [
            (True, left),
            (False, right),
            (True, keepalive),
            (False, keepalive),
            (True, update),
            (False, refresh),
            (True, cease),
        ],
        179,
        False,
    )


def flow_fields(data):
    f = data["fields"]
    ipfix = f["version"] == "10"
    templates, dataset = f["flow_sets"]
    (template,) = templates["templates"]
    specs = template["fields"]
    row = {
        "cflow.version": int(f["version"]),
        "cflow.sequence": int(f["sequence"]),
        "cflow.flowset_id": [s["id"] for s in f["flow_sets"]],
        "cflow.flowset_length": [int(s["end"]) - int(s["start"]) for s in f["flow_sets"]],
        "cflow.template_id": template["id"],
        "cflow.template_field_count": len(specs),
        "cflow.template_field_length": [s["length"] for s in specs],
    }
    if ipfix:
        row["cflow.len"] = int(f["message_length"])
        row["cflow.exporttime"] = int(f["export_unix_seconds"])
        row["cflow.od_id"] = int(f["observation_domain_id"])
        row["cflow.template_ipfix_field_type"] = [s["id"] for s in specs]
    else:
        seconds, ms = divmod(int(f["system_uptime"]), 1000)
        row["cflow.sysuptime"] = f"{seconds}.{ms:03}000000"
        row["cflow.count"] = int(f["declared_record_count"])
        row["cflow.unix_secs"] = int(f["export_unix_seconds"])
        row["cflow.source_id"] = int(f["source_id"])
        row["cflow.template_field_type"] = [s["id"] for s in specs]

    def values(name):
        column = []
        for record in dataset["records"]:
            (value,) = (item["value"] for item in record["fields"] if item["name"] == name)
            column.append(value)
        return column

    family = "ipv6" if ipfix else "ipv4"
    suffix = "v6" if ipfix else ""
    row[f"cflow.srcaddr{suffix}"] = ",".join(values(f"source_{family}_address"))
    row[f"cflow.dstaddr{suffix}"] = ",".join(values(f"destination_{family}_address"))
    for key, name in [
        ("cflow.srcport", "source_transport_port"),
        ("cflow.dstport", "destination_transport_port"),
        ("cflow.protocol", "protocol_identifier"),
        ("cflow.tos", "ip_class_of_service"),
        ("cflow.octets", "octet_delta_count"),
        ("cflow.packets", "packet_delta_count"),
    ]:
        row[key] = [int(value) for value in values(name)]
    return row


def snmp_fields(data):
    f = data["fields"]
    bindings = f["snmp_varbinds"]
    row = {
        "snmp.version": int(f["version"]),
        "snmp.data": int(f["pdu_tag"]) - 0xA0,
        "snmp.request_id": int(f["request_id"]),
        "snmp.error_status": int(f["error_status"]),
        "snmp.error_index": int(f["error_index"]),
        "snmp.variable_bindings": int(f["varbind_count"]),
        "snmp.name": ",".join(b["oid"] for b in bindings),
    }
    if f["pdu_type"] == "response" and f["error_status"] == "0":
        names = {"time_ticks": "snmp.value.timeticks", "integer": "snmp.value.int"}
        for binding in bindings:
            row[names[binding["value_type"]]] = int(binding["value"])
    return row


def bgp_fields(data):
    f = data["fields"]
    kind = int(f["message_type"])
    row = {"bgp.type": kind, "bgp.length": int(f["message_length"])}
    if kind == 1:
        row["bgp.open.version"] = int(f["version"])
        row["bgp.open.myas"] = int(f["autonomous_system_16"])
        row["bgp.open.holdtime"] = int(f["hold_time"])
        row["bgp.open.identifier"] = str(IPv4Address(int(f["identifier"])))
    elif kind == 2:
        row["bgp.update.withdrawn_routes.length"] = int(f["withdrawn_bytes"])
    elif kind == 3:
        row["bgp.notify.major_error"] = int(f["error_code"])
        row["bgp.notify.minor_error_cease"] = int(f["error_subcode"])
    elif kind == 5:
        row["bgp.route_refresh.afi"] = int(f["afi"])
        row["bgp.route_refresh.safi"] = int(f["safi"])
    return row


CASES = {
    "netflow9": Profile(lambda: flow(False), flow_fields, [1], 20),
    "ipfix": Profile(lambda: flow(True), flow_fields, [1], 19),
    "snmp": Profile(snmp, snmp_fields, [1, 2, 3, 4], 30),
    "bgp": Profile(bgp, bgp_fields, range(4, 11), 27),
}
