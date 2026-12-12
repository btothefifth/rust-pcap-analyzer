"""Compare visible industrial fields with TShark on local, synthetic captures."""

import struct

from scripts.demo import require
from scripts.product_fixtures import conversation_packets, packet
from scripts.wire_comparison import Profile


def bacnet():
    units = [
        "10 08 09 04 1A 01 00",
        "10 00 c4 02 01 02 03 22 05 c4 91 03 22 01 04",
        "02 03 01 0c 0c 00 00 00 01 19 55",
        "30 01 0c 0c 00 00 00 01 19 55 3e 44 42 39 99 9a 3f",
        "00 04 02 0e 0c 00 00 00 13 1e 09 55 09 55 19 05 1f 0c 02 00 00 01 1e 09 4c 19 00 1f",
        "30 02 0e 0c 00 00 00 13 1e 29 55 4e 44 41 a0 00 00 4f 29 55 39 05 "
        "5e 91 02 91 2a 5f 1f 0c 02 00 00 01 1e 29 4c 39 00 4e 21 08 4f 1f",
        "00 05 0d 0f 0c 01 00 00 07 19 55 3e 91 01 3f 49 07",
        "20 0d 0f",
        "50 0e 0c 91 02 91 20",
        "60 0f 04",
        "71 10 05",
        "43 11 09 01",
        "30 12 0e 0c 00 00 00 13 1e 1f",
    ]
    frames = []
    for text in units:
        apdu = bytes.fromhex(text)
        control = 4 if apdu[0] < 16 else 0
        payload = struct.pack("!BBHBB", 0x81, 10, len(apdu) + 6, 1, control) + apdu
        frames.append(packet(payload, "udp", src_port=47808, dst_port=47808))
    return frames


def bacnet_fields(data):
    d = data["fields"]
    kind = d["apdu_type"]
    fields = {
        "type": kind,
        "invoke_id": d.get("invoke_id"),
        "unconfirmed_service" if kind == "1" else "confirmed_service": d.get("service_choice"),
        "who_is.low_limit": d.get("device_instance_low"),
        "who_is.high_limit": d.get("device_instance_high"),
        "reject_reason" if kind == "6" else "abort_reason": d.get("reject_or_abort_reason"),
        "vendor_identifier": d.get("vendor_id"),
        "sequence_number": d.get("segment", {}).get("sequence"),
        "window_size": d.get("segment", {}).get("window"),
    }
    groups = d.get("read_access_results") or d.get("read_access_specifications") or [d]
    props = [p for group in groups for p in group.get("properties", [group])]
    for key, prop in [("objectType", "object_type"), ("instance_number", "object_instance")]:
        fields[key] = [g[prop] for g in groups if prop in g]
    for k in ("property_identifier", "error_class", "error_code"):
        fields[k] = [p[k] for p in props if k in p]
    fields["present_value.real"] = [
        p["property_value"]["value"]
        for p in props
        if p.get("property_value", {}).get("type") == "real"
    ]
    result = {}
    for key, value in fields.items():
        if value is None or value == []:
            continue
        if key == "present_value.real":
            result["bacapp." + key] = [float(v) for v in value]
        else:
            result["bacapp." + key] = (
                [int(v) for v in value] if isinstance(value, list) else int(value)
            )
    return result


def enip():
    def unit(cmd, body=b"", handle=0):
        return struct.pack("<HHII8sI", cmd, len(body), handle, 0, b"context!", 0) + body

    def rr(msg):
        b = bytes.fromhex(msg)
        return unit(
            0x6F,
            bytes.fromhex("00000000 0700 0200 00000000 b200") + struct.pack("<H", len(b)) + b,
            0x12345678,
        )

    discovery = [
        unit(4),
        unit(4, bytes.fromhex("0100 0001 1400 0100 2001 436f6d6d756e69636174696f6e730000")),
        unit(
            0x63,
            bytes.fromhex(
                "0100 0c00 2700 0100 0002 af12 c0000201 0000000000000000 "
                "3412 7856 bc9a 0209 0302 deadbeef 05 526f6f6d37 03"
            ),
        ),
        unit(0x64, bytes.fromhex("0000")),
    ]
    data = [packet(b, "udp", reverse=i != 0, dst_port=44818) for i, b in enumerate(discovery)]
    tcp = conversation_packets(
        [
            (True, unit(0x65, bytes.fromhex("01000000"))),
            (False, unit(0x65, bytes.fromhex("01000000"), 0x12345678)),
            (True, rr("0e 03 2001 2401 3001")),
            (False, rr("8e 00 14 02 3412 cdab")),
            (True, unit(0x66, b"", 0x12345678)),
        ],
        44818,
        close=False,
    )
    return data + tcp


def cip_fields(data):
    d = data["fields"]
    fields = {
        "enip.command": d["command"],
        "enip.length": int(data["consumed"]) - 24,
        "enip.status": d["status"],
        "enip.session": d["session_handle"],
    }
    if "protocol_version" in d:
        fields.update({"enip.rs.version": d["protocol_version"], "enip.rs.flags": d["options"]})
    if "interface_handle" in d:
        fields.update({"enip.srrd.iface": d["interface_handle"], "enip.timeout": d["timeout"]})
    for item in d.get("encapsulation_items", []):
        v = item["data"]
        if item["type"] == 12:
            fields.update(
                {
                    "enip.sinfamily": v["socket"]["family"],
                    "enip.sinport": v["socket"]["port"],
                    "enip.lir.vendor": v["vendor_id"],
                    "enip.lir.devtype": v["device_type"],
                    "enip.lir.prodcode": v["product_code"],
                    "enip.lir.namelen": v["product_name_octets"],
                    "enip.lir.state": v["state"],
                }
            )
        if item["type"] == 256:
            fields["enip.lsr.capaflags"] = v["capability_flags"]
    if d.get("cpf_item_observations"):
        fields["enip.cpf.typeid"] = [v["type"] for v in d["cpf_item_observations"]]
    for msg in d.get("cip_service_observations", []):
        fields["cip.service"] = msg["service"] | (128 if msg["response"] else 0)
        if msg["response"]:
            fields["cip.genstat"] = msg["general_status"]
            fields["cip.addstat"] = msg["additional_status"]
        for segment in msg.get("path_segments", []):
            fields["cip." + segment["kind"]] = segment["value"]
    return {k: int(v) if isinstance(v, str) else v for k, v in fields.items()}


def opcua():
    def ua(kind, data):
        return kind.encode("ascii") + struct.pack("<I", len(data) + 8) + data

    def string(s):
        return struct.pack("<i", len(s)) + s

    def request(service, payload):
        return (
            bytes.fromhex("0100")
            + struct.pack("<H", service)
            + bytes.fromhex("0000 0000000000000000 11000000 00000000 ffffffff e8030000 000000")
            + bytes.fromhex(payload)
        )

    url = b"opc.tcp://example.invalid/West"
    opts = bytes.fromhex("00000000 00800000 00000100 00002000 03000000")
    policy = b"http://opcfoundation.org/UA/SecurityPolicy#None"
    return conversation_packets(
        [
            (False, ua("RHEF", string(b"urn:example.invalid:West") + string(url))),
            (True, ua("HELF", opts + string(url))),
            (False, ua("ACKF", opts)),
            (
                True,
                ua(
                    "OPNF",
                    bytes.fromhex("78563412")
                    + string(policy)
                    + bytes.fromhex("ffffffff ffffffff 01000000 07000000")
                    + request(446, "00000000 01000000 01000000 ffffffff 60ea0000"),
                ),
            ),
            (
                True,
                ua(
                    "MSGF",
                    bytes.fromhex("78563412 21436587 02000000 07000000")
                    + request(
                        527,
                        "0000 0000000000000000 00000000 40000000 01000000 "
                        "0055 02000000 0023 01 03000000 3f000000",
                    ),
                ),
            ),
            (
                True,
                ua(
                    "MSGF",
                    bytes.fromhex("78563412 21436587 03000000 08000000")
                    + request(
                        631,
                        "0000000000405940 02000000 01000000 0102 3412 "
                        "0d000000 ffffffff 0000 ffffffff",
                    ),
                ),
            ),
            (
                True,
                ua("CLOF", bytes.fromhex("78563412 21436587 04000000 09000000") + request(452, "")),
            ),
            (False, ua("ERRF", bytes.fromhex("00008380") + string(b"West unavailable"))),
        ],
        4840,
        close=False,
    )


def ua_fields(data):
    d = data["fields"]
    require(
        not ({"request_id", "sequence_number", "service_name"} & d.keys()),
        "opcua",
        "service context",
    )
    fields = {"transport.type": d["message_type"], "transport.chunk": chr(int(d["chunk_type"]))}
    for key, prop in [
        ("transport.size", "message_size"),
        ("transport.ver", "protocol_version"),
        ("transport.rbs", "receive_buffer"),
        ("transport.sbs", "send_buffer"),
        ("transport.mms", "max_message"),
        ("transport.mcc", "max_chunks"),
        ("transport.error", "status"),
        ("transport.scid", "channel_id"),
        ("security.tokenid", "token_id"),
    ]:
        if prop in d:
            fields[key] = int(d[prop])
    for key, prop in [
        ("transport.endpoint", "endpoint_url"),
        ("transport.suri", "server_uri"),
        ("transport.reason", "reason"),
        ("security.spu", "security_policy_uri"),
    ]:
        if prop + "_length" in d:
            fields[key] = (int(d[prop + "_length"]), d[prop + "_sha256"])
    return {"opcua." + k: v for k, v in fields.items()}


CASES = {
    "bacnet_ip": Profile(bacnet, bacnet_fields, range(1, 14), 66),
    "enip_cip": Profile(enip, cip_fields, [1, 2, 3, 4, 8, 9, 10, 11, 12], 61),
    "opcua_tcp": Profile(opcua, ua_fields, range(4, 12), 47),
}
