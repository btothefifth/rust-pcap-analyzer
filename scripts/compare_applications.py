"""Check the public application fields against an offline TShark read."""

import struct

from scripts.product_fixtures import conversation_packets, links, packet
from scripts.wire_comparison import Profile


def sip():
    common = (
        b"Via: SIP/2.0/UDP phone.invalid;branch=z9hG4bKs1\r\n"
        b"From: <sip:one@phone.invalid>;tag=t1\r\n"
        b"To: <sip:two@phone.invalid>\r\n"
        b"Call-ID: fixture-001@phone.invalid\r\n"
        b"CSeq: 25 OPTIONS\r\n"
    )
    request = b"OPTIONS sip:two@phone.invalid SIP/2.0\r\n" + common + b"Max-Forwards: 70\r\n\r\n"
    answer = b"SIP/2.0 200 OK\r\n" + common + b"Content-Length: 0\r\n\r\n"
    return [
        packet(request, "udp", dst_port=5060),
        packet(answer, "udp", dst_port=5060, reverse=True),
    ]


def mqtt():
    connect = bytes.fromhex("0004 4d515454 05 02 003c 08 11 0000003c 21 0010 0003 6c6162")
    publish = bytes.fromhex("0003 6c6162 0007 05 02 00000005 31")

    def encode(header, body):
        return bytes([header, len(body)]) + body

    return conversation_packets(
        [
            (True, encode(0x10, connect)),
            (False, bytes.fromhex("20 03 00 00 00")),
            (True, encode(0x32, publish)),
        ],
        1883,
        False,
    )


def smb2():
    header = (
        b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 1, 0, 0, 3, 0, 0, 0, 0xFEFF, 0, 0) + bytes(16)
    )
    body = (
        struct.pack("<HHHHI", 36, 2, 1, 0, 0)
        + bytes(range(16))
        + bytes(8)
        + bytes.fromhex("0202 1002")
    )
    framed = struct.pack("!I", len(header + body)) + header + body
    return conversation_packets([(True, framed)], 445, False)


def media():
    media = bytes.fromhex("81 e0 1234 01020304 05060708 090a0b0c 12345678")
    report = bytes.fromhex("80c80006 05060708 e9621a00 11111111 01020304 00000002 00000008")
    cname = bytes.fromhex("81ca0003 05060708 0103 6c6162 000000")
    return [packet(media, "udp", dst_port=5004), packet(report + cname, "udp", dst_port=5005)]


def sip_fields(data):
    f = data["fields"]
    row = {
        "sip.CSeq.seq": int(f["cseq_number"]),
        "sip.CSeq.method": f["cseq_method"],
        "sip.Via.transport": f["via_transport"],
        "sip.Call-ID": (f["call_id_sha256"],),
    }
    if "status" in f:
        row["sip.Status-Code"] = int(f["status"])
        row["sip.Content-Length"] = int(f["content_length"])
    else:
        row["sip.Method"] = f["method"]
    return row


def mqtt_fields(data):
    f = data["fields"]
    kind = f["packet_type"]
    row = {
        "mqtt.msgtype": {"connect": 1, "connack": 2, "publish": 3}[kind],
        "mqtt.len": int(f["remaining_length"]),
    }
    if kind == "connect":
        row.update(
            {
                "mqtt.ver": int(f["protocol_level"]),
                "mqtt.kalive": int(f["keep_alive_seconds"]),
                "mqtt.clientid_len": int(f["client_id_length"]),
            }
        )
    if kind == "publish":
        row.update(
            {
                "mqtt.msgid": int(f["packet_identifier"]),
                "mqtt.topic_len": int(f["topic_length"]),
                "mqtt.qos": int(f["qos"]),
            }
        )
    if kind != "connack":
        row["mqtt.property_id"] = [int(p["id"]) for p in f["mqtt_properties"]]
        row["mqtt.prop_number"] = [int(p["value"]) for p in f["mqtt_properties"]]
    return row


def smb_fields(d):
    dialects = d["commands"][0]["negotiate"]["dialects"]
    return {
        "smb2.cmd": int(d["command"]),
        "smb2.credits.requested": int(d["credit_request"]),
        "smb2.msg_id": int(d["message_id"]),
        "smb2.sesid": int(d["session_id"]),
        "smb2.dialect_count": len(dialects),
        "smb2.dialect": [int(x) for x in dialects],
    }


def media_fields(data):
    f = data["fields"]
    if f["packet_kind"] == "rtp":
        return {
            "rtp.version": int(f["version"]),
            "rtp.cc": int(f["csrc_count"]),
            "rtp.marker": str(f["marker"] == "1"),
            "rtp.p_type": int(f["payload_type"]),
            "rtp.seq": int(f["sequence"]),
            "rtp.timestamp": int(f["rtp_timestamp"]),
            "rtp.ssrc": int(f["ssrc"]),
        }
    sender = f["rtcp_packets"][0]
    return {
        "rtcp.pt": [int(p["packet_type"]) for p in f["rtcp_packets"]],
        "rtcp.senderssrc": int(sender["ssrc"]),
        "rtcp.timestamp.rtp": int(sender["rtp_timestamp"]),
        "rtcp.sender.packetcount": int(sender["sender_packet_count"]),
        "rtcp.sender.octetcount": int(sender["sender_octet_count"]),
    }


def lldp_fields(data):
    f = data["fields"]
    return {
        "lldp.tlv.type": [int(item["type"]) for item in f["lldp_tlvs"]],
        "lldp.time_to_live": int(f["ttl_seconds"]),
    }


CASES = {
    "sip": Profile(sip, sip_fields, [1, 2], 11),
    "mqtt": Profile(mqtt, mqtt_fields, [4, 5, 6], 16),
    "smb2": Profile(smb2, smb_fields, [4], 6),
    "rtp": Profile(media, media_fields, [1, 2], 12, ("udp.port==5004,rtp", "udp.port==5005,rtcp")),
    "lldp": Profile(lambda: [links()["lldp"][0]], lldp_fields, [1], 2),
}
