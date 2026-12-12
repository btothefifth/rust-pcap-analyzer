"""Compare selected HART-IP, FINS and ADS messages on synthetic links."""

import struct
from functools import reduce
from operator import xor

from scripts.product_fixtures import conversation_packets, packet
from scripts.wire_comparison import Profile


def hart_ip():
    def unit(kind, message, sequence, body):
        return struct.pack("!BBBBHH", 1, kind, message, 0, sequence, 8 + len(body)) + body

    def token(delimiter, body):
        data = bytes([delimiter]) + bytes.fromhex("9234 56789a 01") + bytes([len(body)]) + body
        return data + bytes([reduce(xor, data)])

    session = struct.pack("!BI", 1, 60000)
    reading = struct.pack("!BBBf", 0, 0x10, 32, -12.75)
    return conversation_packets(
        [
            (True, unit(0, 0, 0x1234, session)),
            (False, unit(1, 0, 0x1234, session)),
            (True, unit(0, 3, 0x1235, token(0x82, b""))),
            (False, unit(1, 3, 0x1235, token(0x86, reading))),
        ],
        5094,
        close=False,
    )


def fins_udp():
    request = bytes.fromhex("800002 032400 021120 5c 0101 82 1234 00 0002")
    response = bytes.fromhex("c00002 021120 032400 5c 0101 0000 abcd 1234")
    return [
        packet(request, "udp", dst_port=9600),
        packet(response, "udp", reverse=True, dst_port=9600),
    ]


def fins_tcp():
    def unit(command, body):
        data = bytes.fromhex(body)
        return b"FINS" + struct.pack("!III", 8 + len(data), command, 0) + data

    return conversation_packets(
        [
            (True, unit(0, "00000011")),
            (False, unit(1, "00000011 00000024")),
            (True, unit(2, "800002 002400 001100 5d 0101 02 0123 07 0003")),
            (False, unit(2, "c00002 001100 002400 5d 0101 0000 010001")),
        ],
        9600,
        close=False,
    )


def ads():
    def unit(command, flags, invoke, body):
        client = struct.pack("<6BH", 192, 0, 2, 1, 1, 1, 32768)
        server = struct.pack("<6BH", 198, 51, 100, 2, 1, 1, 851)
        addresses = server + client if flags == 4 else client + server
        header = struct.pack("<HI", 0, 32 + len(body)) + addresses
        return header + struct.pack("<HHIII", command, flags, len(body), 0, invoke) + body

    return conversation_packets(
        [
            (True, unit(2, 4, 0x12345678, struct.pack("<III", 0x4020, 0x1234, 4))),
            (False, unit(2, 5, 0x12345678, struct.pack("<III", 0, 4, 0x12345678))),
            (True, unit(4, 4, 0x12345679, b"")),
            (False, unit(4, 5, 0x12345679, struct.pack("<IHH", 0, 5, 0x3456))),
        ],
        48898,
        close=False,
    )


def hart_fields(data):
    d = data["fields"]
    fields = {
        "hart_ip.version": int(d["version"]),
        "hart_ip.message_type": int(d["message_type"]),
        "hart_ip.message_id": int(d["message_id"]),
        "hart_ip.status": int(d["status"]),
        "hart_ip.transaction_id": int(d["sequence"]),
        "hart_ip.msg_length": int(d["byte_count"]),
    }
    if int(d["message_id"]) == 0:
        fields["hart_ip.session_init.master_type"] = int(d["master_type"])
        fields["hart_ip.session_init.inactivity_close_timer"] = int(d["inactivity_close_ms"])
        return fields

    # TShark presents the long address as a single five-byte value.
    address = (
        int(d["primary_master"]) << 39
        | int(d["burst_mode"]) << 38
        | int(d["address_device_type_low14"]) << 24
        | int(d["address_device_id"])
    )
    fields["hart_ip.pt.long_address"] = address.to_bytes(5, "big").hex()
    fields["hart_ip.pt.delimiter"] = int(d["delimiter"])
    fields["hart_ip.pt.command"] = int(d["command"])
    fields["hart_ip.pt.length"] = int(d["token_byte_count"])
    fields["hart_ip.pt.checksum"] = int(d["check_byte"])
    if int(d["message_type"]) == 1:
        fields["hart_ip.pt.response_code"] = int(d["response_code"])
        fields["hart_ip.pt.device_status"] = int(d["device_status"])
        fields["hart_ip.pt.rsp.pv_units"] = int(d["primary_variable_units"])
        bits = int(d["primary_variable_bits"]).to_bytes(4, "big")
        fields["hart_ip.pt.rsp.pv"] = [struct.unpack("!f", bits)[0]]
    return fields


def fins_fields(data):
    d = data["fields"]
    fields = {}
    if "length" in d:
        fields["omron.tcp.length"] = int(d["length"])
        fields["omron.tcp.command"] = int(d["command"])
        fields["omron.tcp.error_code"] = int(d["error_code"])
        if int(d["command"]) in (0, 1):
            fields["omron.tcp.client_node_address"] = int(d["client_node"])
            if int(d["command"]) == 1:
                fields["omron.tcp.server_node_address"] = int(d["server_node"])
            return fields

    fields.update(
        {
            "omron.icf": int(d["control"]),
            "omron.gct": int(d["gateway_count"]),
            "omron.dna": int(d["destination_network"]),
            "omron.da1": int(d["destination_node"]),
            "omron.da2": int(d["destination_unit"]),
            "omron.sna": int(d["source_network"]),
            "omron.sa1": int(d["source_node"]),
            "omron.sa2": int(d["source_unit"]),
            "omron.sid": int(d["service_id"]),
            "omron.command": int(d["fins_command" if "length" in d else "command"]),
        }
    )
    if int(d["response"]):
        fields["omron.response.code"] = int(d["end_code"])
    else:
        fields["omron.memory.area.read"] = int(d["memory_area"])
        fields["omron.memory.address"] = int(d["word_address"])
        fields["omron.memory.address.bits"] = int(d["bit_address"])
        fields["omron.memory.numitems"] = int(d["element_count"])
    return fields


def ads_fields(data):
    d = data["fields"]
    fields = {
        "ams.sendernetid": d["source_net_id"],
        "ams.senderport": int(d["source_port"]),
        "ams.targetnetid": d["target_net_id"],
        "ams.targetport": int(d["target_port"]),
        "ams.cmdid": int(d["command"]),
        "ams.stateflags": int(d["state_flags"]),
        "ams.cbdata": int(d["data_length"]),
        "ams.errorcode": int(d["error_code"]),
        "ams.invokeid": int(d["invoke_id"]),
    }
    if int(d["response"]):
        fields["ams.adsresult"] = int(d["result"])
        if int(d["command"]) == 2:
            fields["ams.ads_cblength"] = int(d["returned_length"])
        else:
            fields["ams.ads_state"] = int(d["ads_state"])
            fields["ams.ads_devicestate"] = int(d["device_state"])
    elif int(d["command"]) == 2:
        fields["ams.ads_indexgroup"] = int(d["index_group"])
        fields["ams.ads_indexoffset"] = int(d["index_offset"])
        fields["ams.ads_cblength"] = int(d["read_length"])
    return fields


CASES = {
    "hart_ip": Profile(hart_ip, hart_fields, range(4, 8), 42),
    "fins_udp": Profile(fins_udp, fins_fields, [1, 2], 25),
    "fins_tcp": Profile(fins_tcp, fins_fields, range(4, 8), 40),
    "ads": Profile(ads, ads_fields, range(4, 8), 44),
}
