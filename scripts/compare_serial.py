"""Compare selected fields from non-Ethernet capture records."""

from scripts.compare_industrial import bacnet_fields
from scripts.demo import require
from scripts.product_fixtures import mstp_services, radio_packets, socketcan_packets
from scripts.wire_comparison import Profile


def mstp(data):
    d = data["fields"]
    # MS/TP sends its CRC low byte first. TShark prints that octet pair in wire order.
    crc = int(d["data_crc"]).to_bytes(2, "little")
    return {
        "mstp.frame_type": int(d["frame_type"]),
        "mstp.dst": int(d["destination"]),
        "mstp.src": int(d["source"]),
        "mstp.len": int(d["data_length"]),
        "mstp.hdr_crc": int(d["header_crc"]),
        "mstp.data_crc": int.from_bytes(crc, "big"),
        "bacnet.version": int(d["npdu_version"]),
        "bacnet.control": int(d["npdu_control"]),
        **bacnet_fields(data),
    }


def bit(value):
    require(value in ("0", "1"), "comparison", "MAC flag must be a single bit")
    return "True" if value == "1" else "False"


def mac(data):
    d = data["fields"]
    fields = {
        "wpan.fcf": int(d["mac_frame_control"]),
        "wpan.frame_type": int(d["frame_type"]),
        "wpan.security": bit(d["security_enabled"]),
        "wpan.pending": bit(d["frame_pending"]),
        "wpan.ack_request": bit(d["ack_request"]),
        "wpan.pan_id_compression": bit(d["pan_compression"]),
        "wpan.dst_addr_mode": int(d["destination_address_mode"]),
        "wpan.src_addr_mode": int(d["source_address_mode"]),
        "wpan.version": int(d["frame_version"]),
        "wpan.seq_no": int(d["mac_sequence"]),
    }
    if "fcs" in d:
        fields["wpan.fcs"] = int(d["fcs"])
    if "destination_pan" in d:
        fields.update(
            {
                "wpan.dst_pan": int(d["destination_pan"]),
                "wpan.dst16": int(d["destination_address"]),
                "wpan.src16": int(d["source_address"]),
            }
        )
    return fields


def socketcan(data):
    d = data["fields"]
    fields = {
        "can.id": int(d["can_id"]),
        "can.flags.xtd": bit(d["extended"]),
        "can.len": int(d["requested_length"] if "requested_length" in d else d["data_length"]),
    }
    if "fd_flags" in d:
        fields.update(
            {
                "canfd.flags.brs": bit(d["bit_rate_switch"]),
                "canfd.flags.esi": bit(d["error_state_indicator"]),
                "canfd.flags.fdf": bit(d["fdf"]),
            }
        )
    else:
        fields["can.flags.rtr"] = bit(d["remote_request"])
        fields["can.flags.err"] = bit(d["error_frame"])
        if "len8_dlc" in d:
            fields["can.len8dlc"] = int(d["len8_dlc"])
    return fields


MAC_NO_FCS = Profile(lambda: [frame[:-2] for frame in radio_packets()], mac, [1, 2], 23, link=230)

CASES = {
    "socketcan": Profile(socketcan_packets, socketcan, [1, 2, 3, 4], 23, link=227),
    "bacnet_mstp": Profile(mstp_services, mstp, [1, 2, 3], 39, link=165),
    "ieee802154": Profile(radio_packets, mac, [1, 2], 25, link=195),
}
