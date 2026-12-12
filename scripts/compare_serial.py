"""Compare selected fields from non-Ethernet capture records."""

from scripts.compare_industrial import bacnet_fields
from scripts.demo import require
from scripts.product_fixtures import mstp_services, radio_packets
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
        "wpan.fcs": int(d["fcs"]),
    }
    if "destination_pan" in d:
        fields.update(
            {
                "wpan.dst_pan": int(d["destination_pan"]),
                "wpan.dst16": int(d["destination_address"]),
                "wpan.src16": int(d["source_address"]),
            }
        )
    return fields


CASES = {
    "bacnet_mstp": Profile(mstp_services, mstp, [1, 2, 3], 39, link=165),
    "ieee802154": Profile(radio_packets, mac, [1, 2], 25, link=195),
}
