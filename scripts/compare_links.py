"""Cross-check link fields on the original Ethernet bytes."""

from scripts.product_fixtures import links
from scripts.wire_comparison import Profile


def dcp():
    header = bytes.fromhex("010ecf000000 020000000001 8892")
    return [
        header + bytes.fromhex("fefd 0300 01020304 0000 0006 0102 0202 0203"),
        header + bytes.fromhex("fefe 0500 01020304 0020 0004 ffff 0000"),
    ]


def ethercat():
    return [
        bytes.fromhex("ffffffffffff 020000000001 88a4 0e10 04 35 1200 0401 0200 3412 1234 0200")
    ]


def ethercat_fields(data):
    fields = data["fields"]
    (d,) = fields["ethercat_datagrams"]
    return {
        "ecatf.length": int(fields["frame_length"]),
        "ecatf.type": int(fields["frame_type"]),
        "ecat.cmd": d["command"],
        "ecat.idx": d["index"],
        "ecat.adp": d["station_address"],
        "ecat.ado": d["address_offset"],
        "ecat.subframe.length": d["data_length"],
        "ecat.int": d["irq"],
        "ecat.cnt": d["working_counter"],
    }


def dcp_fields(data):
    fields = data["fields"]
    return {
        "pn_rt.frame_id": int(fields["frame_id"]),
        "pn_dcp.service_id": int(fields["dcp_service_id"]),
        "pn_dcp.service_type": int(fields["dcp_service_type"]),
        "pn_dcp.xid": int(fields["transaction_id"]),
        "pn_dcp.data_length": int(fields["dcp_data_length"]),
    }


def goose_fields(data):
    fields = data["fields"]
    return {
        "goose.appid": int(fields["app_id"]),
        "goose.length": int(fields["length"]),
        "goose.timeAllowedtoLive": int(fields["time_allowed_to_live_ms"]),
        "goose.stNum": int(fields["state_number"]),
        "goose.sqNum": int(fields["sequence_number"]),
        "goose.confRev": int(fields["configuration_revision"]),
        "goose.numDatSetEntries": int(fields["num_dataset_entries"]),
    }


def sampled_fields(data):
    fields = data["fields"]
    envelope = {f["name"]: f["value"] for f in fields["iec61850_fields"]}
    (asdu,) = envelope["asdus"]
    values = {f["name"]: f["value"] for f in asdu["value"]}
    return {
        "sv.appid": int(fields["app_id"]),
        "sv.length": int(fields["length"]),
        "sv.noASDU": int(fields["asdu_count"]),
        "sv.smpCnt": values["sample_count"],
        "sv.confRev": values["configuration_revision"],
        "sv.smpSynch": values["sample_synchronization"],
    }


CASES = {
    "goose": Profile(lambda: [links()["goose"][0]], goose_fields, [1], 7),
    "sampled_values": Profile(lambda: [links()["sampled_values"][0]], sampled_fields, [1], 6),
    "profinet_rt": Profile(dcp, dcp_fields, [1, 2], 10),
    "ethercat": Profile(ethercat, ethercat_fields, [1], 9),
}
