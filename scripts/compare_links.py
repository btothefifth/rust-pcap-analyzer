"""Cross-check link fields on the original Ethernet bytes."""

from scripts.product_fixtures import links, powerlink, spanning_tree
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


def stp_fields(data):
    fields = data["fields"]
    result = {
        "stp.protocol": int(fields["protocol_id"]),
        "stp.version": int(fields["version"]),
        "stp.type": int(fields["bpdu_type"]),
    }

    def mac(name):
        return bytes.fromhex(fields[name])[2:].hex(":")

    def seconds(name):
        return format(int(fields[name]) / 256, "g")

    if "flags" in fields:
        result.update(
            {
                "stp.flags": int(fields["flags"]),
                "stp.root.hw": mac("root_id"),
                "stp.root.cost": int(fields["root_path_cost"]),
                "stp.bridge.hw": mac(
                    "bridge_id" if "bridge_id" in fields else "cist_regional_root_id"
                ),
                "stp.port": int(fields["port_id"]),
                "stp.msg_age": seconds("message_age_ticks_256"),
                "stp.max_age": seconds("max_age_ticks_256"),
                "stp.hello": seconds("hello_time_ticks_256"),
                "stp.forward": seconds("forward_delay_ticks_256"),
            }
        )
    if "version1_length" in fields:
        result["stp.version_1_length"] = int(fields["version1_length"])
    if "mst_instances" in fields:
        rows = fields["mst_instances"]
        result.update(
            {
                "mstp.version_3_length": int(fields["version3_length"]),
                "mstp.config_format_selector": int(fields["mst_configuration_format"]),
                "mstp.config_revision_level": int(fields["mst_revision"]),
                "mstp.config_digest": fields["mst_digest"],
                "mstp.cist_internal_root_path_cost": int(fields["cist_internal_root_path_cost"]),
                "mstp.cist_bridge.hw": mac("cist_bridge_id"),
                "mstp.cist_remaining_hops": int(fields["remaining_hops"]),
                "mstp.msti.flags": [r["flags"] for r in rows],
                "mstp.msti.msti_id": [r["mstid"] for r in rows],
                "mstp.msti.root_cost": [r["internal_root_path_cost"] for r in rows],
                "mstp.msti.remaining_hops": [r["remaining_hops"] for r in rows],
            }
        )
    return result


def powerlink_fields(data):
    fields = data["fields"]
    kind = int(fields["message_type"])
    result = {
        "epl.mtyp": kind,
        "epl.dest": int(fields["destination"]),
        "epl.src": int(fields["source"]),
    }
    body = {
        1: {"soc.flags": "flags1", "soc.relativetime": "relative_time_us"},
        3: {"preq.flags": "flags1", "preq.pdov": "pdo_version", "preq.size": "pdo_size"},
        4: {
            "pres.stat": "nmt_state",
            "pres.flags": "flags1",
            "pres.pdov": "pdo_version",
            "pres.size": "pdo_size",
        },
        5: {
            "soa.stat": "nmt_state",
            "soa.svid": "requested_service_id",
            "soa.svtg": "requested_service_target",
            "soa.eplv": "epl_version",
        },
        6: {"asnd.svid": "service_id"},
    }[kind]
    result.update({"epl." + k: int(fields[v]) for k, v in body.items()})
    return result


CASES = {
    "stp": Profile(spanning_tree, stp_fields, [1, 2, 3, 4], 52),
    "powerlink": Profile(powerlink, powerlink_fields, [1, 2, 3, 4, 5], 29),
    "goose": Profile(lambda: [links()["goose"][0]], goose_fields, [1], 7),
    "sampled_values": Profile(lambda: [links()["sampled_values"][0]], sampled_fields, [1], 6),
    "profinet_rt": Profile(dcp, dcp_fields, [1, 2], 10),
    "ethercat": Profile(ethercat, ethercat_fields, [1], 9),
}
