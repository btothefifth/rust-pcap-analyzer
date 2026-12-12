"""Match RFC 1006 transport fields and two different upper-layer conversations."""

from scripts.product_fixtures import mms_packets, s7_setup_packets
from scripts.wire_comparison import Profile


def s7_fields(data):
    f = data["fields"]
    if "cotp_control" in f:
        params = f["cotp_parameters"]
        return {
            "tpkt.length": int(f["tpkt_length"]),
            "cotp.li": int(f["cotp_length_indicator"]),
            "cotp.type": int(f["tpdu_type"]) >> 4,
            "cotp.srcref": int(f["source_reference"]),
            "cotp.destref": int(f["destination_reference"]),
            "cotp.class": int(f["transport_class"]),
            "cotp.parameter_code": [p["code"] for p in params],
            "cotp.tpdu_size": params[-1]["tpdu_size_bytes"],
        }
    size = "requested_pdu_length" if f["rosctr"] == "1" else "negotiated_pdu_length"
    return {
        "s7comm.header.rosctr": int(f["rosctr"]),
        "s7comm.header.pduref": int(f["pdu_reference"]),
        "s7comm.header.parlg": int(f["parameter_length"]),
        "s7comm.header.datlg": int(f["data_length"]),
        "s7comm.param.func": int(f["function"]),
        "s7comm.param.maxamq_calling": int(f["max_amq_calling"]),
        "s7comm.param.maxamq_called": int(f["max_amq_called"]),
        "s7comm.param.pdu_length": int(f[size]),
    }


def mms_fields(data):
    f = data["fields"]
    request = f["mms_direction"] == "request"
    service = int(f["mms_service"])
    choice = "mms.confirmedServiceRequest" if request else "mms.confirmedServiceResponse"
    out = {
        "cotp.type": int(f["tpdu_type"]) >> 4,
        "pres.presentation_context_identifier": int(f["presentation_context_id"]),
        "mms.invokeID": int(f["invoke_id"]),
        choice: service,
    }
    if request:
        out["mms.listOfVariable"] = int(f["mms_variable_count"])
        if service == 5:
            out["mms.listOfData"] = int(f["mms_data_count"])
            out["mms.Data"] = [v["data_tag"] for v in f["mms_data"]]
            out["mms.unsigned"] = int(f["mms_data"][0]["value"])
    else:
        good, bad = f["mms_results"]
        out["mms.failure"] = bad["data_access_error"]
        out["mms.listOfAccessResult" if service == 4 else "mms.write"] = int(f["mms_result_count"])
        if service == 4:
            out["mms.success"] = good["data_tag"]
            out["mms.integer"] = int(good["value"])
    return out


CASES = {
    "s7": Profile(s7_setup_packets, s7_fields, [4, 5, 6, 7], 32),
    "mms": Profile(mms_packets, mms_fields, [7, 8, 9, 10], 27),
}
