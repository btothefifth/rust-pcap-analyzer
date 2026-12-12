"""PTP timing fields across UDP and native Ethernet."""

from scripts.product_fixtures import ptp_messages
from scripts.wire_comparison import Profile


def timing(data):
    f = data["fields"]
    names = {
        "messagetype": "message_type",
        "versionptp": "version",
        "minorversionptp": "minor_version",
        "messagelength": "message_length",
        "domainnumber": "domain_number",
        "flags": "flags",
        "sequenceid": "sequence_id",
        "controlfield": "control",
        "sourceportid": "source_port_number",
    }
    if f["message_type"] == "0":
        names.update(
            {
                "sdr.origintimestamp.seconds": "timestamp_seconds",
                "sdr.origintimestamp.nanoseconds": "timestamp_nanoseconds",
            }
        )
    else:
        names.update(
            {
                "an.origincurrentutcoffset": "current_utc_offset",
                "an.priority1": "grandmaster_priority1",
                "an.priority2": "grandmaster_priority2",
                "an.grandmasterclockaccuracy": "grandmaster_clock_accuracy",
                "an.grandmasterclockclass": "grandmaster_clock_class",
                "an.grandmasterclockvariance": "grandmaster_offset_scaled_log_variance",
                "an.localstepsremoved": "steps_removed",
            }
        )
    result = {"ptp.v2." + name: int(f[field]) for name, field in names.items()}
    result["ptp.v2.logmessageperiod"] = int(f["log_message_interval"])
    result["ptp.v2.clockidentity"] = int(f["source_clock_identity_hex"], 16)
    if "grandmaster_identity_hex" in f:
        result["ptp.v2.an.grandmasterclockidentity"] = int(f["grandmaster_identity_hex"], 16)
    return result


CASES = {"ptp": Profile(ptp_messages, timing, [1, 2, 3], 45)}
