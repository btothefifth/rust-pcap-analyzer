"""PTP timing fields across UDP and native Ethernet."""

from scripts.product_fixtures import packet, ptp_messages, ptp_sync
from scripts.wire_comparison import Profile


def ptp_profiles():
    frames = ptp_messages()
    for kind, control in [(1, 1), (2, 5), (3, 5), (8, 2), (9, 3), (10, 5)]:
        payload = bytearray(ptp_sync())
        payload[0] = kind
        payload[32] = control
        payload[8:16] = (-2 * 65536).to_bytes(8, "big", signed=True)
        if kind == 2:
            payload += bytes(10)
        elif kind in (3, 9, 10):
            payload += bytes.fromhex("020000fffe000002 001a")
        payload[2:4] = len(payload).to_bytes(2, "big")
        port = 319 if kind < 8 else 320
        frames.append(packet(bytes(payload), "udp", src_port=port, dst_port=port))
    return frames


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
    kind = int(f["message_type"])
    stamp = {
        0: "sdr.origintimestamp",
        1: "sdr.origintimestamp",
        2: "pdrq.origintimestamp",
        3: "pdrs.requestreceipttimestamp",
        8: "fu.preciseorigintimestamp",
        9: "dr.receivetimestamp",
        10: "pdfu.responseorigintimestamp",
        11: "an.origintimestamp",
    }[kind]
    names[stamp + ".seconds"] = "timestamp_seconds"
    names[stamp + ".nanoseconds"] = "timestamp_nanoseconds"
    if kind == 11:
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
    ns, fraction = divmod(int(f["correction_scaled_ns"]), 1 << 16)
    result["ptp.v2.correction.ns"] = ns
    result["ptp.v2.correction.subns"] = str(fraction / (1 << 16)) if fraction else "0"
    if kind in (3, 9, 10):
        tag = {3: "pdrs", 9: "dr", 10: "pdfu"}[kind]
        requester = "requestingsourceportidentity" if kind == 9 else "requestingportidentity"
        result[f"ptp.v2.{tag}.{requester}"] = int(f["requesting_clock_identity_hex"], 16)
        result[f"ptp.v2.{tag}.requestingsourceportid"] = int(f["requesting_port_number"])
    if "grandmaster_identity_hex" in f:
        result["ptp.v2.an.grandmasterclockidentity"] = int(f["grandmaster_identity_hex"], 16)
    return result


CASES = {"ptp": Profile(ptp_profiles, timing, range(1, 10), 149)}
