import struct

from scripts.product_fixtures import crc, packet
from scripts.wire_comparison import Profile


def unit(name, code, format_word, ph, an, dg, freq, revision):
    return (
        struct.pack("!16sHHHHH", name.ljust(16), code, format_word, ph, an, dg)
        + b"".join(("channel-%d" % n).encode().ljust(16) for n in range(ph + an + 16 * dg))
        + struct.pack("!I", 10000) * (ph + an + dg)
        + struct.pack("!HH", freq, revision)
    )


def configuration_frame(units=None):
    if units is None:
        units = [unit(b"Unit A", 37, 3, 1, 0, 0, 0, 6), unit(b"Unit B", 22, 8, 0, 1, 1, 1, 9)]
    body = struct.pack("!IH", 1000000, len(units)) + b"".join(units)
    body += struct.pack("!h", 25)
    frame = struct.pack("!HHHII", 0xAA31, 16 + len(body), 77, 1700000001, 0x10001000) + body
    frame += struct.pack("!H", crc(frame, 16, 0x1021, 0xFFFF, False, 0))
    return frame


def phasor_cfg():
    return [packet(configuration_frame(), "udp", dst_port=4713)]


def tftp():
    body = b"\0\1example.dat\0octet\0blksize\x001024\0timeout\x003\0tsize\x000\0windowsize\x0012\0"
    return [packet(body, "udp", dst_port=69)]


def tftp_fields(data):
    d = data["fields"]
    return {
        "tftp.opcode": int(d["opcode"]),
        "tftp.source_file": (int(d["filename_length"]), d["filename_sha256"]),
        "tftp.type": d["mode"],
        "tftp.option.value": [
            int(d[name])
            for name in ("block_size", "timeout_seconds", "transfer_size", "window_size")
        ],
    }


def phasor_fields(data):
    d = data["fields"]
    units = d["phasor_units"]
    return {
        "synphasor.frtype": int(d["frame_type"]),
        "synphasor.version": int(d["version"]),
        "synphasor.frsize": int(d["frame_size"]),
        "synphasor.idcode_stream_source": int(d["id_code"]),
        "synphasor.idcode_data_source": [u["id_code"] for u in units],
        "synphasor.fracsec_raw": int(d["fraction_count"]),
        "synphasor.conf.timebase": int(d["time_base"]),
        "synphasor.conf.numpmu": int(d["pmu_count"]),
        "synphasor.conf.fnom": ",".join(
            {50: "True", 60: "False"}[u["nominal_frequency_hz"]] for u in units
        ),
        "synphasor.conf.cfgcnt": [u["configuration_change_count"] for u in units],
        "synphasor.timeqal.lspend": str(d["leap_second_pending"] == "1"),
    }


CASES = {
    "c37118": Profile(phasor_cfg, phasor_fields, [1], 11),
    "tftp": Profile(tftp, tftp_fields, [1], 4),
}
