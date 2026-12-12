"""Cross-check two synthetic, split DNP3 responses with TShark and both native readers."""

import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from scripts import demo
from scripts.demo import require
from scripts.make_semantic_fixtures import handshake, link, pcap, tcp

DEADBANDS = bytes.fromhex("22010007073412 220200080878563412 22030009090000c03f")
TIME = bytes.fromhex("32020701 010203040506 070809fe")


def capture(objects):
    reply = link(bytes.fromhex("c0c0810000") + objects, True)
    packets = handshake(20000)
    for offset, chunk in [(0, reply[:21]), (21, reply[21:])]:
        packets.append(tcp(chunk, 5001 + offset, 1001, 24, reverse=True, port=20000))
    return pcap(packets)


def reference(raw):
    fields = ["obj", "point_index", "ana.int", "ana.float", "unknown_data_chunk"]
    args = ["tshark", "-n", "-r", "-", "-c", "5", "-Y", "dnp3.al.obj", "-T", "fields"]
    for field in fields:
        args.extend(["-e", "dnp3.al." + field])
    (line,) = subprocess.check_output(args, input=raw, timeout=10).decode().splitlines()
    return line.split("\t")


def compare(root, binary, objects):
    raw = capture(objects)
    path = root / "split.pcap"
    path.write_bytes(raw)
    snap = json.loads(
        subprocess.check_output(
            [binary / "pcap-evidence", "analyze", path, "--max-input-mib", "1"], timeout=10
        )
    )
    (message,) = snap["applications"][0]["data"]["messages"]
    report = message["object_semantic_subset"]
    require(report["status"] == "decoded_subset", "decode", "objects")
    values = []
    for record in report["records"]:
        for field in record["fields"]:
            if field["name"] not in ("time", "interval", "value"):
                continue
            values.append(field["value"])
            evidence = field["evidence"]
            wire = bytearray()
            for span in evidence["spans"]:
                start = int(span["record_offset"]) + 16 + int(span["packet_start"])
                wire.extend(raw[start : start + int(span["end"]) - int(span["start"])])
            require(
                hashlib.sha256(wire).hexdigest() == evidence["reconstructed_sha256"],
                "span",
                "value",
            )
    workspace = root / "depth"
    subprocess.run(
        [
            binary / "pcap-depth",
            "analyze",
            path,
            "--workspace",
            workspace,
            "--max-source-bytes",
            "8192",
            "--max-output-bytes",
            "1048576",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        timeout=10,
    )
    with (workspace / "events.ndjson").open("rb") as src:
        reports = [json.loads(line).get("event", {}).get("data", {}) for line in src]
    (event,) = [row for row in reports if row and row.get("depth_fragments")]
    obj, indices, integers, floats, chunk = reference(raw)
    if objects == DEADBANDS:
        require(
            (obj, indices, integers, floats)
            == ("0x2201,0x2202,0x2203", "7,8,9", "4660,305419896", "1.5"),
            "reference",
            "deadbands",
        )
        require(values == [*integers.split(","), "3fc00000"], "snapshot", "deadbands")
        expected = [
            dict(point_index=str(i + 7), group=34, variation=i + 1, value=v)
            for i, v in enumerate(
                [*values[:2], dict(kind="ieee754_bits", bits="0000c03f", byte_order="little")]
            )
        ]
    else:
        require(
            obj == "0x3202" and bytes.fromhex(chunk.replace(":", "")) == TIME[4:],
            "reference",
            "interval_bytes",
        )
        require(values == ["6618611909121", "4262004743"], "snapshot", "interval")
        expected = [
            dict(
                point_index="0", group=50, variation=2, raw_time_ms48=values[0], interval=values[1]
            )
        ]
    for report in [*event["depth_fragments"], event["depth_assembled"]]:
        actual = [f["value"] for f in report["fields"] if f["name"].startswith("point[")]
        require(actual == expected, "depth", obj)
    return dict(objects=obj, values=values, capture_sha256=hashlib.sha256(raw).hexdigest())


def main():
    args = demo.common_parser(__doc__).parse_args()
    results = []
    for objects in (DEADBANDS, TIME):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            demo.preflight(args.bin, root, args.external_bytes, reserve=8 << 20)
            results.append(compare(root, args.bin, objects))
    print(json.dumps(results))


if __name__ == "__main__":
    main()
