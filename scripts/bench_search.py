"""Measure pinned search against fresh catalogs with one hit and increasing session counts."""

import argparse
import hashlib
import json
import statistics
import struct
import tempfile
from pathlib import Path

from scripts import demo
from scripts.bench_replay import _session
from scripts.bench_scale import MIB, PROFILE, run
from scripts.fixture_builder import PROTOCOL_UDP, ethernet, ipv4, udp
from scripts.make_rotated_fixtures import sealed_declaration

UDP_PACKETS = 2442
SHAPES = (1, 24, 245, UDP_PACKETS)


def generate(root, sources):
    """A fixed nine-frame TCP conversation and UDP packets spread across sources."""
    path = root / "1.pcap"
    server = bytes((192, 0, 2, 2))
    with path.open("xb") as out:
        out.write(_session(1))
        for i in range(UDP_PACKETS):
            src = (0x0A000001 + i % sources).to_bytes(4, "big")
            payload = udp(bytes(18), src, server, 41000, 502)
            frame = ethernet(ipv4(payload, PROTOCOL_UDP, src, server))
            out.write(struct.pack("<IIII", 1700000002, i, len(frame), len(frame)) + frame)
    digest = hashlib.sha256(path.read_bytes()).digest()
    (root / "chain.json").write_text(json.dumps(sealed_declaration("scale", [digest])))
    return digest.hex(), path.stat().st_size


def trial(root, sources, binaries, reverse, batch_size=None):
    digest, size = generate(root, sources)
    args = [root / "chain.json", root / "ledger", root / "catalog"]
    view, _ = run(root, [binaries[0], "ingest", *args, root, *PROFILE])
    if len(view["sessions"]) != sources + 1:
        raise ValueError("unexpected session count")
    pin = ["--pin", str(view["visibility_sequence"]), view["projection_manifest_sha256"]]
    samples = {}
    for index in sorted(range(len(binaries)), reverse=reverse):
        query, sample = run(
            root, [binaries[index], "query", *args, "--transport", "tcp", *pin, *PROFILE]
        )
        (hit,) = query["sessions"]
        if int(hit["frame_count"]) != 9 or hit not in view["sessions"]:
            raise ValueError("incorrect pinned TCP result")
        samples[str(binaries[index])] = sample
    if batch_size:
        command = [binaries[-1], "query", *args, *pin, *PROFILE, "--transport", "tcp"]
        results, sample = run(
            root, command + ["--next-query", "--transport", "tcp"] * (batch_size - 1), lines=True
        )
        if results != [query] * batch_size:
            raise ValueError("prepared search differs from fresh search")
        samples["batch"] = sample
    if len({samples[str(bin_path)]["output_sha256"] for bin_path in binaries}) != 1:
        raise ValueError("search results disagree")
    return dict(source_sha256=digest, source_bytes=size, samples=samples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--bin", type=Path, default=Path("target/release"))
    parser.add_argument("--batch-size", type=int, choices=range(2, 65), metavar="2..64")
    parser.add_argument("--baseline", type=Path, help="optional comparison pcap-search executable")
    parser.add_argument("--external-bytes", type=int, required=True)
    args = parser.parse_args()
    binaries = [args.bin / "pcap-search"]
    if args.baseline:
        if args.baseline.samefile(binaries[0]):
            parser.error("select a different binary for --baseline")
        binaries.insert(0, args.baseline)
    demo.preflight(args.bin, args.scratch, args.external_bytes, reserve=2 * 1024 * MIB)
    hashes = {}
    for binary in binaries:
        with binary.open("rb") as file:
            hashes[str(binary)] = hashlib.file_digest(file, "sha256").hexdigest()
    for sources in SHAPES:
        trials = []
        for i in range(8):
            with tempfile.TemporaryDirectory(dir=args.scratch) as folder:
                trials.append(trial(Path(folder), sources, binaries, bool(i % 2), args.batch_size))
        medians = {
            name: {
                key: statistics.median(t["samples"][name][key] for t in trials)
                for key in ("elapsed_ns", "user_seconds", "system_seconds", "logical_bytes")
            }
            for name in trials[0]["samples"]
        }
        print(
            json.dumps(
                dict(
                    sessions=sources + 1,
                    packets=UDP_PACKETS + 9,
                    binaries=hashes,
                    profile=PROFILE,
                    batch_size=args.batch_size,
                    medians=medians,
                    p95_ns={
                        name: max(t["samples"][name]["elapsed_ns"] for t in trials)
                        for name in medians
                    },
                    trials=trials,
                )
            ),
            flush=True,
        )


if __name__ == "__main__":
    main()
