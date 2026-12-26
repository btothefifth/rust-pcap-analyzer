#!/usr/bin/env python3
"""Pin the observable output of every command-line tool over the checked-in fixtures.

    python3 scripts/golden.py --check     compare against golden/
    python3 scripts/golden.py --update    rewrite golden/

Each case runs one binary from the build directory and records its exit code,
stdout, stderr and any files it wrote. Text up to 64 KiB is stored in full so a
diff is readable; anything larger or binary is stored as length and SHA-256.
A case that changes is a behaviour change: update it in the same commit and
name it in the commit message.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __package__ is None:
    sys.path.insert(0, str(ROOT))
GOLDEN = ROOT / "golden"
INLINE_LIMIT = 64 * 1024
TIMEOUT_SECONDS = 120


def binary_dir() -> Path:
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    if not target.is_absolute():
        target = ROOT / target
    return target / os.environ.get("GOLDEN_PROFILE", "debug")


# Case names use these labels, not the directories, so moving fixtures does not rename cases.
FIXTURE_SETS = {
    "tests/fixtures": "crates/snapshot/tests/fixtures",
    "fixtures/semantics": "fixtures/semantics",
    "product/tests/fixtures": "crates/product/tests/fixtures",
    "history/fixtures": "crates/history/fixtures",
}
CASE_NAMES: dict[Path, str] = {}


def captures(*labels: str) -> list[Path]:
    found: list[Path] = []
    for label in labels:
        base = ROOT / FIXTURE_SETS[label]
        for path in sorted(p for p in base.rglob("*") if p.suffix in {".pcap", ".pcapng"}):
            parts = [*label.split("/"), *path.relative_to(base).with_suffix("").parts]
            CASE_NAMES[path] = "__".join(parts) + path.suffix.replace(".", "-")
            found.append(path)
    return found


def case_name(path: Path) -> str:
    return CASE_NAMES[path]


# ---------------------------------------------------------------------------
# Synthetic BGP collector sources. They mirror the smallest valid sources used
# by the Rust command-line tests: two OPENs and one IPv4 unicast announcement.


def _bgp(kind: int, body: bytes) -> bytes:
    return b"\xff" * 16 + struct.pack(">HB", 19 + len(body), kind) + body


def _open(asn: int, router: int) -> bytes:
    return _bgp(1, bytes([4]) + struct.pack(">H", asn) + bytes([0, 90, 192, 0, 2, router, 0]))


def _update(as_width: int) -> bytes:
    path = struct.pack(">H" if as_width == 2 else ">I", 65001)
    attrs = bytes([0x40, 1, 1, 0, 0x40, 2, as_width + 2, 2, 1]) + path
    attrs += bytes([0x40, 3, 4, 192, 0, 2, 1, 0x40, 5, 4]) + struct.pack(">I", 200)
    body = b"\x00\x00" + struct.pack(">H", len(attrs)) + attrs + bytes([24, 198, 51, 100])
    return _bgp(2, body)


def mrt_source(*, with_update=True) -> bytes:
    def record(subtype: int, payload: bytes) -> bytes:
        body = bytes([0xFD, 0xE9, 0xFD, 0xE8, 0, 7, 0, 1, 192, 0, 2, 1, 192, 0, 2, 254]) + payload
        return struct.pack(">IHHI", 100, 16, subtype, len(body)) + body

    return b"".join(
        [
            record(0, bytes([0, 3, 0, 4])),
            record(1, _open(65001, 1)),
            record(6, _open(65000, 254)),
            record(0, bytes([0, 4, 0, 5])),
            record(0, bytes([0, 5, 0, 6])),
            record(1, _update(2)) if with_update else b"",
        ]
    )


def mid_session_source() -> bytes:
    """Two AS4-subtype UPDATEs (one an RFC 8050 ADD-PATH subtype) of a session
    whose state and OPENs the source never recorded, as in a collector updates
    file that starts mid-session."""

    def record(subtype: int, payload: bytes) -> bytes:
        body = struct.pack(">IIHH", 65001, 65000, 0, 1) + bytes([192, 0, 2, 1, 192, 0, 2, 254])
        body += payload
        return struct.pack(">IHHI", 100, 16, subtype, len(body)) + body

    # ORIGIN, a four-octet AS_PATH and NEXT_HOP: no LOCAL_PREF, as from an
    # external peer, so the unknown peer relationship leaves routes decoded.
    attributes = bytes([0x40, 1, 1, 0, 0x40, 2, 6, 2, 1]) + struct.pack(">I", 65001)
    attributes += bytes([0x40, 3, 4, 192, 0, 2, 1])

    def update(nlri: bytes) -> bytes:
        return _bgp(2, b"\x00\x00" + struct.pack(">H", len(attributes)) + attributes + nlri)

    return record(4, update(bytes([24, 198, 51, 100]))) + record(
        9, update(struct.pack(">I", 7) + bytes([24, 203, 0, 113]))
    )


def rib_source() -> bytes:
    """A TABLE_DUMP_V2 peer index table and one IPv4 unicast RIB entry."""

    def record(subtype: int, body: bytes) -> bytes:
        return struct.pack(">IHHI", 100, 13, subtype, len(body)) + body

    peers = (
        bytes([192, 0, 2, 254])
        + struct.pack(">HH", 0, 1)
        + bytes([0, 192, 0, 2, 1, 192, 0, 2, 1])
        + struct.pack(">H", 65001)
    )
    attributes = (
        bytes([0x40, 1, 1, 0, 0x40, 2, 6, 2, 1])
        + struct.pack(">I", 65001)
        + bytes([0x40, 3, 4, 192, 0, 2, 1])
    )
    entry = struct.pack(">HIH", 0, 90, len(attributes)) + attributes
    rib = struct.pack(">I", 0) + bytes([24, 198, 51, 100]) + struct.pack(">H", 1) + entry
    return record(1, peers) + record(2, rib)


def bmp_source() -> bytes:
    peer = bytes(2) + bytes(20) + bytes([192, 0, 2, 1]) + struct.pack(">I", 65001)
    peer += bytes([192, 0, 2, 1]) + struct.pack(">II", 100, 0)

    def record(kind: int, body: bytes) -> bytes:
        return bytes([3]) + struct.pack(">IB", 6 + len(body), kind) + body

    up = peer + bytes(12) + bytes([192, 0, 2, 254, 0, 179, 0x9C, 0x40])
    up += _open(65000, 254) + _open(65001, 1)
    return record(3, up) + record(0, peer + _update(4))


# ---------------------------------------------------------------------------


def digest(data: bytes) -> dict:
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def render(data: bytes, scrub: list[tuple[str, str]]) -> dict | str:
    """Full text when small and UTF-8, otherwise length and digest."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return digest(data)
    for old, new in scrub:
        text = text.replace(old, new)
    if len(text.encode("utf-8")) > INLINE_LIMIT:
        return digest(text.encode("utf-8"))
    return text


def run(
    binary: str, args: list[str], scrub: list[tuple[str, str]], outputs: Path | None = None
) -> dict:
    command = [str(binary_dir() / binary), *args]
    done = subprocess.run(
        command, cwd=ROOT, capture_output=True, timeout=TIMEOUT_SECONDS, check=False
    )
    result: dict = {
        "exit": done.returncode,
        "stdout": render(done.stdout, scrub),
        "stderr": render(done.stderr, scrub),
    }
    if outputs is not None and outputs.exists():
        files = {}
        for path in sorted(p for p in outputs.rglob("*") if p.is_file()):
            files[path.relative_to(outputs).as_posix()] = render(path.read_bytes(), scrub)
        result["files"] = files
    return result


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def snapshot_coordinates(value):
    """Compare replay evidence with the original, single-file coordinates."""
    if isinstance(value, dict):
        if "record_offset" in value and "frame" in value:
            keys = ("frame", "record_offset", "packet_start", "start", "end")
            return {k: v for k, v in value.items() if k in keys}
        return {
            ("schema" if k == "projected_from" else k): snapshot_coordinates(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [snapshot_coordinates(v) for v in value]
    return value


def check_selected_window(capture: Path, scratch: Path, split: int, scrub: list) -> None:
    """One unrelated SYN evicts the TCP window between halves of the request."""
    raw = capture.read_bytes()
    other = (ROOT / "fixtures/semantics/iec104_session.pcap").read_bytes()
    syn = other[24 : 40 + struct.unpack_from("<I", other, 32)[0]]
    mix = scratch / "interleaved.pcap"
    mix.write_bytes(raw[:split] + syn + raw[split:])
    index = scratch / "window-index"
    built = run(
        "pcap-index",
        [
            "build",
            str(mix),
            str(index),
            "--object-key",
            "mix",
            "--object-version",
            "1",
            "--work-bytes",
            "4194304",
            "--sort-memory",
            "196608",
        ],
        scrub,
    )
    if built["exit"]:
        raise ValueError(built["stderr"])
    (directory,) = (index / "runs").iterdir()
    (chosen,) = [
        json.loads(s)["identity"]
        for s in (directory / "sessions.ndjson").read_text().splitlines()
        if json.loads(s)["first_frame"] == "1"
    ]
    dest = scratch / "window-export"
    dest.mkdir()
    export = run(
        "pcap-session", ["export-session", str(directory), str(mix), str(dest), chosen], scrub
    )
    if export["exit"]:
        raise ValueError(export["stderr"])
    for path, expect_mapping in [(mix, False), (dest / "session.pcapng", True)]:
        events = run(
            "pcap-stream",
            [
                "analyze",
                str(path),
                "--active-flows",
                "1",
                "--source-bytes",
                "4096",
                "--run-id",
                "selected-window",
            ],
            scrub,
        )
        if events["exit"] or ('"read_mapping":{' in events["stdout"]) != expect_mapping:
            raise ValueError(f"unexpected mapping in {path.name}: {events['stderr']}")
        if not expect_mapping and "active_state_budget" not in events["stdout"]:
            raise ValueError("missing eviction")
    replay = run("pcap-session", ["replay-session", str(dest)], scrub)
    if replay["exit"] or '"read_mapping":{' not in replay["stdout"]:
        raise ValueError("replay did not join selected packets")


def session_cases(
    cases: dict[str, dict], capture: Path, directory: Path, scratch: Path, scrub: list
) -> None:
    # Cross-check the complete export independently of the Rust reader. The
    # fixture contains exactly one FC23 session and a request split on the wire.
    from tools.evidence.containers import Reader

    session = json.loads((directory / "sessions.ndjson").read_text())["identity"]
    sources = [str(directory), rel(capture)]
    cases["export/audit"] = run("pcap-session", ["audit-source", *sources], scrub)
    cases["export/plan"] = run("pcap-session", ["plan", *sources, session], scrub)
    with capture.open("rb") as source:
        expected = list(Reader(source).packets())
    for fmt in ("pcapng", "pcap-us", "pcap-ns"):
        dest = scratch / fmt
        dest.mkdir()
        result = run(
            "pcap-session",
            ["export-session", *sources, str(dest), session, "--format", fmt],
            scrub,
            dest,
        )
        cases[f"export/manifest/{fmt}"] = result
        if result["exit"]:
            raise ValueError(result["stderr"])
        path = dest / ("session.pcapng" if fmt == "pcapng" else "session.pcap")
        with path.open("rb") as exported:
            actual = list(Reader(exported).packets())
        for old, new in zip(expected, actual, strict=True):
            if (old.data, old.original_length, old.link) != (
                new.data,
                new.original_length,
                new.link,
            ):
                raise ValueError(f"changed export packet {old.frame}")
            if (old.ticks * (1000 if fmt == "pcap-ns" else 1), 9 if fmt == "pcap-ns" else 6, 0) != (
                new.ticks,
                new.resolution,
                new.offset,
            ):
                raise ValueError(f"changed export clock {old.frame}")
        cases[f"export/replay/{fmt}"] = run("pcap-session", ["replay-session", str(dest)], scrub)

        replay = json.loads(cases[f"export/replay/{fmt}"]["stdout"])["analysis"]
        original = json.loads(cases[f"snapshot/analyze/{case_name(capture)}"]["stdout"])
        for key in ("applications", "transaction_candidates"):
            if snapshot_coordinates(replay[key]) != original[key]:
                raise ValueError(f"replay changed {key} for {fmt}")
    cases["export/parts"] = run(
        "pcap-session", ["parts", *sources, session, "--part-packets", "4"], scrub
    )
    cases["export/packets"] = run(
        "pcap-session",
        ["packets", *sources, session, "--from", "2", "--count", "3", "--data-bytes", "16"],
        scrub,
    )
    dest = scratch / "part"
    dest.mkdir()
    cases["export/manifest/part"] = run(
        "pcap-session",
        ["export-session", *sources, str(dest), session, "--part", "1-4"],
        scrub,
        dest,
    )
    cases["export/replay/part"] = run("pcap-session", ["replay-session", str(dest)], scrub)
    check_selected_window(capture, scratch, expected[4].record_offset, scrub)


def collect() -> dict[str, dict]:
    cases: dict[str, dict] = {}
    core = captures("tests/fixtures", "fixtures/semantics")
    product = captures("product/tests/fixtures")
    history = captures("history/fixtures")

    with tempfile.TemporaryDirectory(prefix="golden-") as scratch_name:
        scratch = Path(scratch_name)
        scrub = [(str(scratch), "<SCRATCH>"), (str(ROOT), "<ROOT>")]

        for capture in core:
            name = case_name(capture)
            cases[f"snapshot/analyze/{name}"] = run(
                "pcap-evidence", ["analyze", rel(capture)], scrub
            )
            cases[f"snapshot/analyze-evidence-payload/{name}"] = run(
                "pcap-evidence", ["analyze", rel(capture), "--evidence", "--include-payload"], scrub
            )
            cases[f"snapshot/inspect/{name}"] = run(
                "pcap-evidence", ["inspect", rel(capture)], scrub
            )

        # The DNP3 confirmation capture the snapshot tests keep as hex: the
        # only corpus input with a confirmation candidate, whose claims the
        # rendered-claims test reads from this case.
        hex_fixture = ROOT / "crates/snapshot/tests/fixtures/dnp3_confirmations_capture.hex"
        confirmations = scratch / "dnp3_confirmations.pcap"
        confirmations.write_bytes(
            bytes.fromhex(
                next(
                    line
                    for line in hex_fixture.read_text().splitlines()
                    if line and not line.startswith("#")
                )
            )
        )
        cases["snapshot/analyze/dnp3_confirmations"] = run(
            "pcap-evidence", ["analyze", str(confirmations)], scrub
        )
        # The same capture through the stream: its only dnp3.confirmation_candidate event.
        cases["stream/analyze/dnp3_confirmations"] = run(
            "pcap-stream", ["analyze", str(confirmations), "--run-id", "golden"], scrub
        )

        # The snapshot's packet index: build it, verify it, read one packet through it.
        for capture in core:
            if capture.name not in {"ethernet_udp_le_us.pcap", "mixed_sections.pcapng"}:
                continue
            name = case_name(capture)
            index = scratch / f"{name}.pcidx"
            cases[f"snapshot/index/{name}"] = run(
                "pcap-evidence", ["index", rel(capture), "-o", str(index)], scrub
            )
            cases[f"snapshot/verify-index/{name}"] = run(
                "pcap-evidence", ["verify-index", rel(capture), "--index", str(index)], scrub
            )
            cases[f"snapshot/packet/{name}"] = run(
                "pcap-evidence",
                ["packet", rel(capture), "--index", str(index), "--frame", "1"],
                scrub,
            )

        # The snapshot's optional tunnel decoding, over the tunnel fixtures.
        for capture in core + history:
            if "gre" in capture.name:
                cases[f"snapshot/analyze-tunnels/{case_name(capture)}"] = run(
                    "pcap-evidence", ["analyze", rel(capture), "--tunnel-depth", "4"], scrub
                )

        for capture in core + product + history:
            name = case_name(capture)
            cases[f"stream/analyze/{name}"] = run(
                "pcap-stream", ["analyze", rel(capture), "--run-id", "golden"], scrub
            )
            cases[f"stream/analyze-evidence-payload/{name}"] = run(
                "pcap-stream",
                [
                    "analyze",
                    rel(capture),
                    "--run-id",
                    "golden",
                    "--evidence",
                    "--include-payload",
                    "--allow-port-hints",
                ],
                scrub,
            )

        for capture in core + product:
            name = case_name(capture)
            for fmt in ("ndjson", "tlv"):
                cases[f"product/analyze-{fmt}/{name}"] = run(
                    "pcap-product",
                    ["analyze", rel(capture), "--run-id", "golden", "--format", fmt],
                    scrub,
                )
            workspace = scratch / "depth" / name
            workspace.parent.mkdir(parents=True, exist_ok=True)
            cases[f"depth/analyze/{name}"] = run(
                "pcap-depth",
                ["analyze", rel(capture), "--workspace", str(workspace)],
                scrub,
                workspace,
            )
            # OPC UA service bodies are decoded only under an explicit
            # SecurityPolicy#None context; without it they stay opaque.
            if capture.name.startswith("opcua"):
                workspace = scratch / "depth-ua-security-none" / name
                workspace.parent.mkdir(parents=True, exist_ok=True)
                cases[f"depth/analyze-ua-security-none/{name}"] = run(
                    "pcap-depth",
                    ["analyze", rel(capture), "--workspace", str(workspace), "--ua-security-none"],
                    scrub,
                    workspace,
                )
        # Also exercise standalone BPDU decoding without Ethernet or LLC.
        cases["depth/decode/stp_mstp"] = run(
            "pcap-depth",
            ["decode", "stp", "crates/product/tests/fixtures/stp_mstp.bin"],
            scrub,
        )
        cases["product/registry"] = run("pcap-product", ["registry"], scrub)

        for label in (
            "modbus_fc23_split",
            "dnp3_split_valid",
            "dnp3_split_conflict",
            "dnp3_split_gap",
        ):
            source = f"fixtures/semantics/{label}.pcap"
            entry = run("pcap-bundle", ["build", source], scrub)
            cases["bundle/" + label] = entry
            if label == "modbus_fc23_split":
                cases["bundle/omitted"] = run(
                    "pcap-bundle", ["build", source, "--omit-payload"], scrub
                )
                request = scratch / "request.json"
                request.write_text(
                    json.dumps(
                        {
                            "bundle_sha256": json.loads(entry["stdout"])["bundles"][0][
                                "bundle_sha256"
                            ],
                            "bases": ["stored_bundle", "source_records", "reproduced_derivation"],
                        }
                    )
                )
                cases["bundle/check"] = run(
                    "pcap-bundle", ["check", source, "--request", str(request)], scrub
                )

        model = "crates/bundle/tests/fixtures/fc23-map.json"
        source = "fixtures/semantics/modbus_fc23_split.pcap"
        cases["register/model"] = run("pcap-bundle", ["validate-map", model], scrub)
        cases["register/overlay"] = run(
            "pcap-bundle", ["build", source, "--register-map", model], scrub
        )
        for mapped in [False, True]:
            output = scratch / "register-overlay"
            args = ["analyze", source]
            if mapped:
                output.mkdir()
                args += [
                    "--register-map",
                    model,
                    "--interpretations",
                    str(output / "interpretations.json"),
                ]
            tag = "mapped" if mapped else "plain"
            cases["register/product/" + tag] = run("pcap-product", args, scrub, output)
        assert (
            cases["register/product/plain"]["stdout"] == cases["register/product/mapped"]["stdout"]
        )

        for capture in core + history:
            name = case_name(capture)
            root = scratch / "index" / name
            built = run(
                "pcap-index",
                ["build", rel(capture), str(root), "--object-key", name, "--object-version", "g"],
                scrub,
                root,
            )
            cases[f"index/build/{name}"] = built
            cases[f"index/survey/{name}"] = run("pcap-index", ["survey", rel(capture)], scrub)
            if built["exit"] == 0:
                (directory,) = (root / "runs").iterdir()
                cases[f"index/inspect/{name}"] = run(
                    "pcap-index", ["inspect", str(directory), "--frames", "1..2"], scrub
                )

                if capture.name == "modbus_fc23_split.pcap":
                    session_cases(cases, capture, directory, scratch, scrub)

        # Preserve original record bytes on both sides of a rotation. A gap
        # first closes the old session, then a late delivery repairs it.
        raw = (ROOT / "fixtures/semantics/modbus_fc23_split.pcap").read_bytes()
        cut = 24
        for _ in range(4):
            cut += 16 + struct.unpack_from("<I", raw, cut + 8)[0]
        sources = scratch / "members"
        sources.mkdir()
        (sources / "1.pcap").write_bytes(raw[:cut])
        declaration = scratch / "chain.json"
        declaration.write_text(
            json.dumps(
                {
                    "schema": "pcap-evidence.capture-chain.v1",
                    "header": {
                        "capture_point": "tap",
                        "epoch": "07" * 32,
                        "interfaces": [{"id": 12, "link_type": 1, "name": None}],
                    },
                    "members": [
                        {
                            "sequence": n,
                            "object": {"store": "local", "key": "rotation", "version": str(n)},
                            "expected_sha256": None,
                            "mappings": [{"section": 0, "interface": 0, "logical": 12}],
                        }
                        for n in (1, 2)
                    ],
                }
            ),
            encoding="utf-8",
        )
        directory = scratch / "chain"
        chain = [str(declaration), str(directory)]
        cases["index/chain/first"] = run("pcap-index", ["chain", *chain, str(sources)], scrub)
        cases["index/chain/gap"] = run(
            "pcap-index", ["chain-gap", *chain, "2", "5", "5"], scrub, directory
        )
        (sources / "2.pcap").write_bytes(raw[:24] + raw[cut:])
        cases["index/chain/repaired"] = run(
            "pcap-index", ["repair-chain", *chain, str(sources), "2"], scrub, directory
        )
        cases["index/chain/verified"] = run(
            "pcap-index", ["verify-chain", *chain, str(sources)], scrub
        )

        # The same sealed member set is searchable across physical compaction.
        base = [str(declaration), str(scratch / "search-chain"), str(scratch / "catalog")]

        def search(op, label, *argv):
            record = run("pcap-search", [op, *base, *argv], scrub)
            cases["search/" + label] = record
            if record["exit"] != 0:
                raise ValueError(record["stderr"])
            return json.loads(record["stdout"])

        initial = search("ingest", "initial", str(sources))
        pin = ["--pin", initial["visibility_sequence"], initial["projection_manifest_sha256"]]
        identity = initial["sessions"][0]["identity"]
        search("query", "member", "--session", identity, "--member", "2")
        search("manifest", "original")
        merged = search("compact", "compacted", "0")
        if initial["sessions"] != merged["sessions"]:
            raise ValueError("changed logical view after compaction")
        search("manifest", "merged")
        search("sync", "restart", str(sources))
        # The committed history itself, whatever was published or merged above.
        cursor = ["--cursor-sequence", "1"]
        search("sync", "committed", str(sources), *cursor)
        search("query", "committed-query", *cursor)
        copy = scratch / "copy.pcap"
        shutil.copyfile(sources / "1.pcap", copy)
        search("migrate", "moved", "1", "archive", "capture", "v2", str(copy))
        search("cleanup", "collect", "--grace-seconds", "0")
        dest = scratch / "pinned-export"
        dest.mkdir()
        search("export-session", "pinned", identity, str(dest), *pin)

        for capture in core + history:
            name = case_name(capture)
            workspace = scratch / "history" / name
            workspace.parent.mkdir(parents=True, exist_ok=True)
            built = run("pcap-history", ["build", rel(capture), str(workspace)], scrub, workspace)
            cases[f"history/build/{name}"] = built
            if built["exit"] != 0:
                continue
            listing = subprocess.run(
                [str(binary_dir() / "pcap-history"), "generations", rel(capture), str(workspace)],
                cwd=ROOT,
                capture_output=True,
                timeout=TIMEOUT_SECONDS,
                check=False,
            )
            cases[f"history/generations/{name}"] = {
                "exit": listing.returncode,
                "stdout": render(listing.stdout, scrub),
                "stderr": render(listing.stderr, scrub),
            }
            if listing.returncode != 0:
                continue
            for generation in json.loads(listing.stdout)["generations"][:4]:
                for direction in ("0", "1"):
                    cases[f"history/range/{name}/{generation[:16]}-{direction}"] = run(
                        "pcap-history",
                        [
                            "range",
                            rel(capture),
                            str(workspace),
                            generation,
                            direction,
                            "0",
                            "65536",
                        ],
                        scrub,
                    )
                    for protocol in ("modbus", "dnp3"):
                        output = (
                            scratch
                            / "history-app"
                            / name
                            / f"{generation[:16]}-{direction}-{protocol}.ndjson"
                        )
                        output.parent.mkdir(parents=True, exist_ok=True)
                        cases[f"history-app/{protocol}/{name}/{generation[:16]}-{direction}"] = run(
                            "pcap-evidence-history-app",
                            [
                                rel(capture),
                                str(workspace),
                                generation,
                                direction,
                                protocol,
                                str(output),
                            ],
                            scrub,
                            output.parent if output.exists() else None,
                        ) | (
                            {"output": render(output.read_bytes(), scrub)}
                            if output.exists()
                            else {}
                        )

        bgp = scratch / "bgp"
        bgp.mkdir()
        (bgp / "source.mrt").write_bytes(mrt_source())
        (bgp / "source.bmp").write_bytes(bmp_source())
        (bgp / "rib.mrt").write_bytes(rib_source())
        (bgp / "mid-session.mrt").write_bytes(mid_session_source())
        stores: dict[str, Path] = {}
        for kind in ("mrt", "bmp"):
            workspace = bgp / f"{kind}-workspace"
            cases[f"bgp/import-{kind}"] = run(
                "pcap-depth",
                [
                    "bgp",
                    f"import-{kind}",
                    str(bgp / f"source.{kind}"),
                    "--workspace",
                    str(workspace),
                    "--source-id",
                    f"golden-{kind}",
                    "--checkpoint",
                    "golden",
                ],
                scrub,
                workspace,
            )
            stores[kind] = workspace / f"bgp.{kind}"
        # A TABLE_DUMP_V2 RIB entry: collector candidates.
        rib_store_workspace = bgp / "mrt-rib-workspace"
        cases["bgp/import-mrt-rib"] = run(
            "pcap-depth",
            [
                "bgp",
                "import-mrt",
                str(bgp / "rib.mrt"),
                "--workspace",
                str(rib_store_workspace),
                "--source-id",
                "golden-rib",
                "--checkpoint",
                "golden",
            ],
            scrub,
            rib_store_workspace,
        )
        stores["mrt-rib"] = rib_store_workspace / "bgp.mrt"
        stream_workspace = bgp / "stream-workspace"
        cases["bgp/import-mrt-stream"] = run(
            "pcap-depth",
            [
                "bgp",
                "import-mrt-stream",
                str(bgp / "source.mrt"),
                "--workspace",
                str(stream_workspace),
                "--source-id",
                "golden-stream",
                "--checkpoint",
                "golden",
                "--max-source-bytes",
                "1048576",
                "--max-store-bytes",
                "1048576",
                "--max-record-bytes",
                "65536",
                "--max-records",
                "1024",
                "--max-work",
                "16777216",
            ],
            scrub,
            stream_workspace,
        )
        captured = (
            scratch
            / "depth"
            / case_name(ROOT / FIXTURE_SETS["product/tests/fixtures"] / "bgp.pcap")
        )
        for candidate in sorted(captured.glob("*")) if captured.exists() else []:
            if candidate.read_bytes()[:8] == b"PCBGP001":
                stores["captured"] = candidate
        policy_profile = bgp / "policy.txt"
        policy_profile.write_text(
            "schema=pcap-evidence.bgp.persisted-policy.v1\nprovenance=synthetic-explicit-owner\n"
            "comparison_context=router-fixture\nmissing_local_preference=100\n"
            "med_rule=skip\nage_rule=skip\n",
            encoding="utf-8",
        )

        def with_output(name: str, arguments: list[str], output: Path) -> None:
            case = run("pcap-depth", [*arguments, "--output", str(output)], scrub)
            if output.exists():
                case["output"] = render(output.read_bytes(), scrub)
            cases[name] = case

        # A captured session whose UPDATE is opaque route evidence: its store
        # records a decoded continuity gap, which `changes` reports.
        continuity = (
            scratch
            / "depth"
            / case_name(ROOT / FIXTURE_SETS["product/tests/fixtures"] / "bgp_continuity_gap.pcap")
        )
        for candidate in sorted(continuity.glob("*")) if continuity.exists() else []:
            if candidate.read_bytes()[:8] == b"PCBGP001":
                with_output(
                    "bgp/changes/captured-continuity",
                    ["bgp", "changes", str(candidate)],
                    bgp / "captured-continuity-changes.json",
                )

        for kind, store in sorted(stores.items()):
            if not store.exists():
                continue
            for command in ("replay", "state", "export", "query", "changes"):
                with_output(
                    f"bgp/{command}/{kind}",
                    ["bgp", command, str(store)],
                    bgp / f"{kind}-{command}.json",
                )
            for command in ("query", "state"):
                with_output(
                    f"bgp/{command}-external/{kind}",
                    ["bgp", command, str(store), "--peer-relationship", "external"],
                    bgp / f"{kind}-{command}-external.json",
                )
            with_output(
                f"bgp/policy/{kind}",
                [
                    "bgp",
                    "policy",
                    str(store),
                    "--policy-profile",
                    str(policy_profile),
                    "--peer-relationship",
                    "external",
                ],
                bgp / f"{kind}-policy.json",
            )
            # The full evidence profile, a session query, and a full policy result.
            relationship = [] if kind == "captured" else ["--peer-relationship", "external"]
            with_output(
                f"bgp/query-full/{kind}",
                ["bgp", "query", str(store), "--evidence", "full", *relationship],
                bgp / f"{kind}-query-full.json",
            )
            state = bgp / f"{kind}-state.json"
            session = (
                re.search(r'"session":\s*"([^"]+)"', state.read_text()) if state.exists() else None
            )
            if session:
                with_output(
                    f"bgp/query-session/{kind}",
                    ["bgp", "query", str(store), "--session", session.group(1)],
                    bgp / f"{kind}-query-session.json",
                )
            if kind != "captured":
                with_output(
                    f"bgp/policy-full/{kind}",
                    [
                        "bgp",
                        "policy",
                        str(store),
                        "--policy-profile",
                        str(policy_profile),
                        "--evidence",
                        "full",
                        *relationship,
                    ],
                    bgp / f"{kind}-policy-full.json",
                )
        full_bmp = bgp / "bmp-query-full.json"
        if full_bmp.exists():
            route = json.loads(full_bmp.read_text())["routes"][0]

            def text(value: str) -> str:
                return "text:" + "".join(
                    c if (c.isascii() and c.isalnum()) or c in "-._~" else f"%{ord(c):02X}"
                    for c in value
                )

            def expectation(name: str, presence: str, prefix: str) -> str:
                fields = [
                    name,
                    presence,
                    text(route["source_id"]),
                    route["partition_id"],
                    text(route["session"]),
                    route["generation"],
                    str(route["direction"]),
                    text(route["peer"]),
                    text(route["checkpoint_id"]),
                    "absent",
                    str(route["afi"]),
                    str(route["safi"]),
                    prefix,
                    "absent",
                    "origin:65001",
                    "unknown",
                    "unknown",
                    "unknown",
                    "unknown",
                ]
                return "expectation=" + "|".join(fields) + "\n"

            profile = bgp / "expectations.txt"
            profile.write_text(
                "schema=pcap-evidence.bgp.expectation-profile.v2\nprovenance=synthetic-golden\n"
                "time_basis=source_occurrence_order\ncoverage=caller_declared_complete\n"
                + expectation("seen", "present", route["prefix"])
                + expectation("unseen", "absent", "203.0.113.0/24"),
                encoding="utf-8",
            )
            with_output(
                "bgp/expectations/bmp",
                ["bgp", "expectations", str(stores["bmp"]), "--profile", str(profile)],
                bgp / "bmp-expectations.json",
            )
        (bgp / "no-routes.mrt").write_bytes(mrt_source(with_update=False))
        other = bgp / "no-routes-workspace"
        cases["bgp/import-mrt-no-routes"] = run(
            "pcap-depth",
            [
                "bgp",
                "import-mrt",
                str(bgp / "no-routes.mrt"),
                "--workspace",
                str(other),
                "--source-id",
                "golden-no-routes",
                "--checkpoint",
                "golden",
            ],
            scrub,
            other,
        )
        for label, store, evidence in (
            ("associate/mrt-bmp", stores["bmp"], []),
            ("associate-full/mrt-bmp", stores["bmp"], ["--evidence", "full"]),
            ("associate/mrt-no-routes", other / "bgp.mrt", []),
        ):
            if stores["mrt"].exists() and store.exists():
                with_output(
                    f"bgp/{label}",
                    [
                        "bgp",
                        "associate",
                        str(stores["mrt"]),
                        "--with-store",
                        str(store),
                        "--comparison-namespace",
                        "golden",
                        "--clock-policy",
                        "ignore",
                        "--clock-basis",
                        "synthetic-spatial-only",
                        "--peer-relationship",
                        "external",
                        "--other-peer-relationship",
                        "external",
                        *evidence,
                    ],
                    bgp / (label.replace("/", "-") + ".json"),
                )
        stream_store = stream_workspace / "bgp.mrt-stream"
        if stream_store.exists():
            chronology = bgp / "chronology-workspace"
            cases["bgp/chronology/stream"] = run(
                "pcap-depth",
                [
                    "bgp",
                    "chronology",
                    str(stream_store),
                    "--workspace",
                    str(chronology),
                    "--peer-relationship",
                    "unknown",
                    "--max-source-bytes",
                    "1048576",
                    "--max-store-bytes",
                    "4194304",
                    "--max-output-bytes",
                    "2097152",
                ],
                scrub,
                chronology,
            )
            chronology_legacy = bgp / "chronology-legacy-v2-workspace"
            cases["bgp/chronology/stream-legacy-v2"] = run(
                "pcap-depth",
                [
                    "bgp",
                    "chronology",
                    str(stream_store),
                    "--workspace",
                    str(chronology_legacy),
                    "--peer-relationship",
                    "unknown",
                    "--evidence-format",
                    "legacy-v2",
                    "--max-source-bytes",
                    "1048576",
                    "--max-store-bytes",
                    "4194304",
                    "--max-output-bytes",
                    "2097152",
                ],
                scrub,
                chronology_legacy,
            )
            chronology_fields_legacy = bgp / "chronology-fields-legacy-v2-workspace"
            cases["bgp/chronology-fields/stream-legacy-v2"] = run(
                "pcap-depth",
                [
                    "bgp",
                    "chronology",
                    str(stream_store),
                    "--workspace",
                    str(chronology_fields_legacy),
                    "--peer-relationship",
                    "unknown",
                    "--comparison-fields",
                    "per-field-v2",
                    "--evidence-format",
                    "legacy-v2",
                    "--max-source-bytes",
                    "1048576",
                    "--max-store-bytes",
                    "4194304",
                    "--max-output-bytes",
                    "2097152",
                ],
                scrub,
                chronology_fields_legacy,
            )
            rib_workspace = bgp / "rib-stream-workspace"
            cases["bgp/import-mrt-stream-rib"] = run(
                "pcap-depth",
                [
                    "bgp",
                    "import-mrt-stream",
                    str(bgp / "rib.mrt"),
                    "--workspace",
                    str(rib_workspace),
                    "--source-id",
                    "golden-rib",
                    "--checkpoint",
                    "golden",
                    "--max-source-bytes",
                    "1048576",
                    "--max-store-bytes",
                    "1048576",
                    "--max-record-bytes",
                    "65536",
                    "--max-records",
                    "1024",
                    "--max-work",
                    "16777216",
                ],
                scrub,
                rib_workspace,
            )
            rib_chronology = bgp / "rib-chronology-workspace"
            cases["bgp/chronology/rib"] = run(
                "pcap-depth",
                [
                    "bgp",
                    "chronology",
                    str(rib_workspace / "bgp.mrt-stream"),
                    "--workspace",
                    str(rib_chronology),
                    "--peer-relationship",
                    "unknown",
                    "--max-source-bytes",
                    "1048576",
                    "--max-store-bytes",
                    "4194304",
                    "--max-output-bytes",
                    "2097152",
                ],
                scrub,
                rib_chronology,
            )
            fields = bgp / "chronology-fields-workspace"
            cases["bgp/chronology-fields/stream"] = run(
                "pcap-depth",
                [
                    "bgp",
                    "chronology",
                    str(stream_store),
                    "--workspace",
                    str(fields),
                    "--peer-relationship",
                    "unknown",
                    "--comparison-fields",
                    "per-field-v2",
                    "--max-source-bytes",
                    "1048576",
                    "--max-store-bytes",
                    "4194304",
                    "--max-output-bytes",
                    "2097152",
                ],
                scrub,
                fields,
            )
            # A source without session evidence: quarantined by default,
            # decoded and labelled under --session-context mrt-subtype.
            mid_workspace = bgp / "mid-session-stream-workspace"
            mid_import = run(
                "pcap-depth",
                [
                    "bgp",
                    "import-mrt-stream",
                    str(bgp / "mid-session.mrt"),
                    "--workspace",
                    str(mid_workspace),
                    "--source-id",
                    "golden-mid-session",
                    "--checkpoint",
                    "golden",
                    "--max-source-bytes",
                    "1048576",
                    "--max-store-bytes",
                    "1048576",
                    "--max-record-bytes",
                    "65536",
                    "--max-records",
                    "1024",
                    "--max-work",
                    "16777216",
                ],
                scrub,
                mid_workspace,
            )
            cases["bgp/import-mrt-stream-mid-session"] = mid_import
            for context in ("observed", "mrt-subtype"):
                mid_fields = bgp / f"mid-session-{context}-workspace"
                cases[f"bgp/chronology-fields/mid-session-{context}"] = run(
                    "pcap-depth",
                    [
                        "bgp",
                        "chronology",
                        str(mid_workspace / "bgp.mrt-stream"),
                        "--workspace",
                        str(mid_fields),
                        "--session-context",
                        context,
                        "--comparison-fields",
                        "per-field-v2",
                        "--max-source-bytes",
                        "1048576",
                        "--max-store-bytes",
                        "4194304",
                        "--max-output-bytes",
                        "2097152",
                    ],
                    scrub,
                    mid_fields,
                )
            rib_fields = bgp / "rib-chronology-fields-workspace"
            cases["bgp/chronology-fields/rib"] = run(
                "pcap-depth",
                [
                    "bgp",
                    "chronology",
                    str(rib_workspace / "bgp.mrt-stream"),
                    "--workspace",
                    str(rib_fields),
                    "--peer-relationship",
                    "unknown",
                    "--comparison-fields",
                    "per-field-v2",
                    "--max-source-bytes",
                    "1048576",
                    "--max-store-bytes",
                    "4194304",
                    "--max-output-bytes",
                    "2097152",
                ],
                scrub,
                rib_fields,
            )
    return cases


def path_for(name: str) -> Path:
    return GOLDEN / (name + ".json")


def encode(case: dict) -> str:
    return json.dumps(case, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--update", action="store_true")
    args = parser.parse_args()

    missing = [
        b
        for b in (
            "pcap-evidence",
            "pcap-stream",
            "pcap-product",
            "pcap-depth",
            "pcap-history",
            "pcap-evidence-history-app",
            "pcap-index",
            "pcap-session",
            "pcap-search",
            "pcap-bundle",
        )
        if not (binary_dir() / b).exists()
    ]
    if missing:
        print(f"golden: missing binaries in {binary_dir()}: {', '.join(missing)}", file=sys.stderr)
        return 2

    cases = collect()
    if args.update:
        if GOLDEN.exists():
            shutil.rmtree(GOLDEN)
        for name, case in cases.items():
            path = path_for(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(encode(case), encoding="utf-8")
        total = sum(p.stat().st_size for p in GOLDEN.rglob("*.json"))
        print(f"golden: wrote {len(cases)} cases, {total} bytes")
        return 0

    failures = []
    for name, case in cases.items():
        path = path_for(name)
        if not path.exists():
            failures.append(f"new case without golden file: {name}")
        elif path.read_text(encoding="utf-8") != encode(case):
            failures.append(f"output changed: {name}")
    known = {path_for(name) for name in cases}
    for path in sorted(GOLDEN.rglob("*.json")) if GOLDEN.exists() else []:
        if path not in known:
            failures.append(f"golden file without case: {path.relative_to(ROOT)}")
    for failure in failures:
        print(f"golden: {failure}", file=sys.stderr)
    changed = len([failure for failure in failures if "changed" in failure])
    print(f"golden: {len(cases) - changed}/{len(cases)} cases match")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
