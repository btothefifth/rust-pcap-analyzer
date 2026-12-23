"""Exercise the built investigator and loopback server using a disposable browser profile."""

import argparse
import json
import os
import subprocess
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

from scripts import timeline_fixture
from scripts.compare_neighbor import DISCOVERY
from scripts.product_fixtures import conversation, pcap
from tools.desktop.server import Manager, Server


def sample():
    """One client polls and writes once a second. In the fifth second a second one writes too."""
    capture = timeline_fixture.Capture()
    capture.start("pump")
    for second, value in enumerate((100, 150, 150, 80, 500)):
        capture.now = timeline_fixture.START + second * timeline_fixture.SECOND + 10**7
        capture.exchange("pump", f"r{second}", "0300640001", f"0302{value:04x}")
        for n in range(2 if second == 4 else 1):
            capture.exchange("pump", f"w{second}-{n}", "06006409c4", "06006409c4")
    capture.end("pump")
    with patch.object(timeline_fixture, "CLIENT", bytes([192, 0, 2, 3])):
        capture.start("second")
        capture.exchange("second", "new", "17006400010007000102009c", "17020064")
        capture.end("second")
    return bytes(capture.raw)


def run(binary, root):
    sources = root / "captures"
    sources.mkdir()
    split = Path(__file__).resolve().parents[1] / "fixtures/semantics/modbus_fc23_split.pcap"
    for capture_file in (split, split.with_name("dnp3_split_valid.pcap")):
        (sources / capture_file.name).write_bytes(capture_file.read_bytes())
    fixtures = Path(__file__).resolve().parents[1] / "crates/product/tests/fixtures"
    for name in (
        "lldp.pcap",
        "ieee802154.pcap",
        "bacnet_mstp_services.pcap",
        "ptp_timing.pcap",
        "socketcan.pcap",
    ):
        (sources / name).write_bytes((fixtures / name).read_bytes())
    (sources / "neighbor.pcap").write_bytes(pcap(DISCOVERY.packets()))
    connect = (fixtures / "mqtt.bin").read_bytes()
    (sources / "split.pcap").write_bytes(
        conversation([(True, connect[:11]), (True, connect[11:])], 1883)
    )
    (sources / "sample.pcapng").write_bytes(sample())
    (sources / "map.json").write_text(json.dumps(timeline_fixture.model()), encoding="utf-8")
    (sources / "saved.ndjson").write_text(
        json.dumps(
            {
                "sensor": "tap",
                "uid": "example",
                "ts": 1700000001,
                "id.orig_h": "192.0.2.1",
                "id.orig_p": 42000,
                "id.resp_h": "192.0.2.2",
                "id.resp_p": 502,
                "proto": "tcp",
            }
        ),
        encoding="utf-8",
    )
    workspace = root / "workspace"
    manager = Manager(sources, workspace, engine=binary, disk_budget=512 << 20)
    try:
        with Server(("127.0.0.1", 0), manager) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
            thread.start()
            try:
                subprocess.run(
                    ["node", Path(__file__).with_suffix(".cjs")],
                    input=json.dumps(dict(origin=server.origin, token=server.token)),
                    text=True,
                    check=True,
                    timeout=120,
                    env={**os.environ, "TMPDIR": str(root)},
                )
            finally:
                server.shutdown()
                thread.join(5)
    finally:
        manager.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bin", type=Path, default=Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug"
    )
    with tempfile.TemporaryDirectory(prefix="investigator-browser-") as scratch:
        engine = "pcap-product.exe" if os.name == "nt" else "pcap-product"
        run(parser.parse_args().bin / engine, Path(scratch))
