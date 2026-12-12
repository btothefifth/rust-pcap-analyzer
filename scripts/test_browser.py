"""Exercise the built investigator and loopback server using a disposable browser profile."""

import argparse
import json
import os
import subprocess
import tempfile
import threading
from pathlib import Path

from scripts.compare_neighbor import DISCOVERY
from scripts.product_fixtures import conversation, pcap
from scripts.timeline_fixture import model
from tools.desktop.server import Manager, Server
from tools.tests.test_baseline import capture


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
    (sources / "sample.pcapng").write_bytes(capture())
    (sources / "map.json").write_text(json.dumps(model()), encoding="utf-8")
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
