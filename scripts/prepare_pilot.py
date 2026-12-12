"""Prepare a synthetic investigation in a fresh private directory for a human pilot."""

import shutil
import sys
from pathlib import Path

from scripts import demo, fixture_builder
from scripts.timeline_fixture import CLIENT, NAME, SERVER
from tools.desktop.investigation.common import Problem, canonical, seal
from tools.desktop.workspace import Workspace


def prepare(root, binary):
    root.mkdir(mode=0o700)
    captures = root / "captures"
    captures.mkdir()
    for protocol in ("modbus", "dnp3"):
        demo.fixture(captures, protocol)
    for suffix in (".pcap", ".map.json"):
        path = demo.ROOT / "fixtures/semantics" / (NAME + suffix)
        demo.require(path.stat().st_size <= demo.SOURCE_BYTES, "source_budget", path.name)
        shutil.copyfile(path, captures / path.name)
    fragment = fixture_builder.ipv4(
        bytes(16), fixture_builder.PROTOCOL_UDP, CLIENT, SERVER, identification=17, fragment=0x2000
    )
    (captures / "partial.pcap").write_bytes(
        fixture_builder.pcap([fixture_builder.ethernet(fragment)], lambda _: (1700000003, 0))
    )
    ws = Workspace(root / "workspace", captures, binary, max_bytes=demo.WORKSPACE_BYTES)
    ws.call("init", {})
    inputs = {}
    for name in ("modbus", "dnp3"):
        inputs[name] = ws.call("import", dict(path=name + "/chain.json"))["input"]
    for name, file in (("process", NAME + ".pcap"), ("partial", "partial.pcap")):
        inputs[name] = ws.call("import", dict(path=file, capture_point="local"))["input"]
    pin = ws.call("refresh", dict(register_map=NAME + ".map.json"))["snapshot"]
    setup = dict(snapshot=pin, inputs=inputs)
    seal(root / "pilot.json", setup)
    return setup


def main():
    parser = demo.common_parser(__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        demo.preflight(args.bin, args.directory.parent, args.external_bytes)
        result = prepare(args.directory, args.bin)
    except Problem as error:
        print(canonical(error.as_dict()).decode(), file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(type(error).__name__, file=sys.stderr)
        return 1
    print(canonical(result).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
