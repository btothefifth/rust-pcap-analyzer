"""Independent byte construction for focused TCP-history acceptance cases.

    python3 -m scripts.history_fixtures [--check]

RFC 9293 §§3.4, 3.6; RFC 791 §3.1. This builder does not import the Rust
encoder. Traffic is synthetic documentation-address traffic, never transmitted.
"""

import hashlib
import json

from scripts import fixture_builder as build
from scripts.fixture_builder import ROOT

DIRECTORY = ROOT / "crates" / "history" / "fixtures"
SOURCE = bytes([192, 0, 2, 1])
DESTINATION = bytes([192, 0, 2, 2])


def frame(seq, flags, payload=b"", src_port=12000):
    segment = build.tcp(payload, SOURCE, DESTINATION, src_port, 20000, seq, 0, flags, window=4096)
    return build.ethernet(build.ipv4(segment, build.PROTOCOL_TCP, SOURCE, DESTINATION))


def capture(rows):
    return build.pcap(rows, lambda index: (1, index))


def cases():
    return {
        "reorder": capture(
            [frame(100, 2), frame(104, 16, b"def"), frame(101, 16, b"abc"), frame(101, 16, b"abc")]
        ),
        "late-conflict": capture(
            [frame(100, 2), frame(101, 16, b"abc"), frame(104, 17), frame(102, 16, b"X")]
        ),
        "reuse": capture(
            [frame(100, 2), frame(101, 20, b"old"), frame(100, 2), frame(101, 16, b"old")]
        ),
        "interleaved": capture(
            [frame(100, 2, src_port=p) for p in range(12000, 12020)]
            + [frame(101, 16, bytes([p - 12000]), p) for p in range(12000, 12020)]
        ),
        "missing-handshake": capture([frame(9000, 16, b"abc"), frame(9003, 16, b"def")]),
        "wrap": capture([frame(0xFFFFFFFD, 2), frame(0xFFFFFFFE, 16, b"ab"), frame(0, 16, b"cd")]),
    }


def generated():
    """Every generated file by name: the captures and the manifest that hashes them."""
    manifest = {
        "schema": "pcap-evidence.history-fixtures.v1",
        "sources": [
            "https://www.rfc-editor.org/rfc/rfc9293.html#section-3.4",
            "https://www.rfc-editor.org/rfc/rfc791.html#section-3.1",
        ],
        "fixtures": {},
    }
    files = {}
    for name, data in cases().items():
        files[name + ".pcap"] = data
        manifest["fixtures"][name] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "rights": "original synthetic test data",
            "normative_review": "NOT_REVIEWED",
        }
    files["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    return files


def main(argv=None):
    arguments = build.parser(__doc__).parse_args(argv)
    mode = build.Mode.CHECK if arguments.check else build.Mode.WRITE
    return build.store(DIRECTORY, generated(), mode, label="history fixtures")


if __name__ == "__main__":
    raise SystemExit(main())
