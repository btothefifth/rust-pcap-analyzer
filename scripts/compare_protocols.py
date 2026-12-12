"""Compare selected native protocol fields with TShark on synthetic local captures."""

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from scripts import (
    compare_applications,
    compare_industrial,
    compare_instruments,
    compare_iso,
    compare_links,
    compare_serial,
    compare_services,
    compare_standard,
)
from scripts.check_linked_abi import sha
from scripts.demo import require

CASES = (
    compare_industrial.CASES
    | compare_applications.CASES
    | compare_iso.CASES
    | compare_links.CASES
    | compare_serial.CASES
    | compare_standard.CASES
    | compare_instruments.CASES
)


def run(product, tshark, directory):
    binaries = {"product": sha(product), "tshark": sha(tshark)}
    version = subprocess.check_output([tshark, "--version"], timeout=10).decode().splitlines()[0]
    results = {"network_services": compare_services.compare(product, tshark, directory)}
    for name, case in CASES.items():
        results[name] = case.compare(product, tshark, directory, name)
    require(
        binaries == {"product": sha(product), "tshark": sha(tshark)}, "comparison", "binary changed"
    )
    return {
        "status": "PASS",
        "binaries_sha256": binaries,
        "tshark_version": version,
        "results": results,
        "fields_matched": sum(r["fields_matched"] for r in results.values()),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product", type=Path, required=True)
    parser.add_argument("--tshark", default="tshark")
    parser.add_argument("--scratch", type=Path, required=True)
    args = parser.parse_args()
    tshark = shutil.which(args.tshark)
    if not tshark:
        parser.error("supply an installed tshark executable with --tshark")
    with tempfile.TemporaryDirectory(dir=args.scratch) as directory:
        print(json.dumps(run(args.product.resolve(strict=True), tshark, Path(directory)), indent=2))
