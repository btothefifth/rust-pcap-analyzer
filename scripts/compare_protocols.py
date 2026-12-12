"""Compare selected native protocol fields with TShark on synthetic local captures."""

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from scripts import (
    compare_applications,
    compare_controllers,
    compare_controls,
    compare_industrial,
    compare_instruments,
    compare_iso,
    compare_links,
    compare_management,
    compare_neighbor,
    compare_serial,
    compare_services,
    compare_smtp,
    compare_standard,
    compare_time,
)
from scripts.check_linked_abi import sha
from scripts.demo import require

CASES = (
    compare_industrial.CASES
    | compare_applications.CASES
    | compare_iso.CASES
    | compare_links.CASES
    | compare_serial.CASES
    | compare_smtp.CASES
    | compare_controllers.CASES
    | compare_management.CASES
    | compare_controls.CASES
    | compare_time.CASES
    | compare_standard.CASES
    | compare_instruments.CASES
)


COMPARED = CASES.keys() | set(compare_services.MESSAGE_ORDER)


def run(product, tshark, directory):
    binaries = {"product": sha(product), "tshark": sha(tshark)}
    version = subprocess.check_output([tshark, "--version"], timeout=10).decode().splitlines()[0]
    results = {"network_services": compare_services.compare(product, tshark, directory)}
    for name, case in CASES.items():
        results[name] = case.compare(product, tshark, directory, name)
    results["icmpv6_neighbor_discovery"] = compare_neighbor.DISCOVERY.compare(
        product, tshark, directory, "icmpv6"
    )
    results["ieee802154_nofcs"] = compare_serial.MAC_NO_FCS.compare(
        product, tshark, directory, "ieee802154"
    )
    require(
        binaries == {"product": sha(product), "tshark": sha(tshark)}, "comparison", "binary changed"
    )
    return {
        "status": "PASS",
        "binaries_sha256": binaries,
        "tshark_version": version,
        "protocols_compared": sorted(COMPARED),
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
