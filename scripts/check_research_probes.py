"""Run every direct payload case against the workspace's native research probe."""

import argparse
import json
from pathlib import Path

from tools.research import cases


def check(root, binary):
    catalog = json.loads((root / cases.CATALOG).read_bytes())
    selected = [c for c in catalog["cases"] if c.get("native_protocol")]
    inventory = json.loads((root / "crates/product/tests/fixtures/inventory.json").read_bytes())
    names = {item["protocol"] for item in inventory}
    if not names:
        raise SystemExit("empty framing inventory")
    for kind in ("conformance", "adversarial"):
        found = {c["native_protocol"] for c in selected if c["kind"] == kind}
        if names != found:
            raise SystemExit(
                f"{kind} native protocols differ from inventory: {sorted(names ^ found)}"
            )
    for item in selected:
        if item["kind"] == "conformance" and not any(
            rule["path"].startswith("/observation/decoded/fields/") for rule in item["assertions"]
        ):
            raise SystemExit(f"missing framing field check for {item['id']}")
    results = [cases.run_probe_case(root, c, binary) for c in selected]
    failures = [r for r in results if r["status"] != "PASS"]
    print(
        json.dumps(
            {"protocols": sorted(names), "cases": len(results), "failures": failures},
            sort_keys=True,
        )
    )
    return int(bool(failures))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    raise SystemExit(
        check(Path(__file__).resolve().parents[1], parser.parse_args().binary.resolve(strict=True))
    )
