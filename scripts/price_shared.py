"""Price measured object API attempts from a completed shared qualification receipt."""

import argparse
import json
from collections import Counter
from pathlib import Path

from scripts.storage_cost import LEDGER, price, require
from tools.desktop.investigation.common import digest, read

METHODS = {
    "get_object": "get",
    "put_object": "put",
    "head_object": "head",
    "get_bucket_versioning": "versioning",
}


def shared_cost(receipt, card, as_of):
    require(
        receipt["schema"] == "pcap-evidence.shared-trial.v1"
        and receipt["step"] == "complete"
        and "error" not in receipt
        and type(receipt["restart"]) is bool,
        "shared trial",
    )
    stages = [receipt]
    for stage in ("replacement", "restore"):
        require((stage in receipt) == (stage in receipt["checked"]) == receipt["restart"], stage)
        if receipt["restart"]:
            stages.append(receipt[stage])
    totals = Counter()
    for stage in stages:
        metrics = stage["s3"]
        require(all(type(v) is int and v >= 0 for v in metrics.values()), "object metrics")
        require(
            metrics["requests"] == sum(metrics.get(k, 0) for k in METHODS)
            and metrics["get_object"] > 0
            and metrics["get_bucket_versioning"] > 0,
            "object request count",
        )
        totals.update(metrics)
    items = [
        dict(
            id=method,
            rate=rate,
            unit="request",
            kind="marginal",
            basis="measured",
            quantity=totals[method],
        )
        for method, rate in METHODS.items()
    ]
    # Billed network bytes cannot be inferred from verified object bodies.
    for name in ("transfer", "compute", "database", "retention", "backups", "setup"):
        items.append(
            dict(
                id=name,
                rate=name,
                kind="fixed" if name in ("database", "retention") else "marginal",
                basis="unknown",
            )
        )
    ledger = dict(
        schema=LEDGER,
        as_of=as_of,
        items=items,
        fetched_bytes=totals["read_bytes"],
        capture_bytes=0,
        input_byte_days=0,
        observations=0,
        successful_queries=0,
        useful_bytes=0,
    )
    result = price(card, ledger)
    # Omit normalizations lacking measured denominators.
    return dict(
        schema="pcap-evidence.shared-cost.v1",
        receipt_sha256=digest(receipt),
        s3=dict(totals),
        currency=result["currency"],
        region=result["region"],
        as_of=as_of,
        card_sha256=result["card_sha256"],
        charges=result["charges"],
        known_request_subtotal=result["known_subtotals"]["marginal"],
        missing=result["missing"],
        total=result["total"],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("card", type=Path)
    parser.add_argument("--as-of", required=True)
    args = parser.parse_args()
    result = shared_cost(read(args.receipt), read(args.card), args.as_of)
    print(json.dumps(result, default=str, sort_keys=True))


if __name__ == "__main__":
    main()
