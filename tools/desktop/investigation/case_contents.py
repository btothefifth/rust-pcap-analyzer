"""What a case holds, in counts that a person can read before anything is saved.

The writer counts what it is about to store. A preview and an export run the same code, and
the digest of the contents says that both made the same.
"""

from . import records, transaction_rows
from .casefile import document
from .common import digest


def certainty(bundle):
    """How sure it is that the reply belongs to the request, in the words of the search rows."""
    pair = bundle["pairing"]
    return dict(
        association=transaction_rows.association(pair),
        pairing_status=pair["status"],
        pairing_reason=pair["reason"],
    )


def _packets(bundle):
    return {(p["member"], p["frame"]) for p in bundle["packets"]}


def _names(doc, saved, concerns):
    """The names of devices, by kind: saved ones, those of them that belong to other devices,
    and the ones that stay here."""
    if doc is None:
        return None
    rows = dict(revision=doc["revision"])
    for kind in ("labels", "assets"):
        kept = saved[kind] if saved else []
        rows[kind] = dict(
            saved=len(kept),
            unrelated=sum(not concerns(item) for item in kept),
            left_out=len(doc[kind]) - len(kept),
        )
    return rows


def finding(claim, files, export, bundles, chosen, originals, indexes, held, names):
    """The contents of one finding. `bundles` are all of the packets that were decoded
    together, and `held` is the number of packets of the whole session."""
    content = {key for key in originals if not key[1].startswith("metadata-")}
    objects = {r["member"]: r["object"]["key"] for r in export["pins"]["receipts"]}
    maps = document(files, "model.json")["maps"] if "model.json" in files else []
    return dict(
        link=claim["link"],
        closure=claim["closure"],
        pairing=claim["pairing"],
        packets=dict(content=len(content), listed=len(export["packets"]), session=held),
        transactions=dict(
            selected=1,
            others=sum(b is not chosen and not content.isdisjoint(_packets(b)) for b in bundles),
        ),
        indexes=[
            dict(
                member=n,
                file=objects[n],
                included=f"indexes/{n}" in files,
                bytes=path.stat().st_size,
                packets=records.listed(path),
            )
            for n, path in sorted(indexes.items())
        ],
        capture_files=sum(name.startswith("sources/") for name in files),
        # The whole file with the maps, those of other devices as well.
        register_maps=len(maps),
        annotations=_names(*names),
        cites={k: len(v) for k, v in claim["extensions"].items() if k != "annotations"},
        search=claim["query"] is not None,
    )


def summary(snapshot, mode, claims, rows, findings, folder):
    """The contents without the note, which a person can still change after the preview."""
    return dict(
        mode=mode,
        contents_sha256=digest([mode, claims, rows]),
        findings=findings,
        sessions=len({(f["link"]["input"], f["link"]["session"]) for f in findings}),
        # A snapshot names each capture by its point, its first file and its digests.
        captures_named=len(snapshot["inputs"]),
        folder=folder,
    )
