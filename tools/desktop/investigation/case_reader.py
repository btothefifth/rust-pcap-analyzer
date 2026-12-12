"""Verify stored members first. Only a local, pinned producer may reproduce a result."""

from pathlib import Path
from tempfile import TemporaryDirectory

from . import case_writer, casefile, closure, derivations, records
from .casefile import checksum, document, require
from .common import Problem, canonical, digest
from .repository import file_hash


def _reproduce(call, root, files, indexes, identity, point, bundle, replay, *, all_bundles=None):
    """Stage only generated paths, never an archive path or executable."""
    if call is None:
        return "reproduction_unavailable"
    for role in ("pcap-session", "pcap-bundle"):
        path = call.paths[role]
        if not path.is_file() or file_hash(path) != identity["executables"].get(role):
            return "reproduction_unavailable"
    with TemporaryDirectory(dir=root) as tmp:
        tmp = Path(tmp)
        out = tmp / "export"
        out.mkdir()
        for name in ("manifest.json", "session.pcapng"):
            (out / name).write_bytes(files[name])
        paths = {}
        for n, raw in indexes.items():
            paths[n] = tmp / f"index-{n}"
            paths[n].write_bytes(raw)
        model = None
        if "model.json" in files:
            model = tmp / "registers"
            model.write_bytes(files["model.json"])
        pin = bundle["snapshot_sha256"]
        try:
            fresh = case_writer.replay(call, out, pin)
            candidates = case_writer.build(call, out, pin, paths, model, point=point)
        except Problem as error:
            if error.action != "replace_member":
                raise
            raise Problem(
                "reproduction_failed", "session.pcapng", "check_package", layer="reproduction"
            ) from error
        require(canonical(fresh) == canonical(replay), "replay.json", "reproduction")
        if all_bundles is not None:
            require(canonical(candidates) == canonical(all_bundles), "bundles.json", "reproduction")
        else:
            require(
                any(canonical(b) == canonical(bundle) for b in candidates),
                "bundle.json",
                "reproduction",
            )
    return "reproduced"


def _finding(snapshot, mode, claim, files, call, root, external, *, job=None, quality_sha=None):
    manifest = document(files, "manifest.json")
    require(checksum(files["manifest.json"]) == claim["manifest_sha256"], "manifest.json")
    pins = manifest["pins"]
    entry = claim["input_entry"]
    link = claim["link"]
    snapshot_id = digest(snapshot)
    pin = job["key"] if job else snapshot_id
    require(
        entry in snapshot["inputs"]
        and manifest["snapshot_sha256"] == pin
        and link["snapshot"] == claim["query"]["snapshot"] == snapshot_id
        and manifest["sessions"] == [link["session"]]
        and digest(link) == claim["result_sha256"]
        and digest(claim["query"]) == claim["query_sha256"],
        "manifest.json",
    )
    if entry["header_sha256"] is not None:
        require(
            all(entry[k] == pins[k] for k in ("capture_point", "epoch", "revision"))
            and digest([entry["capture_point"], entry["epoch"]]) == link["input"],
            "manifest.json",
        )
    committed = document(files, "receipts.json")
    require(digest(committed) == entry["receipts_sha256"], "receipts.json")
    ordered = {n: row for n, row in enumerate(committed, int(entry["header_sha256"] is not None))}
    require(
        len(ordered) == max(1, entry["head"]) and all(k == v["member"] for k, v in ordered.items()),
        "receipts.json",
    )
    if entry["header_sha256"] is None:
        (row,) = pins["receipts"]
        point = entry["capture_point"]
        require(
            entry["epoch"] == row["source_sha256"]
            and link["input"] == digest([row["object"], point if isinstance(point, str) else None]),
            "manifest.json",
        )
    receipts = {}
    indexes = {}
    sources = {}
    included = {}
    attachments = set()
    allowed = {"manifest.json", "bundle.json", "receipts.json"}
    for row in pins["receipts"]:
        n = row["member"]
        require(type(n) is int and n >= 0 and n not in receipts, "manifest.json")
        name = f"receipts/{n}"
        allowed.add(name)
        require(name in files and checksum(files[name]) == row["receipt_sha256"], name)
        require(
            ordered[n]["receipt_sha256"] == row["receipt_sha256"]
            and ordered[n]["status"] == ("gap" if row["source_sha256"] is None else "committed"),
            name,
        )
        receipts[n] = document(files, name)
        if n:
            context = receipts[n]["context"]
            require(
                context["header_sha256"] == entry["header_sha256"]
                and context["member"] == n
                and context["object"] == row["object"]
                and context["source_sha256"] == row["source_sha256"],
                name,
            )
        if mode != "references_only" and f"indexes/{n}" in files:
            allowed.add(f"indexes/{n}")
            indexes[n] = files[f"indexes/{n}"]
        if mode == "self_contained" and f"sources/{n}" in files:
            allowed.add(f"sources/{n}")
            sources[n] = files[f"sources/{n}"]
        if mode == "references_only" and external:
            raw = external(row["object"])
            if raw is not None:
                if len(raw) + sum(map(len, sources.values())) > 16 << 20:
                    raise Problem("case_limit", "sources", "reduce_input")
                sources[n] = raw
    if mode != "references_only":
        for name, raw in files.items():
            if name.startswith("records/"):
                _, n, frame = name.split("/")
                require(
                    n.isascii() and n.isdigit() and str(int(n)) == n and int(n) in receipts,
                    name,
                    "records",
                )
                included[int(n), frame] = raw
                allowed.add(name)
    for name, raw in files.items():
        if name.startswith("attachments/"):
            sha = checksum(raw)
            require(name == "attachments/" + sha, name, "derived")
            attachments.add(sha)
            allowed.add(name)
    if "baseline" in claim["dependencies"] and "baseline" not in claim["extensions"]:
        closure._unsupported({"baseline"})
    if "baseline" in claim["extensions"]:
        from . import baseline

        baseline.verify_citation(files, claim, snapshot)
    if "correlation" in claim["dependencies"] and "correlation" not in claim["extensions"]:
        closure._unsupported({"correlation"})
    if "correlation" in claim["extensions"]:
        from . import sensors

        sensors.verify_citation(files, claim, snapshot)
    require(
        attachments <= {sha for rows in claim["extensions"].values() for sha in rows}, "attachments"
    )
    if snapshot["analysis"]["annotation_revision"] != "0" and mode == "self_contained":
        from . import topology

        docs = [
            document(files, "attachments/" + sha, "derived")
            for sha in claim["extensions"].get("annotations", [])
            if "attachments/" + sha in files
        ]
        require(
            any(
                doc.get("schema") == topology.SCHEMA
                and doc.get("revision") == snapshot["analysis"]["annotation_revision"]
                and topology.binding(topology.validate(doc))
                == snapshot["projections"]["derived"].get("annotations")
                for doc in docs
                if isinstance(doc, dict)
            ),
            "annotations",
            "derived",
        )
    for sha in claim["extensions"].get("coverage", []):
        if quality_sha is not None and sha == quality_sha:
            # The timeline verifier already checked this shared full view.
            attachments.add(sha)
            continue
        citation = document(files, "attachments/" + sha, "derived")
        require(
            citation["entry"] == entry
            and citation["session"] == link["session"]
            and citation["rows"]
            and citation["row_sha256"] == [digest(r) for r in citation["rows"]]
            and all(r["session"] in (None, link["session"]) for r in citation["rows"]),
            "coverage",
            "derived",
        )
    model = None
    map_sha = claim["map_sha256"]
    if map_sha is not None:
        allowed.add("model.json")
        require(
            "model.json" in files and checksum(files["model.json"]) == map_sha,
            "model.json",
            "interpretation",
        )
        model = document(files, "model.json", "interpretation")
    bundle = document(files, "bundle.json", "derived")
    require(
        checksum(files["bundle.json"]) == claim["bundle_document_sha256"]
        and bundle["bundle_sha256"] == claim["bundle_sha256"]
        and bundle["snapshot_sha256"] == pin
        and [r["sha256"] for r in bundle["references"]] == claim["references"],
        "bundle.json",
        "derived",
    )
    computed = closure.verify(
        claim,
        bundle,
        manifest,
        snapshot,
        mode=mode,
        records=included,
        indexes=indexes,
        maps=[map_sha] if map_sha else [],
        members=attachments,
    )
    replay = None
    if mode == "self_contained":
        allowed.update(("session.pcapng", "replay.json"))
        require(
            "session.pcapng" in files and checksum(files["session.pcapng"]) == manifest["sha256"],
            "session.pcapng",
            "records",
        )
        replay = document(files, "replay.json", "derived")
        require(
            checksum(files["replay.json"]) == claim["replay_sha256"]
            and replay["manifest_sha256"] == claim["manifest_sha256"],
            "replay.json",
            "derived",
        )
    else:
        require(claim["replay_sha256"] is None, "manifest.json")
    require(files.keys() == allowed, "inventory", "inventory")
    result = records.verify(
        manifest,
        included,
        indexes,
        receipts,
        sources,
        mode=mode,
        session=files.get("session.pcapng"),
    )
    # #20 uses the declared capture point, with "local" for a lone object.
    selected = entry["capture_point"] if job else pins["capture_point"]
    point = selected if isinstance(selected, str) else "local"
    derivations.verify(
        bundle, included, capture_point=point, map_sha256=map_sha, register_map=model
    )
    reproduction = "reproduction_unavailable"
    if mode == "self_contained" and computed["closure"] == "reproducible_offline":
        reproduction = _reproduce(
            call, root, files, indexes, snapshot["analysis"], point, bundle, replay
        )
    return dict(
        result,
        derived="recomputed",
        interpretation="verified" if model else "not_applicable",
        reproduction=reproduction,
        closure=claim["closure"],
        dependencies=computed["dependencies"],
    )


def verify(raw, expected=None, *, call=None, root=None, external=None):
    try:
        identity, manifest, files = casefile.unpack(raw, expected)
        snapshot = document(files, "snapshot.json")
        require(digest(snapshot) == manifest["snapshot"], "snapshot.json")
        extra = {}
        if "notes" in manifest:
            extra["notes"] = manifest["notes"]
            files.pop("answer.json")
        findings = []
        remaining = set(files) - {"snapshot.json", "note.txt"}
        claims = manifest["findings"]
        if "timeline.json" in files:
            from . import timeline_cases

            findings, extra["timeline"] = timeline_cases.verify(
                snapshot, manifest, files, call, root
            )
            claims = []
            remaining.clear()
        for i, claim in enumerate(claims):
            prefix = f"findings/{i}/"
            parts = {
                name[len(prefix) :]: files[name] for name in remaining if name.startswith(prefix)
            }
            remaining.difference_update(prefix + key for key in parts)
            try:
                result = _finding(snapshot, manifest["mode"], claim, parts, call, root, external)
            except Problem as error:
                raise Problem(
                    error.code, prefix + str(error.artifact), error.action, **error.details
                ) from error
            for row in result["coordinates"]:
                o = row["origin"]
                member = prefix + f"records/{o['member']}/{o['frame']}"
                row["member_path"] = member if member in files else None
            findings.append(result)
        require(not remaining, "inventory", "inventory")
        return dict(
            manifest_sha256=identity,
            inventory="verified",
            snapshot=manifest["snapshot"],
            manifest="expected_digest_matched" if expected else "integrity_only",
            authenticity="not_established",
            findings=findings,
            warning=casefile.WARNING,
            **extra,
        )
    except Problem as exc:
        if (
            exc.code == "case_mismatch"
            and exc.details.get("layer") == "inventory"
            and "/attachments/" in str(exc.artifact)
        ):
            from . import archive

            manifest = document(archive.decode(raw), "manifest.json")
            for i, item in enumerate(manifest.get("findings", [])):
                if isinstance(item, dict) and isinstance(item.get("extensions"), dict):
                    for kind in ("correlation", "baseline"):
                        ids = item["extensions"].get(kind)
                        if isinstance(ids, list) and any(
                            exc.artifact == f"findings/{i}/attachments/{sha}" for sha in ids
                        ):
                            closure._unsupported({kind})
        if (
            exc.code == "case_mismatch"
            and exc.details.get("layer") == "inventory"
            and str(exc.artifact).endswith("/model.json")
        ):
            from . import archive

            if "timeline.json" in archive.decode(raw):
                closure._unsupported({"map"})
        raise
    except (ValueError, TypeError, KeyError, IndexError, OverflowError, AttributeError) as error:
        raise Problem("invalid_case", "manifest.json", "check_package", layer="manifest") from error
