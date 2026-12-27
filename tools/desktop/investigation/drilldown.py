"""Resolve an investigation link only under the export and producer pins that own it."""

import re
from pathlib import Path
from tempfile import TemporaryDirectory

from .. import transactions
from . import basis, health, job_key, rotation, service_ports, snapshots, views
from .common import MAX_BYTES, MAX_DOC, MAX_REPLAY, MIB, Problem, canonical, checked, digest
from .ingest import INDEX_FLAGS

MAX_PACKETS = 16384
INPUT = ("--max-packets", str(MAX_PACKETS), "--max-bytes", str(MAX_BYTES))
LIMITS = (*INPUT, "--document-bytes", str(MAX_DOC))
RANGES = ("--max-ranges", "16384")
# Half of what one response of the desktop holds. A poll of one register takes 50 KB.
PAGE_BYTES = 4 * MIB


def replay(call, out, pin):
    limits = (*INPUT, "--document-bytes", str(MAX_REPLAY))
    return call("pcap-session", "replay-session", out, "--snapshot", pin, *limits, limit=MAX_REPLAY)


def bundle(call, operation, out, pin, indexes, *flags, sources=None):
    """Run a bundle command over an export. The files go into a list, because the paths of
    a long rotation can be longer than a command line may be."""
    rows = [
        dict(member=n, index=str(path), **(dict(source=str(sources[n])) if sources else {}))
        for n, path in sorted(indexes.items())
    ]
    with TemporaryDirectory(dir=out.parent) as folder:
        names = Path(folder) / "files.json"
        names.write_bytes(canonical(dict(files=rows)))
        return call(
            "pcap-bundle",
            operation,
            out,
            "--export",
            "--snapshot",
            pin,
            "--files",
            names,
            *flags,
            limit=MAX_REPLAY,
        )


def _locate(data):
    """The run, its source, and the options which name the pinned index."""
    folder = data["directory"]
    if data["projection"] is None:
        return folder / data["runs"]["0"], folder / "sources/0.pcap", ()
    flags = (
        "--chain",
        rotation.chain_file(data),
        "--revision",
        str(data["entry"]["revision"]),
        "--cursor-sequence",
        str(data["projection"]["cursor_sequence"]),
        *INDEX_FLAGS,
    )
    return folder / "ledger", folder / "sources", flags


def parts(call, data, sessions, *options, members=None):
    """Divide sessions that are too long for one export. Return a document for each. `members` are
    the first and the last file to look at in a rotation."""
    run, source, flags = _locate(data)
    if members is not None:
        flags = *flags, "--members", "{}-{}".format(*members)
    first, *others = sessions
    return call(
        "pcap-session",
        "parts",
        run,
        source,
        first,
        *(word for session in others for word in ("--session", session)),
        *RANGES,
        *LIMITS,
        *options,
        *service_ports.options(data.get("ports")),
        *flags,
        lines=True,
        # This can read every packet of a capture.
        seconds=300,
    )


def packets(call, data, session, *options, part=None):
    """List packets of a session. `part` has the first and the last of them, if that is known."""
    run, source, flags = _locate(data)
    if data["projection"] is not None:
        flags = *flags, "--members", "{}-{}".format(*basis.members(data, session, part=part))
    # Finding a time can read every packet of the session.
    names = (run, source, session, *options, *RANGES, *LIMITS, *flags)
    return call("pcap-session", "packets", *names, seconds=300)


def owned(manifest):
    """The part of the session which an export holds, or None for a whole session. Exports of an
    earlier version, which saved cases have, do not say what the packets before the part show."""
    part = manifest.get("part")
    names = ("first", "last", "start", "later")
    return part and {k: part[k] for k in names if part.get(k) is not None}


def export(call, data, session, pin, out, *, part=None, linked=False, ambiguous=False):
    """Write the packets of a session, or of a part of it, and what its receipts prove."""
    run, source, flags = _locate(data)
    options = service_ports.options(data.get("ports"))
    if part:
        options += "--part", f"{part['first']}-{part['last']}"
        for name in ("start", "later"):
            if name in part:
                options += "--" + name, part[name]
    if linked:
        options.append("--with-predecessors")
    if ambiguous:
        options.append("--include-ambiguous")
    needed = None
    if data["projection"] is not None:
        first, last = basis.members(data, session, part=part, linked=linked)
        options += "--members", f"{first}-{last}"
        needed = data["projection"]["members"][first - 1 : last]
    manifest = call(
        "pcap-session",
        "export-session",
        run,
        source,
        out,
        session,
        "--snapshot",
        pin,
        *RANGES,
        *LIMITS,
        *options,
        *flags,
    )
    read = [(row["member"], row["receipt_sha256"]) for row in manifest["pins"]["receipts"]]
    if (
        manifest["verification"] != "record_verified"
        or manifest["snapshot_sha256"] != pin
        or manifest.get("ports") != data.get("ports")
        # The export found the files that it follows from by itself.
        or needed is not None
        and read != [(row["member"], row["receipt_sha256"]) for row in needed]
    ):
        raise Problem("identity_mismatch", "export", "reopen_under_snapshot")
    return manifest


def _transactions(bundles, offset):
    """Name every transaction of a session. Return those from an offset on that fit one page."""
    if type(offset) is not int or not 0 <= offset <= len(bundles):
        raise Problem("invalid_request", "offset", "restart_query")
    end, size = offset, 0
    while end < len(bundles):
        size += len(canonical(bundles[end]))
        if size > PAGE_BYTES and end > offset:
            break
        end += 1
    listed = [
        dict({k: b[k] for k in ("flow", "transaction", "bundle_sha256")}, packets=_frames(b))
        for b in bundles
    ]
    following = end if end < len(bundles) else None
    return dict(bundles=bundles[offset:end], transactions=listed, next_offset=following)


def _frames(bundle):
    return [dict(member=p["member"], frame=p["frame"]) for p in bundle["packets"]]


def place(request, artifact, *names):
    """Where the page of a session begins that a request asks for: the name of that and its value.
    Finding it can take minutes, so this looks at all of the request before that."""
    given = request.keys() - {"snapshot", "link"}
    link = request["link"]
    if len(given) > 1 or given - set(names) or isinstance(link, dict) and "part" in link:
        raise Problem("invalid_request", artifact, "check_request")
    name = given.pop() if given else "offset"
    begin = request.get(name, 0)
    if name == "from_ns":
        if not isinstance(begin, str) or not re.fullmatch("-?[0-9]{1,38}", begin):
            raise Problem("invalid_request", name, "check_request")
        begin = int(begin)
    elif type(begin) is not int or begin < 0:
        raise Problem("invalid_request", name, "restart_query")
    return name, begin


def linked(call, snapshot, inputs, link):
    """The session that a link names, and the data of its input."""
    if not isinstance(link, dict) or link.keys() - {"part"} != {"input", "session", "snapshot"}:
        raise Problem("invalid_request", "link", "check_request")
    snapshots.require_snapshot(digest(snapshot), link["snapshot"], "link")
    # The envelope checks the part before any of it reaches a command line.
    session = checked(link["session"])
    data = health.chosen(inputs, link["input"])
    if not views.matches_projection(call, snapshot, data):
        raise Problem("projection_pending", "session_search", "rebuild")
    return session, data


def resolve(call, snapshot, inputs, operation, request, scratch, model=None, vouch=None):
    pin, link = digest(snapshot), request["link"]
    session, data = linked(call, snapshot, inputs, link)
    body = {k: v for k, v in request.items() if k not in ("snapshot", "link")}
    check = operation == "evidence"
    paged = operation == "open" and "offset" in body
    offset = body.pop("offset") if paged else None
    # A #21 row was built with the replay key as its bundle pin. Recreate
    # that pin only after validating both the investigation and selection.
    bundle_pin = pin
    job = job_key.envelope(snapshot, data, session, part=link.get("part"))
    key = job["key"]
    if vouch is not None:
        vouch(data, job)
    # A damaged register map concerns only the traffic that is read with it.
    lost = mapped = None
    if model is not None:
        try:
            mapped = model()
        except Problem as problem:
            lost = problem
    if check and "analysis_key" in body:
        bundle_pin = key
        snapshots.require_snapshot(bundle_pin, body.pop("analysis_key"), "analysis_key")
    omitted, _, raw = transactions.request(body, check=check)
    if omitted or "job" in body:
        raise Problem("invalid_request", "evidence", "check_request")
    with TemporaryDirectory(dir=scratch) as tmp:
        out = Path(tmp) / "session"
        out.mkdir()
        manifest = export(call, data, session, bundle_pin, out, part=link.get("part"))
        if operation == "replay":
            result = replay(call, out, pin)
        else:
            flags = []
            if mapped:
                flags.extend(
                    (
                        "--register-map",
                        mapped,
                        "--register-map-sha256",
                        snapshot["analysis"]["maps"][0]["sha256"],
                    )
                )
                point = data["entry"]["capture_point"]
                if isinstance(point, str):
                    flags.extend(("--capture-point", point))
            members = [receipt["member"] for receipt in manifest["pins"]["receipts"]]
            folder = data["directory"]
            indexes = {n: folder / data["runs"][str(n)] / "range-index.bin" for n in members}
            sources = None
            if check:
                path = Path(tmp) / "check.json"
                path.write_bytes(raw)
                flags.extend(("--request", path))
                sources = {n: folder / f"sources/{n}.pcap" for n in members}
            try:
                result = bundle(
                    call,
                    "check" if check else "build",
                    out,
                    bundle_pin,
                    indexes,
                    *flags,
                    sources=sources,
                )
            except Problem:
                if lost:
                    raise lost from None
                raise
            if lost and (check or any(b["protocol"] == "modbus" for b in result["bundles"])):
                raise lost
        if paged:
            result.update(_transactions(result["bundles"], offset))
        return dict(
            result,
            snapshot=pin,
            link=link,
            verification=manifest["verification"],
            boundaries=manifest.get("boundaries", []),
        )
