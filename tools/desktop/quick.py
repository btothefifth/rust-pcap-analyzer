"""An immutable native packet ledger, independently usable during full analysis."""

import hashlib
import json
import struct
import tempfile
import threading
import zlib
from pathlib import Path

from tools.evidence.containers import Reader

from .investigation.common import MAX_BYTES, MAX_DOC, Native, canonical, checked, digest
from .investigation.drilldown import LIMITS
from .investigation.ingest import INDEX_FLAGS
from .investigation.quality_headers import _PACKET
from .resources import publish_state
from .store import decimal

REPLAY_PEAK = 6 * MAX_DOC
ENTRY = struct.Struct("<II")


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def _verified(file, size, expected):
    if file.is_symlink() or not 0 <= size <= MAX_DOC or file.stat().st_size != size:
        raise ValueError("native ledger size changed")
    raw = file.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("native ledger digest changed")
    return raw


def _files(folder, receipt):
    run = folder / "ledger/runs" / checked(receipt["run"])
    wanted = {
        "range-index.bin",
        "session-frames.bin",
        "sessions.ndjson",
        "unassigned-frames.ndjson",
    }
    if {item["name"] for item in receipt["outputs"]} != wanted:
        raise ValueError("unexpected ledger inventory")
    return {
        item["name"]: _verified(run / item["name"], int(item["bytes"]), item["sha256"])
        for item in receipt["outputs"]
    }


def build(folder, source, engine, guard):
    if source.stat().st_size > MAX_BYTES:
        raise ValueError("native preview requires a capture up to 16 MiB")
    call = Native(Path(engine).parent, guard.stopped)
    call.check_space = guard.sample
    receipt = call(
        "pcap-index",
        "build",
        source,
        folder / "ledger",
        "--object-store",
        "local",
        "--object-key",
        folder.name,
        "--object-version",
        sha(source),
        *INDEX_FLAGS,
    )
    data = _files(folder, receipt)
    total = int(receipt["source"]["packets"])
    if total > MAX_DOC // _PACKET.size:
        raise ValueError("preview packet limit")
    directory = bytearray(total * ENTRY.size)
    assigned = 0
    sessions = data["sessions.ndjson"].splitlines()
    for index, raw in enumerate(sessions, 1):
        row = json.loads(raw)
        checked(row["identity"])
        if int(row["frames"]["offset"]) != assigned:
            raise ValueError("session directory mismatch")
        for _ in range(int(row["frames"]["count"])):
            (frame,) = struct.unpack_from("<Q", data["session-frames.bin"], assigned * 8)
            if not 1 <= frame <= total or ENTRY.unpack_from(directory, (frame - 1) * 8)[0]:
                raise ValueError("session ownership mismatch")
            ENTRY.pack_into(directory, (frame - 1) * 8, index, 0)
            assigned += 1
    records = packets = 0
    actual = hashlib.sha256()
    with source.open("rb") as stream:
        for record in Reader(stream).records():
            guard.check()
            actual.update(record.raw)
            records += 1
            if packet := record.packet:
                offset = packets * 8
                frame, start, size, header, _, _, checksum = _PACKET.unpack_from(
                    data["range-index.bin"], 10 + packets * _PACKET.size
                )
                packets += 1
                if (
                    frame != packets
                    or start != record.offset
                    or size != len(record.raw)
                    or start + header != packet.data_offset
                    or hashlib.sha256(record.raw).digest() != checksum
                ):
                    raise ValueError("native record mismatch")
                struct.pack_into("<I", directory, offset + 4, len(packet.data))
    if (
        assigned * 8 != len(data["session-frames.bin"])
        or str(assigned) != receipt["frames"]["assigned"]
        or packets != total
        or str(records) != receipt["source"]["records"]
        or actual.hexdigest() != receipt["source"]["sha256"]
        or actual.hexdigest() != receipt["object"]["version"]
    ):
        raise ValueError("native preview source mismatch")
    with (folder / "directory.bin").open("xb") as file:
        file.write(directory)
    manifest = dict(
        receipt=receipt,
        directory=hashlib.sha256(directory).hexdigest(),
        producer=sha(call.paths["pcap-index"]),
    )
    publish_state(folder / "preview.json", manifest)
    return dict(
        snapshot=digest(manifest),
        packets=str(total),
        sessions=str(len(sessions)),
        unassigned=receipt["frames"]["unassigned"],
        source_sha256=actual.hexdigest(),
    )


def _open(folder, pin):
    path = folder / "preview.json"
    if path.stat().st_size > 65536:
        raise ValueError("preview manifest size")
    manifest = json.loads(path.read_bytes())
    if digest(manifest) != checked(pin):
        raise ValueError("preview binding mismatch")
    return manifest


def page(
    folder,
    source,
    pin,
    after="0",
    frame=None,
    unassigned=False,
    start="0",
    view="packets",
    session_id=None,
):
    manifest = _open(folder, pin)
    receipt = manifest["receipt"]
    data = _files(folder, receipt)
    count = int(receipt["source"]["packets"])
    directory = _verified(folder / "directory.bin", count * 8, manifest["directory"])
    sessions = data["sessions.ndjson"].splitlines()
    cursor = int(decimal(after))
    if view == "sessions":
        return dict(
            rows=[json.loads(row) for row in sessions[cursor : cursor + 100]],
            next=str(min(len(sessions), cursor + 100)),
            has_more=cursor + 100 < len(sessions),
            snapshot=pin,
            scope="native_sessions",
        )
    if view != "packets":
        raise ValueError("unknown preview view")
    selected = None
    if session_id is not None:
        checked(session_id)
        selected = next(
            (json.loads(line) for line in sessions if json.loads(line)["identity"] == session_id),
            None,
        )
        if not selected or frame is not None or unassigned:
            raise ValueError("invalid preview selection")
        count = int(selected["frames"]["count"])
    if frame is not None:
        cursor = int(decimal(frame)) - 1
        if not 0 <= cursor < count:
            raise ValueError("unknown preview frame")
    rows = []
    for ordinal in range(cursor + 1, min(count, cursor + (1 if frame is not None else 4096)) + 1):
        cursor = ordinal
        number = cursor
        if selected:
            idx = int(selected["frames"]["offset"]) + cursor - 1
            (number,) = struct.unpack_from("<Q", data["session-frames.bin"], idx * 8)
        index, length = ENTRY.unpack_from(directory, (number - 1) * 8)
        if unassigned and index:
            continue
        session = json.loads(sessions[index - 1]) if index else None
        row = dict(
            frame=str(number),
            bytes=length,
            session=session and session["identity"],
            transport=session and session["transport"],
            initiator=session and session["initiator"],
            responder=session and session["responder"],
        )
        if frame is not None:
            _, offset, size, header, _, _, checksum = _PACKET.unpack_from(
                data["range-index.bin"], 10 + (cursor - 1) * _PACKET.size
            )
            scroll = int(decimal(start))
            if scroll > length or size > MAX_BYTES:
                raise ValueError("invalid byte viewport")
            with source.open("rb") as stream:
                stream.seek(offset)
                raw = stream.read(size)
            if len(raw) != size or hashlib.sha256(raw).digest() != checksum:
                raise ValueError("original record changed")
            left = header + scroll
            row.update(
                record_sha256=checksum.hex(),
                hex=raw[left : header + min(length, scroll + 256)].hex(),
                source_start=str(offset + left),
                native=session,
            )
        rows.append(row)
        if len(rows) == 100:
            break
    return dict(
        rows=rows, next=str(cursor), has_more=cursor < count, snapshot=pin, scope="native_index"
    )


def _preview(rows, limit):
    selected = []
    left = 256 << 10
    for row in rows[:limit]:
        left -= len(canonical(row)) + 1
        if left < 0:
            break
        selected.append(row)
    return selected


def decode(manager, job, pin, identity):
    folder, source = manager.path(job), manager.source(job)
    manifest = _open(folder, pin)
    receipt = manifest["receipt"]
    checked(identity)
    data = _files(folder, receipt)
    if not any(
        json.loads(line)["identity"] == identity for line in data["sessions.ndjson"].splitlines()
    ):
        raise ValueError("session outside selected preview")
    if (
        source.stat().st_size != int(receipt["source"]["bytes"])
        or sha(source) != receipt["source"]["sha256"]
    ):
        raise ValueError("capture changed since preview")
    call = Native(manager.engine.parent, threading.Event())
    key = digest([pin, identity, sha(call.paths["pcap-session"]), LIMITS])
    root = manager.workspace / "selected" / key
    with manager.lock:
        if manager.closing:
            raise ValueError("workspace closing")
        cached = (root / "verified.json").is_file()
        claim = manager.budget.reserve(
            root, 0 if cached else REPLAY_PEAK, entries=0 if cached else 32
        )
        manager.replay_flags[call.flag] = job
    try:
        root.mkdir(parents=True, exist_ok=True)
        cache = root / "verified.json"
        if cached:
            if cache.stat().st_size > 65536:
                raise ValueError("invalid replay receipt")
            seal = json.loads(cache.read_bytes())
            if seal["key"] != key:
                raise ValueError("replay identity mismatch")
            raw = _verified(root / "analysis.z", seal["bytes"], seal["digest"])
            inflater = zlib.decompressobj()
            expanded = inflater.decompress(raw, MAX_DOC + 1)
            if len(expanded) > MAX_DOC or not inflater.eof or inflater.unused_data:
                raise ValueError("replay size mismatch")
            result = json.loads(expanded)
            hit = True
        else:
            with tempfile.TemporaryDirectory(dir=root) as temp:
                run = folder / "ledger/runs" / checked(receipt["run"])
                bundle = call(
                    "pcap-session",
                    "export-session",
                    run,
                    source,
                    Path(temp),
                    identity,
                    "--snapshot",
                    pin,
                    "--max-ranges",
                    "16384",
                    *LIMITS,
                )
                if bundle["verification"] != "record_verified" or bundle["snapshot_sha256"] != pin:
                    raise ValueError("unverified session export")
                result = call(
                    "pcap-session", "replay-session", Path(temp), "--snapshot", pin, *LIMITS
                )
                if result["analysis_scope"] != "session_replay":
                    raise ValueError("unexpected analysis scope")
                raw = zlib.compress(canonical(result), 1)
                if len(raw) > MAX_DOC:
                    raise ValueError("replay cache limit")
                stage = Path(temp) / "analysis.z"
                stage.write_bytes(raw)
                stage.replace(root / "analysis.z")
                publish_state(
                    cache, dict(key=key, bytes=len(raw), digest=hashlib.sha256(raw).hexdigest())
                )
                hit = False
        analysis = result["analysis"]
        applications = analysis["applications"] + analysis["udp_applications"]
        standalone = _preview(applications, 8)
        transactions = _preview(analysis["transaction_candidates"], 50)
        return dict(
            scope="session_replay",
            session=identity,
            snapshot=pin,
            cache_hit=hit,
            manifest_sha256=result["manifest_sha256"],
            packets=len(analysis["packets"]),
            transactions=transactions,
            applications=standalone,
            truncated=len(transactions) < len(analysis["transaction_candidates"])
            or len(standalone) < len(applications),
        )
    finally:
        with manager.replay_idle:
            claim.release()
            del manager.replay_flags[call.flag]
            manager.replay_idle.notify_all()
