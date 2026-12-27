"""An immutable native packet ledger, independently usable during full analysis."""

import hashlib
import json
import os
import struct
import tempfile
import threading
import zlib
from pathlib import Path

from tools.evidence.containers import Reader
from tools.evidence.incoming import beside

from .investigation.common import (
    MAX_BYTES,
    MAX_DOC,
    Native,
    canonical,
    check_cancel,
    checked,
    digest,
)
from .investigation.drilldown import LIMITS
from .investigation.quality_headers import _PACKET
from .preview_pages import MAX_FILE, SESSION, Index, Pages, inventory, seal, verified
from .resources import publish_state
from .store import decimal

REPLAY_PEAK = 6 * MAX_DOC
ENTRY = struct.Struct("<II")
MAX_PACKETS = 8 << 20
MAX_SESSIONS = 262144


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def _version(folder, source, size, guard, publish_prefix):
    """Supply the native object version, publishing an independent first page while hashing."""
    value = hashlib.sha256()
    with source.open("rb") as stream:
        if publish_prefix and size >= 1 << 20:
            rows = []
            for i, record in enumerate(Reader(stream).records()):
                guard.check()
                value.update(record.raw)
                if packet := record.packet:
                    rows.append(
                        dict(
                            offset=record.offset,
                            size=len(record.raw),
                            header=packet.data_offset - record.offset,
                            length=len(packet.data),
                            checksum=hashlib.sha256(record.raw).hexdigest(),
                        )
                    )
                if len(rows) == 100 or i >= 255 or stream.tell() >= 1 << 20:
                    break
            if rows:
                prefix = dict(rows=rows, prefix_sha256=value.hexdigest())
                publish_state(folder / "prefix.json", prefix)
                publish_prefix(
                    dict(snapshot=digest(prefix), packets=str(len(rows)), provisional=True)
                )
        while chunk := stream.read(1 << 20):
            guard.check()
            if stream.tell() > size:
                raise ValueError("preview source size changed")
            value.update(chunk)
        if stream.tell() != size:
            raise ValueError("preview source size changed")
    return value.hexdigest()


def build(folder, source, engine, guard, publish_prefix=None):
    size = source.stat().st_size
    if size > MAX_FILE:
        raise ValueError("native preview requires a capture up to 1 GiB")
    call = Native(Path(engine).parent, guard.stopped)
    call.check_space = guard.sample
    version = _version(folder, source, size, guard, publish_prefix)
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
        version,
        "--source-bytes",
        str(max(1, size)),
        # Reserve half for derived directories, page hashes and progressive output.
        "--work-bytes",
        str(min(MAX_FILE, guard.disk_budget // 2)),
        "--max-sessions",
        str(MAX_SESSIONS),
        "--sort-memory",
        str(4 << 20),
        "--metadata-records",
        "65536",
    )
    total = int(receipt["source"]["packets"])
    if not 0 <= total <= MAX_PACKETS:
        raise ValueError("preview packet limit")
    files = inventory(folder, receipt)
    pages = {
        name: seal(folder, path, guard, (length, expected))
        for name, (path, length, expected) in files.items()
    }
    data = {name: Pages(folder, args[0], pages[name]) for name, args in files.items()}
    directory = bytearray(total * ENTRY.size)
    sessions, table_hash = _session_directory(folder, data, directory, total, receipt, guard)
    _verify_records(source, data, directory, receipt, version, guard)
    with (folder / "directory.bin").open("xb") as file:
        file.write(directory)
    pages["directory.bin"] = seal(
        folder,
        folder / "directory.bin",
        guard,
        (len(directory), hashlib.sha256(directory).hexdigest()),
    )
    pages["sessions.bin"] = seal(
        folder, folder / "sessions.bin", guard, (sessions * SESSION.size, table_hash)
    )
    manifest = dict(
        receipt=receipt,
        pages=pages,
        producer=sha(call.paths["pcap-index"]),
    )
    publish_state(folder / "preview.json", manifest)
    return dict(
        snapshot=digest(manifest),
        packets=str(total),
        sessions=str(sessions),
        unassigned=receipt["frames"]["unassigned"],
        source_sha256=version,
    )


def _session_directory(folder, data, directory, total, receipt, guard):
    """Invert the native session frame lists, retaining each row's byte location."""
    assigned = sessions = position = 0
    actual = hashlib.sha256()
    with (folder / "sessions.bin").open("xb") as table:
        for index, raw in enumerate(data["sessions.ndjson"].lines(), 1):
            guard.check()
            if index > MAX_SESSIONS:
                raise ValueError("preview session limit")
            row = json.loads(raw)
            entry = SESSION.pack(bytes.fromhex(checked(row["identity"])), position, len(raw))
            table.write(entry)
            actual.update(entry)
            sessions = index
            position += len(raw)
            if int(row["frames"]["offset"]) != assigned:
                raise ValueError("session directory mismatch")
            end = assigned + int(row["frames"]["count"])
            while assigned < end:
                guard.check()
                frames = data["session-frames.bin"].read(
                    assigned * 8, min(end - assigned, 8192) * 8
                )
                for (frame,) in struct.iter_unpack("<Q", frames):
                    if not 1 <= frame <= total or ENTRY.unpack_from(directory, (frame - 1) * 8)[0]:
                        raise ValueError("session ownership mismatch")
                    ENTRY.pack_into(directory, (frame - 1) * 8, index, 0)
                    assigned += 1
    if (
        assigned * 8 != data["session-frames.bin"].size
        or str(assigned) != receipt["frames"]["assigned"]
    ):
        raise ValueError("native preview assignment mismatch")
    return sessions, actual.hexdigest()


def _verify_records(source, data, directory, receipt, version, guard):
    """Join capture lengths to ownership only after checking the original record hashes."""
    total = int(receipt["source"]["packets"])
    source_size = int(receipt["source"]["bytes"])
    records = packets = 0
    actual = hashlib.sha256()
    with source.open("rb") as stream:
        for record in Reader(stream).records():
            guard.check()
            if record.offset + len(record.raw) > source_size:
                raise ValueError("preview source size changed")
            actual.update(record.raw)
            records += 1
            if packet := record.packet:
                if packets >= total:
                    raise ValueError("preview packet count changed")
                offset = packets * 8
                frame, start, size, header, _, _, checksum = _PACKET.unpack(
                    data["range-index.bin"].read(10 + packets * _PACKET.size, _PACKET.size)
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
        packets != total
        or str(records) != receipt["source"]["records"]
        or actual.hexdigest() != receipt["source"]["sha256"]
        or actual.hexdigest() != version
        or actual.hexdigest() != receipt["object"]["version"]
    ):
        raise ValueError("native preview source mismatch")


def _manifest(path):
    if path.stat().st_size > 65536:
        raise ValueError("preview manifest size")
    return json.loads(path.read_bytes())


def _open(folder, pin, *, allow_prefix=False):
    checked(pin)
    native = folder / "preview.json"
    if native.exists():
        manifest = _manifest(native)
        if digest(manifest) == pin:
            return manifest
    if allow_prefix and (folder / "prefix.json").exists():
        prefix = _manifest(folder / "prefix.json")
        if digest(prefix) == pin:
            return prefix
    raise ValueError("preview binding mismatch")


def _detail(row, source, start, offset, size, header, checksum, session):
    scroll = int(decimal(start))
    length = row["bytes"]
    if scroll > length or size > MAX_BYTES:
        raise ValueError("invalid byte viewport")
    with source.open("rb") as stream:
        stream.seek(offset)
        raw = stream.read(size)
    if len(raw) != size or hashlib.sha256(raw).hexdigest() != checksum:
        raise ValueError("original record changed")
    left = header + scroll
    row.update(
        record_sha256=checksum,
        hex=raw[left : header + min(length, scroll + 256)].hex(),
        source_start=str(offset + left),
        native=session,
    )


def _prefix_page(prefix, source, pin, cursor, frame, start):
    records = prefix["rows"]
    if frame is not None:
        cursor = int(decimal(frame)) - 1
        if not 0 <= cursor < len(records):
            raise ValueError("unknown preview frame")
    rows = []
    for index in range(cursor, len(records)):
        item = records[index]
        row = dict(frame=str(index + 1), bytes=item["length"], session=None)
        rows.append(row)
        if frame is not None:
            _detail(
                row,
                source,
                start,
                item["offset"],
                item["size"],
                item["header"],
                item["checksum"],
                None,
            )
            break
    return dict(
        rows=rows, next=str(cursor + len(rows)), has_more=False, snapshot=pin, scope="record_prefix"
    )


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
    cursor = int(decimal(after))
    manifest = _open(folder, pin, allow_prefix=True)
    if "rows" in manifest:
        if view != "packets" or session_id is not None or unassigned:
            raise ValueError("sessions unavailable for provisional records")
        return _prefix_page(manifest, source, pin, cursor, frame, start)
    receipt = manifest["receipt"]
    data = Index(folder, manifest)
    count = int(receipt["source"]["packets"])
    if view == "sessions":
        end = min(data.count, cursor + 100)
        return dict(
            rows=[data.session(index) for index in range(cursor, end)],
            next=str(end),
            has_more=end < data.count,
            snapshot=pin,
            scope="native_sessions",
        )
    if view != "packets":
        raise ValueError("unknown preview view")
    selected = None
    if session_id is not None:
        selected = data.find(session_id)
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
            (number,) = struct.unpack("<Q", data.read("session-frames.bin", idx * 8, 8))
        index, length = ENTRY.unpack(data.read("directory.bin", (number - 1) * 8, 8))
        if unassigned and index:
            continue
        session = data.session(index - 1) if index else None
        row = dict(
            frame=str(number),
            bytes=length,
            session=session and session["identity"],
            transport=session and session["transport"],
            initiator=session and session["initiator"],
            responder=session and session["responder"],
        )
        if frame is not None:
            _, offset, size, header, _, _, checksum = _PACKET.unpack(
                data.read("range-index.bin", 10 + (cursor - 1) * _PACKET.size, _PACKET.size)
            )
            _detail(row, source, start, offset, size, header, checksum.hex(), session)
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


def _recheck(path, size, expected, flag, message):
    """Replay (including a cache hit) remains bound to whole files, not just visible pages."""
    actual = hashlib.sha256()
    with (beside(path) if isinstance(path, Path) else path).open() as stream:
        if os.fstat(stream.fileno()).st_size != size:
            raise ValueError(message)
        for offset in range(0, size, 1 << 20):
            check_cancel(flag)
            actual.update(stream.read(min(size - offset, 1 << 20)))
        if stream.read(1) or actual.hexdigest() != expected:
            raise ValueError(message)


def decode(manager, job, pin, identity):
    with manager.source(job).held() as source:
        return _decode(manager, job, source, pin, identity)


def _decode(manager, job, source, pin, identity):
    folder = manager.path(job)
    manifest = _open(folder, pin)
    receipt = manifest["receipt"]
    if Index(folder, manifest).find(identity) is None:
        raise ValueError("session outside selected preview")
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
        _recheck(
            source,
            int(receipt["source"]["bytes"]),
            receipt["source"]["sha256"],
            call.flag,
            "capture changed since preview",
        )
        for args in inventory(folder, receipt).values():
            _recheck(*args, call.flag, "native ledger digest changed")
        root.mkdir(parents=True, exist_ok=True)
        cache = root / "verified.json"
        if cached:
            if cache.stat().st_size > 65536:
                raise ValueError("invalid replay receipt")
            seal = json.loads(cache.read_bytes())
            if seal["key"] != key:
                raise ValueError("replay identity mismatch")
            raw = verified(root / "analysis.z", seal["bytes"], seal["digest"])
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
