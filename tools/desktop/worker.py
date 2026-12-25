"""Isolated analysis worker. Native and container-only modes never silently switch."""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import threading
import time
from pathlib import Path

from tools.evidence.common import canonical
from tools.evidence.containers import Reader
from tools.evidence.incoming import Held, received
from tools.evidence.index import INSPECTION_DOMAIN, INSPECTION_SCHEMA, ChainReader, _project

from . import compact, providers, quick
from .resources import ResourceGuard, WorkerStopped, publish_state
from .storage import DISK_BUDGET, MIN_JOB_BUDGET
from .store import initialize

BATCH_EVENTS = 64
BATCH_BYTES = 256 * 1024


def state(path, value):
    publish_state(path, value)


def inspection_lines(source, run_id):
    """Explicit container-reference mode; never presented as Rust protocol analysis.

    Its chain names pcap-evidence.container-inspection.v1 (docs/schemas), not event.v2:
    the shapes are this producer's own and the hash domain differs, so its log cannot be
    mistaken for the Rust analyzer's.
    """
    seq = 0
    previous = bytes(32)
    h = hashlib.sha256()
    size = 0
    packets = 0
    records = 0

    def emit(kind, data, evidence=None):
        nonlocal seq, previous
        seq += 1
        ev = dict(
            schema=INSPECTION_SCHEMA,
            run_id=run_id,
            sequence=str(seq),
            kind=kind,
            status="observed",
            source_binding="requires_capture_complete",
            session=None,
            direction=None,
            protocol=None,
            stream_range=None,
            related_events=[],
            evidence=evidence
            or dict(byte_length="0", reconstructed_sha256=None, packets=[], spans=[]),
            data=data,
        )
        body = canonical(ev)
        digest = hashlib.sha256(INSPECTION_DOMAIN + previous + body).digest()
        line = (
            canonical(dict(event=ev, previous_sha256=previous.hex(), event_sha256=digest.hex()))
            + b"\n"
        )
        previous = digest
        return line

    yield emit(
        "capture.start",
        dict(
            implementation="independent-python-container/1",
            config=dict(mode="container_inspection_only"),
            plugins=[],
            reconstruction_scope="no_protocol_or_stream_analysis",
        ),
    )
    with source.open("rb") as f:
        for record in Reader(f).records():
            h.update(record.raw)
            size += len(record.raw)
            records += 1
            if record.packet:
                p = record.packet
                r = p.row()
                packets += 1
                data = {
                    "frame": str(p.frame),
                    "record_offset": str(p.record_offset),
                    "data_offset": str(p.data_offset),
                    "captured_length": len(p.data),
                    "original_length": p.original_length,
                    "link_type": p.link,
                    "section": p.section,
                    "interface": p.interface,
                    "timestamp": {
                        "unix_ns": r["timestamp_ns"],
                        "raw": None
                        if p.ticks is None
                        else {
                            "ticks": str(p.ticks),
                            "resolution_code": p.resolution,
                            "offset_seconds": str(p.offset),
                        },
                    },
                    "packet_sha256": r["packet_sha256"],
                    "warnings": [],
                    "snaplen_truncated": len(p.data) < p.original_length,
                }
                yield emit(
                    "packet.observed",
                    data,
                    dict(
                        byte_length="0",
                        reconstructed_sha256=None,
                        packets=[dict(frame=str(p.frame), record_offset=str(p.record_offset))],
                        spans=[],
                    ),
                )
            else:
                yield emit(
                    "capture.metadata",
                    dict(
                        record_offset=str(record.offset),
                        record_length=str(len(record.raw)),
                        record_sha256=hashlib.sha256(record.raw).hexdigest(),
                        opaque=True,
                    ),
                )
    yield emit(
        "capture.complete",
        dict(
            source_sha256=h.hexdigest(),
            source_bytes=str(size),
            packets=str(packets),
            records=str(records),
            events=str(seq + 1),
            complete_protocol_history=False,
        ),
    )


class LineInput:
    def __init__(self, iterator):
        self.it = iter(iterator)

    def readline(self, limit=-1):
        try:
            line = next(self.it)
        except StopIteration:
            return b""
        if limit >= 0 and len(line) > limit:
            raise ValueError("line budget")
        return line


def _source_digest(source, guard):
    value = hashlib.sha256()
    with source.open("rb") as file:
        while data := file.read(65536):
            guard.check()
            value.update(data)
    return value.hexdigest()


def _checkpoint(db):
    result = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    if result[0] != 0 or result[1] != 0:
        raise WorkerStopped("wal_checkpoint_busy; preserve partial evidence")


def run(
    directory,
    source,
    mode,
    engine=None,
    profile="ics-full",
    disk_budget=DISK_BUDGET,
    timeout_seconds=86400,
    layout="legacy",
):
    if layout not in providers.LAYOUTS:
        raise ValueError("unknown desktop event layout")
    if not isinstance(source, Held):
        # The capture stays open, so all that reads it below reads the same file.
        with received(source) as held:
            return run(directory, held, mode, engine, profile, disk_budget, timeout_seconds, layout)
    directory = Path(directory)
    if type(disk_budget) is not int or disk_budget < MIN_JOB_BUDGET:
        raise ValueError("worker requires minimum 512 KiB admitted envelope")
    # Main DB + one bounded WAL transaction + spool + checkpoint/init margin.
    # Native/SQLite writes are monitored logically, not an OS quota.
    data_budget = (disk_budget - 128 * 1024) // 4
    guard = ResourceGuard(directory, disk_budget, timeout_seconds)
    status_path = directory / "state.json"
    run_id = directory.name
    current = dict(
        id=run_id,
        state="running",
        mode=mode,
        layout=layout,
        stage="initialize",
        source_name=source.name,
        source_bytes=str(source.stat().st_size),
        packets="0",
        events="0",
        source_binding="provisional",
        semantic_replay_verified=False,
        disk_budget=str(disk_budget),
    )
    state(status_path, current)
    db = proc = log = error_thread = None
    count = events = committed_count = committed_events = 0
    committed_bytes = 0
    terminal = None
    started = time.monotonic()
    with guard:
        try:
            guard.check()

            def check_preview():
                if (
                    layout == "progressive"
                    and _source_digest(source, guard) != current["preview"]["source_sha256"]
                ):
                    raise WorkerStopped("preview_source_changed")

            def pause():
                if layout == "progressive" and (directory / "pause.request").exists():
                    current["paused"] = True
                    state(status_path, current)
                    while (directory / "pause.request").exists():
                        guard.check()
                        time.sleep(0.03)
                    check_preview()
                    current["paused"] = False
                    state(status_path, current)

            if layout in ("quick", "progressive"):
                if mode != "rust" or disk_budget < 128 << 20:
                    raise ValueError("preview requires Rust and at least 128 MiB")
                current["stage"] = "native_index"
                state(status_path, current)

                def publish_prefix(preview):
                    current.update(
                        preview=preview,
                        prefix_snapshot=preview["snapshot"],
                        first_page_seconds=round(time.monotonic() - started, 4),
                    )
                    state(status_path, current)

                preview = quick.build(directory, source, engine, guard, publish_prefix)
                guard.sample()
                guard.check()
                current.update(
                    preview=preview,
                    stage="indexed",
                    packets=preview["packets"],
                    indexed_seconds=round(time.monotonic() - started, 4),
                )
                if layout == "quick":
                    current.update(
                        state="complete",
                        source_binding="native_index_verified",
                        source_sha256=preview["source_sha256"],
                        logical_disk_high_water_bytes=str(guard.peak),
                        component_peaks=dict(guard.component_peaks),
                    )
                    state(status_path, current)
                    return 0
                data_budget = (disk_budget - guard.peak - 128 * 1024) // 4
                state(status_path, current)
                pause()
                check_preview()

            db = initialize(
                directory / "events.sqlite", archive=layout in ("compact", "progressive")
            )
            page_size = db.execute("PRAGMA page_size").fetchone()[0]
            db.execute("PRAGMA max_page_count=" + str(max(22, data_budget // page_size)))
            db.execute("PRAGMA journal_size_limit=0")
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("PRAGMA cache_spill=OFF")
            db.execute("PRAGMA wal_autocheckpoint=1")
            _checkpoint(db)
            if mode == "rust":
                if engine is None or not Path(engine).is_file():
                    raise ValueError("configured Rust engine unavailable")
                command = [
                    str(Path(engine).resolve()),
                    "analyze",
                    os.fspath(source),
                    "--profile",
                    profile,
                    "--format",
                    "ndjson",
                    "--run-id",
                    run_id,
                    "--max-output-bytes",
                    str(data_budget),
                ]
                if layout == "progressive":
                    command.extend(
                        [
                            "--max-source-bytes",
                            current["source_bytes"],
                            "--max-packets",
                            str(max(1, int(preview["packets"]))),
                        ]
                    )
                proc = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    shell=False,
                    pass_fds=source.fds,
                )
                guard.attach(proc)

                def errors():
                    total = 0
                    with (directory / "stderr.txt").open("xb") as file:
                        while raw := proc.stderr.read(4096):
                            n = min(len(raw), 65536 - total)
                            if n > 0:
                                file.write(raw[:n])
                                total += n
                            if len(raw) > n:
                                guard.stop("native_stderr_budget")
                                break

                error_thread = threading.Thread(target=errors, daemon=True)
                error_thread.start()
                input_stream = proc.stdout
            elif mode == "container":
                input_stream = LineInput(inspection_lines(source, run_id))
            else:
                raise ValueError("unknown worker mode")
            chain = ChainReader(input_stream)
            projection = compact.Writer(db, chain) if layout in ("compact", "progressive") else None
            current["stage"] = "read_events"
            log = (directory / "events.ndjson").open("xb")
            written = 0
            last = 0

            def commit_batch():
                nonlocal committed_count, committed_events, committed_bytes
                if not db.in_transaction:
                    return
                current["stage"] = "log_flush"
                log.flush()
                current["stage"] = "index_commit"
                if projection:
                    projection.flush()
                prefix = dict(events=events, packets=count, committed_log_bytes=written)
                db.execute(
                    "INSERT OR REPLACE INTO meta VALUES ('prefix',?)",
                    (canonical(prefix).decode(),),
                )
                db.commit()
                current["committed_log_bytes"] = str(written)
                committed_count, committed_events, committed_bytes = count, events, written
                current["stage"] = "checkpoint"
                _checkpoint(db)
                current["stage"] = "read_events"

            source_size = source.stat().st_size
            with source.open("rb") as capture:
                for wrapper, event in chain:
                    guard.check()
                    line = chain.line
                    if written + len(line) > data_budget:
                        raise WorkerStopped("event_spool_disk_budget")
                    if written - committed_bytes + len(line) > BATCH_BYTES:
                        commit_batch()
                    if not db.in_transaction:
                        db.execute("BEGIN")
                    current["stage"] = "projection"
                    new_count, _ = _project(
                        db,
                        wrapper,
                        event,
                        capture,
                        source_size,
                        count,
                        **({"projection": projection} if projection else {}),
                    )
                    current["stage"] = "append"
                    if log.write(line) != len(line):
                        raise OSError("short event write")
                    current["stage"] = "read_events"
                    written += len(line)
                    count = new_count
                    events += 1
                    if event["kind"] == "capture.complete":
                        terminal = event["data"]
                    report = events % 1000 == 0 or time.monotonic() - last > 0.5
                    if (
                        report
                        or events - committed_events >= BATCH_EVENTS
                        or written - committed_bytes >= BATCH_BYTES
                    ):
                        commit_batch()
                    if report:
                        last = time.monotonic()
                        guard.sample()
                        guard.check()
                        current.update(packets=str(count), events=str(events))
                        pause()
                        state(status_path, current)
                commit_batch()
                current["stage"] = "source_verification"
                os.fsync(log.fileno())
                log.close()
            guard.check()
            if proc is not None and proc.wait(timeout=5):
                raise ValueError("native analysis exited unsuccessfully")
            if (
                terminal is None
                or str(count) != terminal["packets"]
                or _source_digest(source, guard) != terminal["source_sha256"]
                or str(source.stat().st_size) != terminal["source_bytes"]
            ):
                raise ValueError("terminal source binding/count mismatch")
            if layout == "progressive" and any(
                terminal[k] != preview[k] for k in ("packets", "source_sha256")
            ):
                raise WorkerStopped("preview_binding_mismatch")
            if projection:
                current["stage"] = "seal"
                if (
                    _source_digest(directory / "events.ndjson", guard)
                    != projection.digest.hexdigest()
                ):
                    raise ValueError("event spool digest mismatch")
                current["archive"] = projection.seal(guard.check)
                db.commit()
            current["stage"] = "final_checkpoint"
            _checkpoint(db)
            guard.sample()
            guard.check()
            current["database_sha256"] = _source_digest(directory / "events.sqlite", guard)
            if projection:
                (directory / "events.ndjson").unlink()
            current.update(
                stage="complete",
                state="complete",
                packets=str(count),
                events=str(events),
                source_binding="bytes_and_spans_checked",
                source_sha256=terminal["source_sha256"],
                elapsed_seconds=round(time.monotonic() - started, 3),
                logical_disk_high_water_bytes=str(guard.peak),
                component_peaks=dict(guard.component_peaks),
            )
            state(status_path, current)
            return 0
        except BaseException as error:
            if db is not None:
                try:
                    db.rollback()
                except Exception:
                    pass
            if proc is not None and current["stage"] == "read_events" and error_thread:
                error_thread.join(timeout=0.1)
                stderr = directory / "stderr.txt"
                if (
                    stderr.exists()
                    and b"output" in stderr.read_bytes().lower()
                    and not guard.reason
                ):
                    guard.stop("native_output_budget")
            cancelled = guard.reason == "cancelled"
            current.update(
                state="cancelled" if cancelled else "failed",
                paused=False,
                committed_log_bytes=str(committed_bytes),
                packets=str(committed_count),
                events=str(committed_events),
                source_binding="provisional_prefix",
                log_tail_may_exceed_projection=True,
                error_code=guard.reason or getattr(error, "sqlite_errorname", type(error).__name__),
                error=(guard.reason or str(error))[:256],
                logical_disk_high_water_bytes=str(guard.peak),
                component_peaks=dict(guard.component_peaks),
            )
            state(status_path, current)
            return 1
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            if error_thread is not None:
                error_thread.join(timeout=2)
            if proc is not None:
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()
            if log is not None:
                log.close()
            if db is not None:
                db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("source")
    parser.add_argument("--source-name", help="what the capture is called, if it was passed on")
    parser.add_argument("--layout", default="legacy")
    parser.add_argument("--mode", choices=["container", "rust"], default="rust")
    parser.add_argument("--engine", type=Path)
    parser.add_argument("--profile", default="ics-full")
    parser.add_argument("--disk-budget", type=int, default=DISK_BUDGET)
    parser.add_argument("--timeout-seconds", type=float, default=86400)
    args = parser.parse_args()
    with received(args.source, args.source_name) as capture:
        code = run(
            args.directory,
            capture,
            args.mode,
            args.engine,
            args.profile,
            args.disk_budget,
            args.timeout_seconds,
            args.layout,
        )
    raise SystemExit(code)
