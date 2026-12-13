"""Build a compact read-only desktop projection from an existing sealed event log."""

import argparse
import json
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

from tools.evidence import index
from tools.evidence.common import InvalidEvidence, publish_new

from . import compact, quick, store, worker


def build(log, path, source, *, disk_bytes, batch=8192, checkpoint=1):
    """Keep interactive worker transactions small. This private build has no live readers."""
    if not 1 <= batch <= 8192 or not 1 <= checkpoint <= 4 or disk_bytes < 4 << 20:
        raise ValueError("invalid build limits")
    if path.exists() or any(Path(str(path) + ext).exists() for ext in ("-wal", "-shm", "-journal")):
        raise FileExistsError(path)
    with tempfile.TemporaryDirectory(dir=path.parent) as temporary:
        stage = Path(temporary) / "events.sqlite"
        result = _write(
            log, stage, source, batch, checkpoint, (disk_bytes - (128 << 10)) // (checkpoint + 2)
        )
        publish_new(stage, path)
        return result


def _write(log, path, source, batch, checkpoint, capacity):
    counters = dict(checkpoints=0, commits=0, projection_ns=0, flush_ns=0, checkpoint_ns=0)

    def flush(executor=None):
        start = time.perf_counter_ns()
        writer.flush(executor)
        counters["flush_ns"] += time.perf_counter_ns() - start

    def commit():
        flush()
        start = time.perf_counter_ns()
        db.commit()
        counters["commits"] += 1
        counters["flush_ns"] += time.perf_counter_ns() - start
        if counters["commits"] % checkpoint == 0:
            start = time.perf_counter_ns()
            worker._checkpoint(db)
            counters["checkpoints"] += 1
            counters["checkpoint_ns"] += time.perf_counter_ns() - start

    with (
        closing(store.initialize(path, archive=True)) as db,
        source.open("rb") as capture,
        log.open("rb") as file,
        ThreadPoolExecutor(max_workers=1) as compressor,
    ):
        page = db.execute("PRAGMA page_size").fetchone()[0]
        db.execute(f"PRAGMA max_page_count={capacity // page}")
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("PRAGMA cache_spill=OFF")
        chain = index.ChainReader(file)
        writer = compact.Writer(db, chain)
        packets = 0
        size = source.stat().st_size
        for wrapper, event in chain:
            if chain.count > 1 and (chain.count - 1) % batch == 0:
                commit()
            elif writer.records and len(writer.raw) + len(chain.line) > worker.BATCH_BYTES:
                flush(compressor)
            start = time.perf_counter_ns()
            packets, _ = index._project(
                db, wrapper, event, capture, size, packets, projection=writer
            )
            counters["projection_ns"] += time.perf_counter_ns() - start
        commit()
        terminal = chain.complete["data"]
        if (
            terminal["source_sha256"] != quick.sha(source)
            or terminal["source_bytes"] != str(size)
            or terminal["packets"] != str(packets)
        ):
            raise InvalidEvidence("source differs from the sealed log")
        start = time.perf_counter_ns()
        counters["seal"] = writer.seal(lambda: None)
        counters["seal_ms"] = (time.perf_counter_ns() - start) / 1e6
        db.commit()
        worker._checkpoint(db)
        counters.update(batch=batch, checkpoint_every=checkpoint, bytes=path.stat().st_size)
        return counters


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("log", "source", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--disk-bytes", type=int, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.log, args.out, args.source, disk_bytes=args.disk_bytes)))
