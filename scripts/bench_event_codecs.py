"""Compare reversible desktop event encodings. Never publish benchmark files as evidence."""

import argparse
import hashlib
import importlib
import json
import platform
import random
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import zlib
from contextlib import closing
from pathlib import Path
from struct import Struct
from time import perf_counter_ns as clock

from tools.evidence.common import InvalidEvidence, canonical, digest_file
from tools.evidence.index import FACT_INDEX, FACT_TABLE, ChainReader, primitive_facts

MIB = 1 << 20
LINE = 8 * MIB
MAX_LOG = 128 * MIB
MAX_ROWS = 100_000
SEED = 72009
# First sequence, byte offset, stored/decoded lengths, record count, stored SHA-256.
BLOCK = Struct(">QQIII32s")
U32 = Struct(">I")
OPTIONS = {"zlib": (1, 6), "lz4": (0, 9), "zstandard": (1, 5)}
PROFILE = dict(page_size=4096, cache_kib=16384, batch_rows=64, batch_bytes=256 << 10)
DBSTAT = """
SELECT name,pagetype,count(*),sum(pgsize),sum(payload),sum(unused)
FROM dbstat GROUP BY name,pagetype ORDER BY 4 DESC,name,pagetype
"""


def require(condition, detail):
    if not condition:
        raise InvalidEvidence(detail)


def load(source):
    require(source.stat().st_size <= MAX_LOG, "benchmark source limit")
    lines, facts, metadata = [], [], []
    with source.open("rb") as stream:
        chain = ChainReader(stream, max_line=LINE)
        offset = 0
        for wrapper, event in chain:
            require(len(lines) < MAX_ROWS and offset + len(chain.line) <= MAX_LOG, "event limit")
            lines.append(chain.line)
            seq = event["sequence"]
            metadata.append(
                (
                    seq,
                    f"{int(seq):020d}",
                    event["kind"],
                    event["status"],
                    event["session"],
                    event["direction"],
                    event["protocol"],
                    wrapper["previous_sha256"],
                    wrapper["event_sha256"],
                    offset,
                    len(chain.line),
                )
            )
            offset += len(chain.line)
            if event["kind"] == "protocol.message":
                for n, (key, value) in enumerate(primitive_facts(event["data"])):
                    if n < 256 and len(key) <= 512 and len(value.encode()) <= 2048:
                        facts.append((seq, key, value))
                        require(len(facts) <= 2_000_000, "benchmark fact limit")
    return lines, metadata, facts


def codecs(name, level):
    if name == "zlib":

        def decode(data, size):
            obj = zlib.decompressobj()
            result = obj.decompress(data, size + 1)
            require(obj.eof and not obj.unused_data, "invalid zlib frame")
            return result

        return lambda raw: zlib.compress(raw, level), decode
    if name == "lz4":
        import lz4.frame

        def decode(data, size):
            obj = lz4.frame.LZ4FrameDecompressor()
            result = obj.decompress(data, max_length=size + 1)
            require(obj.eof and not obj.unused_data, "invalid LZ4 frame")
            return result

        return lambda raw: lz4.frame.compress(raw, compression_level=level), decode
    import zstandard as zstd

    encoder = zstd.ZstdCompressor(level=level)
    decoder = zstd.ZstdDecompressor(max_window_size=LINE // 1024)

    def decode(data, size):
        require(zstd.frame_content_size(data) == size, "Zstandard size mismatch")
        return decoder.decompress(data, max_output_size=size, allow_extra_data=False)

    return encoder.compress, decode


def groups(lines, target):
    start, size = 0, 0
    for n, line in enumerate(lines):
        require(0 < len(line) <= LINE, "record size")
        if size and size + len(line) > target:
            yield start, lines[start:n]
            start, size = n, 0
        size += len(line)
    if size:
        yield start, lines[start:]


def write_blocks(output, lines, target, compress):
    entries = []
    for start, records in groups(lines, target):
        raw = b"".join(records)
        encoded = compress(raw)
        offset = output.tell()
        require(offset + len(encoded) <= 2 * MAX_LOG, "archive budget")
        require(output.write(encoded) == len(encoded), "short write")
        entries.append(
            (
                start + 1,
                offset,
                len(encoded),
                len(raw),
                len(records),
                hashlib.sha256(encoded).digest(),
                tuple(map(len, records)),
            )
        )
    return entries


def read_block(source, entry, decode):
    first, offset, size, raw_size, count, sha, lengths = entry
    require(
        0 <= offset < 2 * MAX_LOG
        and 0 < size <= 2 * LINE
        and 0 < raw_size <= LINE
        and 1 <= first <= MAX_ROWS
        and count == len(lengths)
        and count > 0
        and all(0 < n <= LINE for n in lengths)
        and sum(lengths) == raw_size,
        "block directory",
    )
    source.seek(offset)
    data = source.read(size)
    require(len(data) == size and hashlib.sha256(data).digest() == sha, "block digest")
    raw = decode(data, raw_size)
    require(len(raw) == raw_size, "decoded length")
    return raw


def verify(source, entries, decode, restore, lines):
    pos = ordinal = 0
    sha = hashlib.sha256()
    for entry in entries:
        require(entry[0] == ordinal + 1 and entry[1] == pos, "block order")
        raw = read_block(source, entry, decode)
        offset = 0
        for length in entry[-1]:
            line = restore(raw[offset : offset + length])
            require(ordinal < len(lines) and line == lines[ordinal], "changed canonical line")
            sha.update(line)
            ordinal += 1
            offset += length
        pos += entry[2]
    require(ordinal == len(lines) and source.read(1) == b"", "incomplete or trailing archive")
    return sha.hexdigest()


def summary(samples):
    return dict(median_ns=statistics.median(samples), max_ns=max(samples), samples_ns=samples)


def blocks(root, lines, encoded, picks, codec, level, target, restore, log_sha, form):
    compress, decode = codecs(codec, level)
    spec = dict(
        schema="pcap-evidence.codec-experiment.v1",
        generation=log_sha,
        format=form,
        codec=codec,
        level=level,
        target=target,
        locator="blocks.bin",
    )
    header = canonical(spec) + b"\n"
    directory = root / "blocks.dir"
    payload = root / spec["locator"]
    tick = clock()
    with payload.open("wb") as out:
        entries = write_blocks(out, encoded, target, compress)
    with directory.open("wb") as out:
        out.write(header)
        for entry in entries:
            out.write(BLOCK.pack(*entry[:-1]))
            for length in entry[-1]:
                out.write(U32.pack(length))
    build = clock() - tick
    tick = clock()
    with directory.open("rb") as index:
        require(index.readline() == header, "archive identity")
        entries = []
        locations = []
        while data := index.read(BLOCK.size):
            values = BLOCK.unpack(data)
            require(0 < values[4] <= len(lines) - len(locations), "record count")
            lengths = tuple(U32.unpack(index.read(4))[0] for _ in range(values[4]))
            offset = 0
            for n in lengths:
                locations.append((len(entries), offset, n))
                offset += n
            entries.append((*values, lengths))
    with payload.open("rb") as source:
        require(verify(source, entries, decode, restore, lines) == log_sha, "export digest")
        checked = clock() - tick
        latencies = []
        decompressed = 0
        for n in picks:
            tick = clock()
            idx, offset, length = locations[n]
            raw = read_block(source, entries[idx], decode)
            line = restore(raw[offset : offset + length])
            latencies.append(clock() - tick)
            decompressed += len(raw)
            require(line == lines[n], "random lookup")
    size = payload.stat().st_size + directory.stat().st_size
    return dict(
        **spec,
        bytes=size,
        directory_bytes=directory.stat().st_size,
        blocks=len(entries),
        build_ns=build,
        verify_ns=checked,
        random=summary(latencies),
        decompressed_bytes=decompressed,
        directory_sha256=digest_file(directory),
    )


def wrapper(body, previous, current):
    return (
        b'{"event":'
        + body
        + b',"previous_sha256":"'
        + previous.encode()
        + b'","event_sha256":"'
        + current.encode()
        + b'"}\n'
    )


def offsets(path, lines, metadata, picks):
    entry = Struct(">QI")
    tick = clock()
    directory = b"".join(entry.pack(*row[-2:]) for row in metadata)
    build = clock() - tick
    samples = []
    with path.open("rb") as source:
        for n in picks:
            tick = clock()
            offset, size = entry.unpack_from(directory, n * entry.size)
            source.seek(offset)
            value = source.read(size)
            samples.append(clock() - tick)
            require(value == lines[n], "offset lookup")
    return dict(
        bytes=path.stat().st_size + len(directory),
        directory_bytes=len(directory),
        build_ns=build,
        random=summary(samples),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--scratch", required=True, type=Path)
    args = parser.parse_args()
    path = args.log.resolve(strict=True)
    root = args.scratch.resolve(strict=True)
    tick = clock()
    lines, metadata, facts = load(path)
    sha = digest_file(path)
    require(hashlib.sha256(b"".join(lines)).hexdigest() == sha, "log changed")
    rng = random.Random(SEED)
    picks = [0, len(lines) // 2, len(lines) - 1] + [rng.randrange(len(lines)) for _ in range(97)]
    result = dict(
        schema="pcap-evidence.event-comparison.v1",
        seed=SEED,
        picks=picks,
        events=len(lines),
        input_bytes=path.stat().st_size,
        sha256=sha,
        validate_ns=clock() - tick,
        offsets=offsets(path, lines, metadata, picks),
        revision=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        command=sys.argv,
        script_sha256=digest_file(Path(__file__)),
        python=platform.python_version(),
        platform=platform.platform(),
        sqlite=sqlite3.sqlite_version,
        profile=PROFILE,
        codecs=[],
        versions={},
        module_hashes={},
        unavailable=[],
        sqlite_layouts=[],
    )
    for name in ("zlib", "msgpack", "zstandard", "lz4", "duckdb"):
        try:
            module = importlib.import_module(name)
            result["module_hashes"][name] = digest_file(
                Path(getattr(module, "__file__", sys.executable))
            )
            result["versions"][name] = (
                zlib.ZLIB_RUNTIME_VERSION if name == "zlib" else module.__version__
            )
        except ImportError:
            result["unavailable"].append(name)
    for name, levels in OPTIONS.items():
        if name in result["unavailable"]:
            continue
        for target in (64 << 10, 256 << 10, MIB):
            for level in levels:
                with tempfile.TemporaryDirectory(dir=root) as tmp:
                    row = blocks(
                        Path(tmp),
                        lines,
                        lines,
                        picks,
                        name,
                        level,
                        target,
                        lambda x: x,
                        sha,
                        "json",
                    )
                    result["codecs"].append(row)
                    print(name, level, target, row["bytes"], file=sys.stderr)
    if "msgpack" not in result["unavailable"]:
        import msgpack

        tick = clock()
        encoded = [msgpack.packb(json.loads(line), use_bin_type=True) for line in lines]
        result["msgpack_encode_ns"] = clock() - tick

        def restore(value):
            return canonical(msgpack.unpackb(value, raw=False)) + b"\n"

        with tempfile.TemporaryDirectory(dir=root) as tmp:
            result["codecs"].append(
                blocks(
                    Path(tmp), lines, encoded, picks, "zlib", 1, 256 << 10, restore, sha, "msgpack"
                )
            )
        del encoded
    run_layouts(result, path, root, lines, metadata, facts, picks)
    print(json.dumps(result, sort_keys=True))


def sqlite_layout(root, path, lines, metadata, facts, picks, form, with_facts, rowid, omit=None):
    """Hold sort keys, projected columns, commits and indexes fixed."""
    suffix = {"text": ",body TEXT NOT NULL", "jsonb": ",body BLOB NOT NULL", "offsets": ""}[form]
    ddl = (
        """CREATE TABLE events(
        seq TEXT NOT NULL PRIMARY KEY,seq_sort TEXT NOT NULL UNIQUE,
        kind TEXT NOT NULL,status TEXT NOT NULL,session TEXT,direction INTEGER,protocol TEXT,
        previous_sha256 TEXT NOT NULL,event_sha256 TEXT NOT NULL,
        pos INTEGER NOT NULL,size INTEGER NOT NULL"""
        + suffix
        + ")"
        + ("" if rowid else " WITHOUT ROWID")
        + """;
        CREATE INDEX events_kind ON events(kind,seq_sort);
        CREATE INDEX events_protocol ON events(protocol,seq_sort);
        CREATE INDEX events_session ON events(session,seq_sort);"""
    )
    if omit:
        ddl = ddl.replace(f"CREATE INDEX events_{omit} ON events({omit},seq_sort);", "")
    if with_facts:
        ddl += FACT_TABLE + FACT_INDEX
    insert = (
        "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?"
        + {"text": ",?", "jsonb": ",jsonb(?)", "offsets": ""}[form]
        + ")"
    )
    sqlfile = root / "ablation.sqlite"
    tick = clock()
    with closing(sqlite3.connect(sqlfile)) as db:
        db.executescript(
            """
            PRAGMA page_size=4096;
            PRAGMA max_page_count=131072;
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            PRAGMA cache_size=-16384;
            PRAGMA temp_store=MEMORY;
            PRAGMA wal_autocheckpoint=0;
        """
            + ddl
        )
        begin = 0
        pending = 0
        commits = 0
        peak = 0
        max_wal = 0
        fact_index = 0
        sync_ns = 0
        calls = 0
        batch = []
        while begin < len(lines):
            end = begin
            while end < len(lines) and end - begin < 64 and pending < 256 << 10:
                row = metadata[end]
                line = lines[end]
                if form != "offsets":
                    tail = len(wrapper(b"", row[7], row[8])) - 9
                    row = (*row, line[9:-tail].decode())
                batch.append(row)
                pending += len(line)
                end += 1
            db.executemany(insert, batch)
            calls += 1
            if with_facts:
                start = fact_index
                while fact_index < len(facts) and int(facts[fact_index][0]) <= end:
                    fact_index += 1
                if fact_index > start:
                    db.executemany(
                        "INSERT OR IGNORE INTO facts VALUES (?,?,?)", facts[start:fact_index]
                    )
                    calls += 1
            begin = end
            batch.clear()
            pending = 0
            t = clock()
            db.commit()
            commits += 1
            wal = sqlfile.with_name(sqlfile.name + "-wal").stat().st_size
            max_wal = max(max_wal, wal)
            peak = max(peak, sum(f.stat().st_size for f in root.iterdir()))
            if commits % 32 == 0 or end == len(lines):
                require(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0, "busy")
            sync_ns += clock() - t
        build = clock() - tick
        for seq in (None, metadata[0][0]):
            row = (seq, *metadata[0][1:])
            # Change the alternate unique key to isolate the PRIMARY KEY check.
            row = (row[0], "9" * 20, *row[2:])
            if form != "offsets":
                row = (*row, "{}")
            try:
                db.execute(insert, row)
            except sqlite3.IntegrityError:
                db.rollback()
            else:
                raise InvalidEvidence("accepted duplicate or null event key")
    samples = []
    with (
        closing(sqlite3.connect(sqlfile.as_uri() + "?mode=ro", uri=True)) as db,
        path.open("rb") as stream,
    ):
        db.execute("PRAGMA cache_size=-16384")
        db.execute("PRAGMA mmap_size=0")
        cols = {"text": "body", "jsonb": "json(body)", "offsets": "NULL"}[form]
        lookup = "SELECT seq,previous_sha256,event_sha256,pos,size," + cols + " FROM events"

        def recover(row):
            seq, prev, cur, pos, size, body = row
            if body is None:
                stream.seek(pos)
                return stream.read(size)
            return wrapper(body.encode(), prev, cur)

        for n in picks:
            tick = clock()
            line = recover(db.execute(lookup + " WHERE seq=?", (str(n + 1),)).fetchone())
            samples.append(clock() - tick)
            require(line == lines[n], "SQLite random detail mismatch")
        tick = clock()
        for original, row in zip(lines, db.execute(lookup + " ORDER BY seq_sort"), strict=True):
            require(original == recover(row), "SQLite export mismatch")
        export = clock() - tick
        stats = None
        try:
            stats = list(db.execute(DBSTAT))
        except sqlite3.OperationalError:
            pass
        size = sqlfile.stat().st_size
        pages = db.execute("PRAGMA page_count").fetchone()[0]
        page_size = db.execute("PRAGMA page_size").fetchone()[0]
        free = db.execute("PRAGMA freelist_count").fetchone()[0]
        require(size == pages * page_size, "SQLite file size")
        if stats is not None:
            require(sum(r[3] for r in stats) + free * page_size == size, "SQLite page accounting")
        plans = {}
        for col, position in (("seq", 0), ("kind", 2), ("protocol", 6), ("session", 4)):
            value = next((r[position] for r in metadata if r[position] is not None), None)
            sql = f"SELECT seq FROM events WHERE {col} IS ? ORDER BY seq_sort LIMIT 50"
            expected = [r[0] for r in metadata if r[position] == value][:50]
            t = clock()
            actual = [r[0] for r in db.execute(sql, (value,))]
            elapsed = clock() - t
            require(actual == expected, "ordered page mismatch")
            plans[col] = dict(
                sql=sql,
                ns=elapsed,
                rows=len(actual),
                plan=list(db.execute("EXPLAIN QUERY PLAN " + sql, (value,))),
            )
    return dict(
        form=form,
        omitted_index=omit,
        facts=with_facts,
        rowid=rowid,
        ddl=ddl,
        dbstat=stats,
        page_size=page_size,
        page_count=pages,
        free=free,
        bytes=size,
        allocated=sqlfile.stat().st_blocks * 512,
        build_ns=build,
        checkpoint_and_commit_ns=sync_ns,
        commit_count=commits,
        executemany_calls=calls,
        max_wal_bytes=max_wal,
        observed_peak_bytes=max(peak, size),
        random=summary(samples),
        export_ns=export,
        plans=plans,
    )


def parquet(root, path, lines, picks):
    import duckdb

    # Keep each top-level event property as its exact JSON fragment. The
    # ordered field list and wrapper convention are part of this experiment.
    keys = list(json.loads(lines[0])["event"])
    require(all(k.isidentifier() and k.isascii() for k in keys), "column names")
    file = root / "detail.parquet"
    spec = root / "schema.json"
    spec.write_bytes(canonical(dict(schema="pcap-evidence.columnar-event.v1", fields=keys)))
    extracts = [f"json_extract(j,'$.event.{k}')::VARCHAR AS c{i}" for i, k in enumerate(keys)]
    fields = ",".join(extracts)
    sql = f"""COPY (SELECT json_extract_string(j,'$.event.sequence')::UBIGINT AS seq,
        json_extract_string(j,'$.previous_sha256') AS prev,
        json_extract_string(j,'$.event_sha256') AS current_hash, {fields}
        FROM read_ndjson_objects($1, maximum_object_size=8388608) AS src(j))
        TO $2 (FORMAT PARQUET,COMPRESSION ZSTD,ROW_GROUP_SIZE 2048)"""

    def restore(row):
        body = (
            b"{"
            + b",".join(
                canonical(key) + b":" + value.encode()
                for key, value in zip(keys, row[3:], strict=True)
            )
            + b"}"
        )
        return wrapper(body, row[1], row[2])

    with closing(
        duckdb.connect(
            config=dict(
                threads=1,
                preserve_insertion_order=False,
                memory_limit="768MB",
                max_temp_directory_size="256MB",
                temp_directory=str(root / "spill"),
                autoload_known_extensions=False,
                autoinstall_known_extensions=False,
            )
        )
    ) as db:
        tick = clock()
        db.execute(sql, [str(path), str(file)])
        build = clock() - tick
        lookup = "SELECT * FROM read_parquet(?) WHERE seq=?"
        samples = []
        for n in picks:
            tick = clock()
            line = restore(db.execute(lookup, [str(file), n + 1]).fetchone())
            samples.append(clock() - tick)
            require(line == lines[n], "Parquet random detail mismatch")
        tick = clock()
        for start in range(0, len(lines), 2048):
            cursor = db.execute(
                "SELECT * FROM read_parquet(?) WHERE seq BETWEEN ? AND ? ORDER BY seq",
                [str(file), start + 1, start + 2048],
            )
            for original in lines[start : start + 2048]:
                require(restore(cursor.fetchone()) == original, "Parquet export mismatch")
            require(cursor.fetchone() is None, "extra Parquet row")
        export = clock() - tick
        plan = db.execute("EXPLAIN " + lookup, [str(file), 1]).fetchall()
    return dict(
        bytes=file.stat().st_size + spec.stat().st_size,
        memory_limit="768MB",
        temp_limit="256MB",
        threads=1,
        sql=sql,
        build_ns=build,
        random=summary(samples),
        export_ns=export,
        plan=plan,
    )


def run_layouts(result, path, root, lines, metadata, facts, picks):
    configs = [
        ("text", True, False),
        ("text", True, True),
        ("offsets", True, False),
        ("text", False, False),
        ("offsets", False, False),
        ("offsets", False, True),
    ]
    with closing(sqlite3.connect(":memory:")) as db:
        if db.execute("SELECT count(*) FROM pragma_function_list WHERE name='jsonb'").fetchone()[0]:
            configs.append(("jsonb", False, False))
        else:
            result["unavailable"].append("jsonb")
    result["projected_facts"] = len(facts)
    variants = [(*config, None) for config in configs]
    variants.extend(("offsets", False, False, k) for k in ("kind", "protocol", "session"))
    for form, with_facts, rowid, omit in variants:
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            row = sqlite_layout(
                Path(tmp), path, lines, metadata, facts, picks, form, with_facts, rowid, omit
            )
            result["sqlite_layouts"].append(row)
            print(form, with_facts, rowid, row["bytes"], file=sys.stderr)
    if "duckdb" not in result["unavailable"]:
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            result["parquet"] = parquet(Path(tmp), path, lines, picks)


if __name__ == "__main__":
    main()
