"""Deterministic case transport. Read only our stored ZIP32 layout, never extract."""

import os
import stat
import tempfile
import unicodedata
from binascii import crc32
from pathlib import Path
from struct import Struct

from .common import MIB, Problem, sync

MAX_PACKAGE = 128 * MIB  # Charge headers and both copies of every name.
MAX_MEMBER = 64 * MIB
MAX_MEMBERS = 512
MAX_NESTED = 0xFFFF  # What the end of a ZIP32 directory can count.
MAX_NAME = 1024

# ZIP local file header, central directory entry and end of central directory.
# No extensions, comments, encryption, compression, split disks or descriptors.
_LOCAL = Struct("<4s5H3I2H")
_ENTRY = Struct("<4s6H3I5H2I")
_END = Struct("<4s4H2IH")
_DATE = (2020 - 1980) << 9 | 1 << 5 | 1  # DOS date 2020-01-01


def _require(ok, code="archive_noncanonical"):
    if not ok:
        raise Problem(code, "case_archive", "check_package")


def _name(name, seen):
    _require(isinstance(name, str) and len(name) <= MAX_NAME and name.isprintable(), "archive_path")
    key = unicodedata.normalize("NFKC", name).casefold()
    for path in (name, key):
        _require(
            ":" not in path
            and "\\" not in path
            and all(part not in ("", ".", "..") for part in path.split("/")),
            "archive_path",
        )
    encoded = name.encode()
    _require(len(encoded) <= MAX_NAME, "archive_path")
    _require(key not in seen, "archive_duplicate")
    seen.add(key)
    return encoded


def _headers(name, size, checksum, offset):
    # ZIP 2.0 on Unix, regular file 0600, timestamp at midnight, UTF-8 when needed.
    flags = 0 if name.isascii() else 0x800
    shared = (20, flags, 0, 0, _DATE, checksum, size, size, len(name), 0)
    local = _LOCAL.pack(b"PK\x03\x04", *shared) + name
    entry = _ENTRY.pack(b"PK\x01\x02", 0x314, *shared, 0, 0, 0, 0o100600 << 16, offset)
    return local, entry + name


def _end(count, length, offset):
    return _END.pack(b"PK\x05\x06", 0, 0, count, count, length, offset, 0)


def encode(files: dict[str, bytes], members=MAX_MEMBERS) -> bytes:
    _require(len(files) <= members, "archive_member_count")
    seen = set()
    total = _END.size
    names = {}
    for name, data in files.items():
        encoded = names[name] = _name(name, seen)
        _require(isinstance(data, bytes))
        _require(len(data) <= MAX_MEMBER, "archive_member_bytes")
        total += _LOCAL.size + _ENTRY.size + 2 * len(encoded) + len(data)
        _require(total <= MAX_PACKAGE, "archive_package_bytes")

    content, directory = [], []
    offset = 0
    for name in sorted(names):
        data = files[name]
        local, entry = _headers(names[name], len(data), crc32(data), offset)
        content.extend((local, data))
        directory.append(entry)
        offset += len(local) + len(data)
    return b"".join((*content, *directory, _end(len(files), sum(map(len, directory)), offset)))


def _directory(raw, members):
    _require(len(raw) >= _END.size)
    end = len(raw) - _END.size
    _, _, _, _, count, length, start, _ = _END.unpack_from(raw, end)
    _require(start + length == end and raw.endswith(_end(count, length, start)))
    _require(count <= members, "archive_member_count")
    seen = set()
    cursor = start
    rows = []
    for _ in range(count):
        _require(cursor + _ENTRY.size <= end)
        fields = _ENTRY.unpack_from(raw, cursor)
        method = fields[4]
        checksum, stored, size, name_len = fields[7:11]
        mode, offset = fields[-2:]
        _require(not stat.S_ISLNK(mode >> 16), "archive_symlink")
        _require(method == 0, "archive_compression")
        _require(size <= MAX_MEMBER, "archive_member_bytes")
        _require(stored == size, "archive_size_mismatch")
        _require(name_len <= MAX_NAME, "archive_path")
        begin = cursor + _ENTRY.size
        _require(begin + name_len <= end)
        try:
            name = raw[begin : begin + name_len].decode()
        except UnicodeDecodeError:
            raise Problem("archive_path", "case_archive", "check_package") from None
        encoded = _name(name, seen)
        rows.append((name, encoded, size, checksum, offset, cursor))
        cursor = begin + name_len
    _require(cursor == end)
    return start, rows


def decode(raw: bytes, members=MAX_MEMBERS) -> dict[str, bytes]:
    _require(isinstance(raw, bytes))
    _require(len(raw) <= MAX_PACKAGE, "archive_package_bytes")
    start, rows = _directory(raw, members)
    ranges = {}
    previous = ""
    cursor = 0
    for name, encoded, size, checksum, offset, position in rows:
        _require(name > previous)
        previous = name
        # Both headers must agree exactly. Charge and traverse every physical
        # byte, even when an attacker shortens both sizes and recomputes CRC.
        _require(offset == cursor, "archive_size_mismatch")
        local, entry = _headers(encoded, size, checksum, offset)
        _require(raw.startswith(entry, position) and raw.startswith(local, offset))
        begin = offset + len(local)
        cursor = begin + size
        _require(cursor <= start, "archive_size_mismatch")
        ranges[name] = (begin, cursor, checksum)
    _require(cursor == start, "archive_size_mismatch")
    view = memoryview(raw)
    for begin, stop, checksum in ranges.values():
        _require(crc32(view[begin:stop]) == checksum, "archive_crc")
    return {name: raw[begin:stop] for name, (begin, stop, _) in ranges.items()}


def publish(path: Path, raw: bytes) -> None:
    """Publish encoded bytes under a trusted, existing parent. Never replace."""
    _require(len(raw) <= MAX_PACKAGE, "archive_package_bytes")
    path = Path(path)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".case-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            raise Problem("destination_exists", "case_archive", "choose_new_path") from None
    finally:
        os.unlink(temporary)
    sync(path.parent)
