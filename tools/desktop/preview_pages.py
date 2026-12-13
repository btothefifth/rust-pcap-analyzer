"""Pin native files once at publication and authenticate only pages needed for a read."""

import hashlib
import json
import struct

from .investigation.common import MAX_DOC, checked

PAGE = 256 << 10
MAX_FILE = 1 << 30
SESSION = struct.Struct("<32sII")  # identity, NDJSON offset and byte length
INVENTORY = {
    "range-index.bin",
    "session-frames.bin",
    "sessions.ndjson",
    "unassigned-frames.ndjson",
}


def verified(file, size, expected):
    if file.is_symlink() or not 0 <= size <= MAX_DOC or file.stat().st_size != size:
        raise ValueError("native ledger size changed")
    with file.open("rb") as stream:
        raw = stream.read(size + 1)
    if len(raw) != size or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("native ledger digest changed")
    return raw


def seal(folder, path, guard, expected):
    """The snapshot binds a small list of SHA-256s for each immutable artifact."""
    size = path.stat().st_size
    if path.is_symlink() or size > MAX_FILE:
        raise ValueError("native ledger size limit")
    actual = hashlib.sha256()
    hashes = bytearray()
    with path.open("rb") as stream:
        for offset in range(0, size, PAGE):
            guard.check()
            part = stream.read(min(PAGE, size - offset))
            if len(part) != min(PAGE, size - offset):
                raise ValueError("native ledger truncated")
            actual.update(part)
            hashes.extend(hashlib.sha256(part).digest())
        if stream.read(1) or (size, actual.hexdigest()) != expected:
            raise ValueError("native ledger digest changed")
    with (folder / (path.name + ".pages")).open("xb") as out:
        out.write(hashes)
    return dict(size=size, digest=hashlib.sha256(hashes).hexdigest())


class Pages:
    """Read a bounded window across page boundaries, caching the last verified page."""

    def __init__(self, folder, path, info):
        self.path = path
        self.size = info["size"]
        if path.is_symlink() or not 0 <= self.size <= MAX_FILE or path.stat().st_size != self.size:
            raise ValueError("native ledger size changed")
        self.hashes = verified(
            folder / (path.name + ".pages"), ((self.size + PAGE - 1) // PAGE) * 32, info["digest"]
        )
        self.offset = -1
        self.block = b""

    def read(self, start, length):
        if not 0 <= length <= PAGE or not 0 <= start <= self.size - length:
            raise ValueError("native ledger range")
        result = b""
        while length:
            offset = start - start % PAGE
            if offset != self.offset:
                with self.path.open("rb") as stream:
                    stream.seek(offset)
                    block = stream.read(min(PAGE, self.size - offset))
                index = offset // PAGE * 32
                if hashlib.sha256(block).digest() != self.hashes[index : index + 32]:
                    raise ValueError("native ledger page changed")
                self.offset, self.block = offset, block
            take = min(length, PAGE - start % PAGE)
            result += self.block[start % PAGE : start % PAGE + take]
            start += take
            length -= take
        return result

    def lines(self):
        tail = b""
        for offset in range(0, self.size, PAGE):
            block = tail + self.read(offset, min(PAGE, self.size - offset))
            *lines, tail = block.split(b"\n")
            if len(tail) > 65536:
                raise ValueError("session row limit")
            for line in lines:
                if len(line) >= 65536:
                    raise ValueError("session row limit")
                yield line + b"\n"
        if tail:
            raise ValueError("incomplete session row")


def inventory(folder, receipt):
    run = folder / "ledger/runs" / checked(receipt["run"])
    files = {
        item["name"]: (run / item["name"], int(item["bytes"]), item["sha256"])
        for item in receipt["outputs"]
    }
    if files.keys() != INVENTORY:
        raise ValueError("unexpected ledger inventory")
    return files


class Index:
    def __init__(self, folder, manifest):
        receipt = manifest["receipt"]
        files = inventory(folder, receipt)
        if "pages" not in manifest:
            # Jobs predating page pins have whole-file digests and a 16 MiB artifact cap.
            from io import BytesIO

            self.files = {name: BytesIO(verified(*args)) for name, args in files.items()}
            size = int(receipt["source"]["packets"]) * 8
            self.files["directory.bin"] = BytesIO(
                verified(folder / "directory.bin", size, manifest["directory"])
            )
            self.old = self.files["sessions.ndjson"].read().splitlines()
            self.count = len(self.old)
        else:
            self.old = None
            paths = {name: args[0] for name, args in files.items()}
            for name in ("directory.bin", "sessions.bin"):
                paths[name] = folder / name
            self.files = {
                name: Pages(folder, path, manifest["pages"][name]) for name, path in paths.items()
            }
            self.count = self.files["sessions.bin"].size // SESSION.size

    def read(self, name, offset, length):
        file = self.files[name]
        if self.old is None:
            return file.read(offset, length)
        file.seek(offset)
        return file.read(length)

    def session(self, index):
        if self.old is not None:
            return json.loads(self.old[index])
        _, start, size = SESSION.unpack(
            self.read("sessions.bin", index * SESSION.size, SESSION.size)
        )
        return json.loads(self.read("sessions.ndjson", start, size))

    def find(self, identity):
        wanted = bytes.fromhex(checked(identity))
        if self.old is not None:
            return next(
                (row for row in map(json.loads, self.old) if row["identity"] == identity), None
            )
        # Native sessions are ordered by birth frame. Scan only the compact identity table.
        width = PAGE // SESSION.size
        for start in range(0, self.count, width):
            block = self.read(
                "sessions.bin", start * SESSION.size, min(self.count - start, width) * SESSION.size
            )
            for key, offset, size in SESSION.iter_unpack(block):
                if key == wanted:
                    return json.loads(self.read("sessions.ndjson", offset, size))
        return None
