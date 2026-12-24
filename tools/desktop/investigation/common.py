"""Shared, bounded publication and command primitives for local evidence."""

import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path

from tools.product import comparison
from tools.research.contract import decode_json, safe_file

BINARIES = (
    "pcap-index",
    "pcap-search",
    "pcap-session",
    "pcap-bundle",
    "pcap-history",
    "pcap-evidence",
    "pcap-stream",
)
MIB = 1 << 20
# The captures of one import.
MAX_SOURCE = 1024 * MIB
# The records taken from them for one export or replay, and one document.
MAX_BYTES = 16 * MIB
MAX_DOC = 16 * MIB
# A replay repeats every packet and wire field of a session as JSON: about
# 10 KB of analysis and 26 KB of evidence for one Modbus poll.
MAX_REPLAY = 64 * MIB
_LIMITS = {"replay.json": MAX_REPLAY, "bundles.json": MAX_REPLAY}
# One complete replay result, and the peak while a job builds it.
MAX_RESULT = 2 * MAX_REPLAY
RESULT_PEAK = MAX_RESULT + MAX_BYTES
# The connections of one import, and the lines which describe them.
MAX_SESSIONS = 65536
MAX_LINES = 128 * MIB
MAX_MEMBERS = 64
MAX_DATASETS = 64
HEX = re.compile("[a-f0-9]{64}")


class Problem(ValueError):
    def __init__(self, code, artifact, action, **details):
        self.code = code
        self.artifact = artifact
        self.action = action
        self.details = details
        super().__init__(code)

    def as_dict(self):
        return dict(error=self.code, artifact=self.artifact, action=self.action, **self.details)


def need(condition, field):
    if not condition:
        raise Problem("invalid_request", field, "check_request")


def canonical(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def checked(value):
    if not isinstance(value, str) or not HEX.fullmatch(value):
        raise Problem("invalid_identifier", "digest", "check_request")
    return value


def confined(root, name):
    try:
        return safe_file(root, name, must_exist=False)
    except (ValueError, OSError, RuntimeError) as exc:
        raise Problem("path_outside_root", "path", "choose_path_inside_root") from exc


def document_limit(name):
    return _LIMITS.get(name.rpartition("/")[2], MAX_DOC)


def _budget(limit):
    """The byte limit also bounds the parsed structure. Records average 25 bytes a value."""
    return dict(
        max_nodes=max(200_000, limit // 16),
        max_items=max(10_000, limit // 16),
        max_text=max(65_536, limit),
    )


def parse(raw, limit=MAX_DOC):
    return decode_json(raw, limit, **_budget(limit))


def read(path, limit=None):
    limit = document_limit(path.name) if limit is None else limit
    if not path.is_file() or path.is_symlink():
        raise Problem("snapshot_dependency_missing", path.name, "restore_dependency")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise Problem("document_bytes", path.name, "reduce_input")
    return parse(data, limit)


def read_sealed(path):
    """Read a document whose bytes a manifest pins. `seal` checked its structure."""
    return json.loads(path.read_bytes())


def sync(directory):
    if os.name == "posix":
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def seal(path, doc):
    raw = canonical(doc)
    limit = document_limit(path.name)
    if len(raw) > limit:
        raise Problem("document_bytes", path.name, "reduce_input", limit=limit)
    # Never publish a document a later invocation cannot read.
    try:
        comparison._tree(doc, **_budget(limit))
    except ValueError:
        # Tuples and number keys become lists and strings.
        try:
            parse(raw, limit)
        except ValueError as exc:
            raise Problem("document_structure", path.name, "reduce_input") from exc
    try:
        with path.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        if read(path) != doc:
            raise Problem("identity_mismatch", path.name, "restore_dependency") from None
    sync(path.parent)


def check_cancel(flag):
    if flag.is_set():
        raise Problem("import_cancelled", "operation", "retry_import")


class Native:
    """Trusted executables, fixed local limits, no shell or network adapters."""

    def __init__(self, bin_dir, flag):
        self.flag = flag
        self.check_space = lambda: None
        self.paths = {
            role: Path(bin_dir) / (role + (".exe" if os.name == "nt" else "")) for role in BINARIES
        }

    def __call__(self, binary, *args, limit=MAX_DOC, seconds=30, lines=False):
        check_cancel(self.flag)
        end = time.monotonic() + seconds
        with subprocess.Popen(
            [self.paths[binary], *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as child:
            try:
                while True:
                    try:
                        out, err = child.communicate(timeout=0.1)
                        break
                    except subprocess.TimeoutExpired:
                        check_cancel(self.flag)
                        self.check_space()
                        if time.monotonic() > end:
                            raise Problem("native_timeout", binary, "reduce_input") from None
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
        check_cancel(self.flag)
        self.check_space()
        if child.returncode:
            try:
                info = json.loads(err)["error"]
                raise Problem(
                    info["code"],
                    binary,
                    "replace_member",
                    field=info["field"],
                    offset=info["offset"],
                )
            except (json.JSONDecodeError, KeyError, TypeError):
                raise Problem("native_failure", binary, "check_installation") from None
        if len(out) > limit:
            raise Problem("document_bytes", binary, "reduce_input", limit=limit)
        return [json.loads(line) for line in out.splitlines()] if lines else json.loads(out)
