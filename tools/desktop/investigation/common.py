"""Shared, bounded publication and command primitives for local evidence."""

import errno
import hashlib
import json
import math
import os
import re
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from tools.evidence.incoming import Held, Incoming
from tools.product import comparison
from tools.research.contract import decode_json, safe_file

from ..resources import publish_state
from ..storage import StorageDenied, TooManyEntries, Unsafe, inherited

try:
    import resource
except ImportError:
    resource = None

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
MAX_MEMBERS = 1024
MAX_DATASETS = 64
# What one native program may report as an error, and its address space at most.
MAX_ERROR = 1 << 16
MEMORY = 4096 * MIB
# What the packets before a part of a session say about it. The native planner writes it.
START = re.compile(
    r"((dnp3|iec104),)?[0-9]{1,10},[0-9]{1,10}(,[cdosu]?[0-9]{1,5}(:[0-9]{1,8}){1,4}){0,256}"
)
# What the packets after it say about its requests, by the sequence number of the first byte, and
# how the connection ended if one still waited then.
LATER = re.compile(r"none|closed|reset|((closed|reset),)?\??[0-9]{1,10}(,\??[0-9]{1,10}){0,255}")
HEX = re.compile("[a-f0-9]{64}")
# What a filesystem without hard links answers.
_NO_LINKS = {errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS}


class Problem(ValueError):
    def __init__(self, code, artifact, action, **details):
        self.code = code
        self.artifact = artifact
        self.action = action
        self.details = details
        super().__init__(code)

    def as_dict(self):
        return dict(error=self.code, artifact=self.artifact, action=self.action, **self.details)


def denied(error=None):
    """There is no room. The code is the same for both limits, because whoever waits for room or
    tries with less does so for either."""
    code = "workspace_disk_budget"
    if isinstance(error, TooManyEntries):
        return Problem(code, "workspace", "remove_inputs_and_snapshots", limit="entries")
    return Problem(code, "workspace", "free_space_or_raise_budget")


def trouble(error):
    """What a report says about an error that is no Problem yet."""
    if isinstance(error, Unsafe):
        return Problem("workspace_denied", "workspace", "inspect_workspace", detail=str(error))
    full = isinstance(error, OSError) and error.errno in (errno.ENOSPC, errno.EDQUOT)
    if full or isinstance(error, StorageDenied):
        return denied(error)
    if isinstance(error, OSError):
        return Problem("workspace_io", "workspace", "inspect_workspace")
    detail = type(error).__name__
    return Problem("internal_error", "recorder", "report_defect", detail=detail)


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


def named(path):
    """A relative path as a record of the workspace states it. It cannot leave its directory."""
    if path.startswith("/") or "\\" in path or ":" in path or ".." in path.split("/"):
        raise Problem("path_outside_root", "path", "restore_dependency")
    return path


def confined(root, name):
    """The path of a file in a folder that only this program writes. See `incoming` for others."""
    try:
        return safe_file(root, name, must_exist=False)
    except (ValueError, OSError, RuntimeError) as exc:
        raise Problem("path_outside_root", "path", "choose_path_inside_root") from exc


class _Input(Incoming):
    """The errors are those that other operations give for a wrong file."""

    __slots__ = ()

    def refusal(self, reason):
        if reason == "kind":
            return Problem("file_missing", self.name, "check_request")
        return Problem("path_outside_root", "path", "choose_path_inside_root")


def incoming(root, name):
    """A file or a folder of the capture root, where other people can write. It is opened only
    through this object, never by a path that was checked before."""
    found = _Input(root, name)
    found.exists()  # Refuse a link now, and not only once the file is opened.
    return found


def opened(path):
    """A file to read from its start: one of the above, or a path in a folder of our own."""
    return (_Input(path.parent) / path.name if isinstance(path, Path) else path).open()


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
    if not path.is_file() or isinstance(path, Path) and path.is_symlink():
        raise Problem("snapshot_dependency_missing", path.name, "restore_dependency")
    with opened(path) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise Problem("document_bytes", path.name, "reduce_input")
    return parse(data, limit)


def keep_notes(path, notes):
    """Write notes that the program can do without, and their digest with them. A damaged note
    would be worse than none, because nothing else contradicts it."""
    publish_state(path, dict(notes, sha256=digest(notes)), maximum=MAX_DOC)


def kept_notes(path, schema=None, earlier=None):
    """Read what `keep_notes` wrote, or None if this is not exactly that. An earlier version wrote
    no digest. `earlier` says whether these are notes of such a one, if they are still taken."""
    found, sha = signed_notes(path)
    if found is None or found.get("schema") != schema:
        return None
    if sha is None:
        return found if earlier is not None and earlier(found) else None
    return found if digest(found) == sha else None


def signed_notes(path):
    """What a file of notes says and the digest that it gives for that, right or not. None if it can
    be no notes at all."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_DOC:
            return None, None
        found = json.loads(path.read_bytes())
        sha = found.pop("sha256", None)
        canonical(found)
        return found, sha
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
        return None, None


def read_sealed(path):
    """Read a document whose bytes a manifest pins. It was `sealed` from what a program of
    this workspace wrote, so only its size is limited."""
    return json.loads(path.read_bytes())


def sync(directory):
    if os.name == "posix":
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def seal(path, doc, *, native=False):
    """Publish a document. `native` says that `read_sealed` reads it and not `read`, which
    refuses a structure that is too large. Checking that takes longer than all the rest."""
    raw = canonical(doc)
    limit = document_limit(path.name)
    if len(raw) > limit:
        raise Problem("document_bytes", path.name, "reduce_input", limit=limit)
    # Never publish a document a later invocation cannot read.
    try:
        if not native:
            comparison._tree(doc, **_budget(limit))
    except ValueError:
        # Tuples and number keys become lists and strings.
        try:
            parse(raw, limit)
        except ValueError as exc:
            raise Problem("document_structure", path.name, "reduce_input") from exc
    # The name appears with all its bytes or not at all. A name made from the content could
    # never be written again after a half-written file.
    staged = path.with_name(f"{path.name}.{uuid.uuid4().hex}.next")
    try:
        with staged.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(staged, path)
        except OSError as error:
            # Some filesystems have no hard links. The owner of the workspace is alone here.
            if error.errno not in _NO_LINKS or path.exists():
                raise
            os.replace(staged, path)
    except FileExistsError:
        if read(path) != doc:
            raise Problem("identity_mismatch", path.name, "restore_dependency") from None
    finally:
        staged.unlink(missing_ok=True)
    sync(path.parent)


def check_cancel(flag):
    if flag.is_set():
        raise Problem("import_cancelled", "operation", "retry_import")


class _Output(threading.Thread):
    """Read one output of a child as it comes, and keep no more than a limit of it."""

    def __init__(self, stream, limit, *, drain=False):
        super().__init__(daemon=True)
        self.stream = stream
        self.limit = limit
        self.drain = drain
        self.data = bytearray()
        self.over = False
        self.start()

    def run(self):
        while chunk := self.stream.read1(1 << 16):
            room = self.limit - len(self.data)
            self.data += chunk[:room]
            if len(chunk) > room:
                self.over = True
                if not self.drain:
                    return


def confine(pid):
    """Ask the system to stop a child that takes far more memory than any limit here allows."""
    if resource is not None and hasattr(resource, "prlimit"):
        try:
            resource.prlimit(pid, resource.RLIMIT_AS, (MEMORY, MEMORY))
        except (ProcessLookupError, PermissionError, ValueError):
            pass  # It has ended, or a lower limit applies already.


def patience(size, files=1):
    """The seconds a program may take to read so many bytes. Even a slow disk reads 2 MiB a
    second, and does the small work around one file of a rotation in one."""
    return 30 + size // (2 * MIB) + files


class Native:
    """Trusted executables, fixed local limits, no shell or network adapters."""

    def __init__(self, bin_dir, flag):
        self.flag = flag
        self.check_space = lambda: None
        self.deadline = math.inf
        self.paths = {
            role: Path(bin_dir) / (role + (".exe" if os.name == "nt" else "")) for role in BINARIES
        }

    @contextmanager
    def until(self, deadline):
        """Let no call in this block run past a time of the monotonic clock, in seconds."""
        previous = self.deadline
        self.deadline = min(previous, deadline)
        try:
            yield
        finally:
            self.deadline = previous

    def _watch(self, child, out, end, binary):
        pause = 0.1
        while True:
            out.join(pause)
            if not out.is_alive():
                if out.over:
                    return
                try:
                    child.wait(pause)
                    return
                except subprocess.TimeoutExpired:
                    pass
            check_cancel(self.flag)
            started = time.monotonic()
            self.check_space()
            now = time.monotonic()
            # Counting the files of a large workspace takes a while. Do not do it all the time.
            # A request to stop still has to be seen within about a second.
            pause = min(1.0, max(0.1, 10 * (now - started)))
            if now > end:
                raise Problem("native_timeout", binary, "reduce_input")
            pause = min(pause, max(0.01, end - now))

    def __call__(self, binary, *args, limit=MAX_DOC, seconds=30, lines=False):
        check_cancel(self.flag)
        end = min(time.monotonic() + seconds, self.deadline)
        if end <= time.monotonic():
            raise Problem("native_timeout", binary, "reduce_input")
        with subprocess.Popen(
            [self.paths[binary], *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **inherited(*(arg for arg in args if isinstance(arg, Held))),
        ) as child:
            confine(child.pid)
            out = _Output(child.stdout, limit)
            err = _Output(child.stderr, MAX_ERROR, drain=True)
            try:
                self._watch(child, out, end, binary)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
                out.join()
                err.join()
        if out.over:
            raise Problem("document_bytes", binary, "reduce_input", limit=limit)
        check_cancel(self.flag)
        self.check_space()
        if child.returncode < 0:
            # The system stopped it, for example because it needed too much memory.
            raise Problem("native_failure", binary, "reduce_input", signal=-child.returncode)
        if child.returncode:
            try:
                info = json.loads(err.data)["error"]
                raise Problem(
                    info["code"],
                    binary,
                    "replace_member",
                    field=info["field"],
                    offset=info["offset"],
                )
            except (json.JSONDecodeError, KeyError, TypeError):
                raise Problem("native_failure", binary, "check_installation") from None
        if lines:
            return [json.loads(line) for line in out.data.splitlines()]
        return json.loads(out.data)
