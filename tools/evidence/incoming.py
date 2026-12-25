"""Read files from a folder in which other people can write.

Whoever can write there can put a link, a pipe or another folder in the place of a file, after
its path was checked and before it is opened. So nothing here relies on a path that was checked
before. Each folder on the way is opened from the one above it, and none may be a link. The file
is opened in the last of them without waiting for anybody, and is checked after that. What is
then read, hashed, copied or given to another program is that open file.

The folder at the top is the one that the operator chose. It can be a link.

This needs `openat`, which Linux and macOS have. Only Linux can also give the open file to
another program by a path, `/proc/self/fd/N`. Elsewhere the names are checked one by one, and the
file that was opened has to be the one that was checked. There a folder on the way can still be
swapped in between, and another program opens the file again by its path.
"""

import errno
import os
import re
import stat
from contextlib import contextmanager, suppress
from pathlib import Path, PurePath

from .common import InvalidEvidence

_OPENAT = (
    {os.open, os.stat} <= os.supports_dir_fd
    and os.stat in os.supports_follow_symlinks
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
)
_CLOSED = getattr(os, "O_CLOEXEC", 0)
# To pass through a folder needs no right to list it.
_FOLDER = getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_PATH", os.O_RDONLY) | _CLOSED
_FILE = os.O_RDONLY | _CLOSED
for _flag in ("O_NONBLOCK", "O_NOFOLLOW", "O_NOCTTY", "O_BINARY"):
    _FILE |= getattr(os, _flag, 0)
_PASSED = re.compile(r"/proc/self/fd/([0-9]+)")


def _single(name):
    """Whether this is the name of one thing in a folder."""
    try:
        raw = os.fsencode(name)
    except (TypeError, ValueError):
        return False
    return isinstance(name, str) and raw not in (b"", b".", b"..") and not set(raw) & set(b"/\0")


class Incoming:
    """The way to a file or a folder below `root`. It is walked again for each call."""

    __slots__ = ("names", "root")

    def __init__(self, root, relative=None):
        self.root = Path(root)
        self.names = ()
        if relative is not None:
            # These two separate names on Windows, where a path can come from.
            if not isinstance(relative, str) or "\\" in relative or ":" in relative:
                raise self.refusal("path")
            for name in relative.split("/"):
                self.names = (self / name).names

    def refusal(self, reason):
        """The error for a `path` that is none, for a `link` on the way and for a `kind` of file
        that is not a regular one."""
        text = dict(
            path="a path below the selected folder is needed",
            link=f"{self.name} is a link, or the way to it has one",
            kind=f"{self.name} must be a regular file",
        )
        return InvalidEvidence(text[reason])

    def __truediv__(self, name):
        if not _single(name):
            raise self.refusal("path")
        return self._at(*self.names, name)

    def _at(self, *names):
        found = type(self)(self.root)
        found.names = names
        return found

    @property
    def name(self):
        return self.names[-1] if self.names else self.root.name

    @property
    def suffix(self):
        return PurePath(self.name).suffix

    @property
    def parent(self):
        return self._at(*self.names[:-1])

    def _refused(self, fd, name, error):
        """Why a name could not be opened. Each system says it in another way."""
        if error.errno == errno.ELOOP:
            return self.refusal("link")
        with suppress(OSError):
            mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
            if stat.S_ISLNK(mode):
                return self.refusal("link")
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                return self.refusal("kind")
        return error

    def _open(self, fd, name, flags):
        try:
            return os.open(name, flags | os.O_NOFOLLOW, dir_fd=fd)
        except OSError as error:
            raise self._refused(fd, name, error) from None

    @contextmanager
    def _folder(self, names):
        fd = os.open(self.root, _FOLDER)
        try:
            for name in names:
                inner = self._open(fd, name, _FOLDER)
                os.close(fd)
                fd = inner
            yield fd
        finally:
            os.close(fd)

    def _path(self):
        """The path, checked name by name. Only for a system without `openat`."""
        path = self.root
        for name in self.names:
            path /= name
            if path.is_symlink():
                raise self.refusal("link")
        # A junction of Windows is no link to `is_symlink`.
        if not path.resolve().is_relative_to(self.root.resolve()):
            raise self.refusal("link")
        return path

    def lstat(self):
        """What has this name now. A link has numbers of its own."""
        if not self.names:
            return self.root.stat()
        if not _OPENAT:
            self.parent._path()
            return self.root.joinpath(*self.names).lstat()
        with self._folder(self.names[:-1]) as fd:
            return os.stat(self.names[-1], dir_fd=fd, follow_symlinks=False)

    def stat(self):
        info = self.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise self.refusal("link")
        return info

    def _is(self, kind):
        try:
            return kind(self.stat().st_mode)
        except OSError:
            return False

    def is_file(self):
        return self._is(stat.S_ISREG)

    def is_dir(self):
        return self._is(stat.S_ISDIR)

    def exists(self):
        return self._is(lambda mode: True)

    def open(self, mode="rb"):
        """The file from its start, to be read. This waits for nobody, not even at a pipe."""
        if mode != "rb" or not self.names:
            raise ValueError("only a file can be opened, and only to be read")
        checked = None
        if _OPENAT:
            with self._folder(self.names[:-1]) as folder:
                fd = self._open(folder, self.names[-1], _FILE)
        else:
            path = self._path()
            checked = path.lstat()
            if not stat.S_ISREG(checked.st_mode):
                raise self.refusal("kind")
            try:
                fd = os.open(path, _FILE)
            except OSError as error:
                if error.errno == errno.ELOOP:
                    raise self.refusal("link") from None
                raise
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise self.refusal("kind")
            if checked and not os.path.samestat(checked, info):
                raise self.refusal("link")
        except BaseException:
            os.close(fd)
            raise
        return os.fdopen(fd, "rb")

    @contextmanager
    def held(self):
        """Keep the file open for what reads it more than once, and for other programs."""
        with self.open() as stream:
            yield Held(stream.fileno(), self.name, self)

    @contextmanager
    def scandir(self):
        """The entries of this folder. They say what they are themselves."""
        if not _OPENAT:
            with os.scandir(self._path()) as entries:
                yield entries
            return
        with self._folder(self.names) as folder:
            fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | _CLOSED, dir_fd=folder)
        try:
            with os.scandir(fd) as entries:
                yield entries
        finally:
            os.close(fd)


class Held:
    """One open file. It stays the same one, whatever gets its name.

    Give it to another program as an argument, and `fds` to `pass_fds`. Without them that
    program finds no file, rather than another one."""

    def __init__(self, fd, name, way=None):
        self.fd = fd
        self.name = name
        self._way = way
        path = Path(f"/proc/self/fd/{fd}")
        self._own = path if path.exists() else None
        if self._own is None and way is None:
            raise FileNotFoundError(f"the file {name} was not passed on")

    @property
    def fds(self):
        return () if self._own is None else (self.fd,)

    def __fspath__(self):
        return str(self._own or self._way.root.joinpath(*self._way.names))

    def stat(self):
        return os.fstat(self.fd)

    def open(self, mode="rb"):
        """The file from its start, with a position of its own."""
        if mode != "rb":
            raise ValueError("only to be read")
        stream = self._way.open() if self._own is None else self._own.open("rb")
        if not os.path.samestat(os.fstat(stream.fileno()), self.stat()):
            stream.close()
            raise self._way.refusal("link")
        return stream


def beside(path):
    """A file whose folder is trusted. Only its last name is not followed."""
    return Incoming(path.parent) / path.name


@contextmanager
def received(argument, name=None):
    """In another program: the file that it got as an argument, held open. `name` is what the
    file is called, which an open file does not say."""
    passed = _PASSED.fullmatch(os.fspath(argument))
    if passed:
        yield Held(int(passed[1]), name or Path(argument).name)
        return
    with beside(Path(argument).resolve(strict=True)).held() as held:
        yield held
