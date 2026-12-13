"""Bounded private SQLite snapshots for the exclusive local workspace owner."""

import sqlite3
import stat
import sys
from typing import NamedTuple


class Identity(NamedTuple):
    device: int
    inode: int
    size: int
    modified_ns: int
    changed_ns: int


def identity(path):
    """Only Linux local files have the change-time semantics used for reuse here."""
    if sys.platform != "linux":
        return None
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        return None
    return Identity(info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def copy_database(source):
    """Keep no live reference to the file after admission, including its B-trees."""
    db = sqlite3.connect(":memory:", check_same_thread=False)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        source.backup(db)
        db.execute("PRAGMA query_only=ON")
        return db
    except BaseException:
        db.close()
        raise
