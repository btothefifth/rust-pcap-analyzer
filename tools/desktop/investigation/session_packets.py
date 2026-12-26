"""The packets of a session, a page at a time, however many it has."""

from . import basis, drilldown
from .common import Problem, digest

LISTED = 100  # packets in one answer
SHOWN = 65536  # bytes of the one packet that is shown with them


def listing(workspace, snapshot, inputs, request):
    """The packets of a session from `offset` on, or from the first one at or after the time
    `from_ns`. With `packet`, only that one, and its bytes. Both count from 0."""
    name, begin = drilldown.place(request, "session-packets", "offset", "from_ns", "packet")
    session, data = drilldown.linked(workspace.native, snapshot, inputs, request["link"])
    total = basis.packets(data, session)
    if total is None:
        raise Problem("snapshot_mismatch", "session", "reopen_under_snapshot")
    count, options = LISTED, ()
    if name == "packet":
        count, options = 1, ("--data-bytes", str(SHOWN))
    if name == "from_ns":
        part, options = None, ("--from-ns", str(begin))
    elif begin > total or name == "packet" and begin == total:
        raise Problem("invalid_request", name, "restart_query")
    else:
        part = dict(first=str(begin + 1), last=str(begin + count + 1))
        options += "--from", str(begin + 1)
    found = drilldown.packets(
        workspace.native, data, session, "--count", str(count), *options, part=part
    )
    if found["verification"] != "record_verified" or found["session"] != session:
        raise Problem("identity_mismatch", "packets", "reopen_under_snapshot")
    rows, following = found["packets"], found["next"]
    if name == "from_ns":
        begin = int(rows[0]["packet"]) - 1 if rows else total
    return dict(
        snapshot=digest(snapshot),
        link=request["link"],
        verification=found["verification"],
        total=total,
        offset=begin,
        packets=[dict(row, packet=int(row["packet"]) - 1) for row in rows],
        next_offset=None if following is None or name == "packet" else int(following) - 1,
    )
