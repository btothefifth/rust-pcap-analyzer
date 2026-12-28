"""Change the description of a recorder: go on without files that do not come, or describe a new run
of a recorder that was started again. The follower reads its description at each step."""

import argparse
import json
import os
import shutil
import sys
import uuid
from pathlib import Path

from .investigation import recorder as recorders
from .investigation.common import Problem, need


def _open(root, path):
    """The description, after a check that it can be used, and the place where it is."""
    recorders.load(root, path)
    place = root / path
    return json.loads(place.read_bytes()), place


def _text(value):
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode()


def _write(place, value, like):
    """Put a whole file there at once, with the rights of another one."""
    draft = place.with_name(f".{place.name}.{uuid.uuid4().hex}.next")
    try:
        with draft.open("xb") as stream:
            stream.write(_text(value))
            stream.flush()
            os.fsync(stream.fileno())
        shutil.copymode(like, draft)
        os.replace(draft, place)
    finally:
        draft.unlink(missing_ok=True)


def go_on(root, path, after):
    """Go on without a missing or refused file once so many later ones are there."""
    found, place = _open(root, path)
    need(1 <= after <= recorders.MAX_FILES, "missing_after")
    _write(place, found | dict(missing_after=after), place)
    return dict(changed=path, missing_after=after)


def new_run(root, path, since):
    """Describe the files from this time on as a recording of their own, and end the old one."""
    found, place = _open(root, path)
    done = since == found.get("until")
    need(found.get("until") is None or since <= found["until"], "since")
    need(found.get("since") is None or since > found["since"], "since")
    # The names of the third run do not begin with those of the second one.
    ending = f"-{found.get('since')}"
    new = {k: v for k, v in found.items() if k != "first"} | dict(
        recording=f"{found['recording'].removesuffix(ending)}-{since}", since=since
    )
    there = place.with_name(f"{place.stem.removesuffix(ending)}-{since}{place.suffix}")
    name = there.relative_to(root).as_posix()
    told = dict(changed=path, until=since, new=name, recording=new["recording"], follow=name)
    if done:
        # Somebody ran this before, and can have changed the new description since.
        recorders.load(root, name)
        return told | dict(changed=None)
    recorders.check(new, path)
    if os.path.lexists(there):
        # The program can have ended between the two files.
        if there.is_symlink() or there.read_bytes() != _text(new):
            raise Problem("description_exists", there.name, "move_description")
    else:
        _write(there, new, place)
    _write(place, found | dict(until=since), place)
    return told


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    more = commands.add_parser("go-on", help="go on without a file that does not come")
    more.add_argument("--after", type=int, required=True, help="once so many later files are there")
    again = commands.add_parser("new-run", help="begin a new recording after a restart")
    again.add_argument("--since", required=True, help="the time in the name of its first file")
    for one in (more, again):
        one.add_argument("--capture-root", type=Path, required=True)
        one.add_argument("recorder", help="the description, relative to the capture root")
    options = parser.parse_args()
    try:
        root = options.capture_root.resolve(strict=True)
        if options.command == "go-on":
            told = go_on(root, options.recorder, options.after)
        else:
            told = new_run(root, options.recorder, options.since)
    except Problem as problem:
        sys.stderr.write(json.dumps(problem.as_dict()) + "\n")
        return 2
    except OSError as error:
        sys.stderr.write(f"{error}\n")
        return 2
    sys.stdout.write(json.dumps(told, indent=2, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
