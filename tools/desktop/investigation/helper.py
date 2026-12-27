"""The process of one helper. See `helpers`.

It keeps the workspace of whoever started it, and has to end with that process. So it listens
before it loads anything else, which takes long on a busy computer."""

import json
import os
import queue
import signal
import sys
import threading


def _receive(stream, works):
    """Read what the search wants. When it is gone, end at once, with everything started here."""
    try:
        for line in stream:
            works.put(json.loads(line))
    finally:
        if os.name == "posix":
            os.killpg(0, signal.SIGKILL)
        os._exit(0)


def main():
    works = queue.SimpleQueue()
    threading.Thread(target=_receive, args=(sys.stdin.buffer, works), daemon=True).start()
    from . import helpers

    helpers.serve(works, *sys.argv[1:])


if __name__ == "__main__":
    main()
