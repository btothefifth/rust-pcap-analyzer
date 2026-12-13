"""Trusted startup bindings. Neither query plans nor HTTP requests supply credentials."""

import os
from pathlib import Path

from .investigation.common import Problem

LAYOUTS = ("legacy", "compact", "quick", "progressive")


def load(path):
    if path is None:
        return {}
    import tomllib

    from .investigation.session_index import validate_provider

    try:
        with Path(path).open("rb") as file:
            raw = file.read(16385)
        if len(raw) > 16384:
            raise ValueError
        document = tomllib.loads(raw.decode("utf-8"))
        providers = document["providers"]
        if document.keys() - {"providers", "shared"} or providers.keys() - {"events", "sessions"}:
            raise ValueError
        name = validate_provider(providers.get("sessions", "sqlite"))
        events = providers.get("events", "legacy")
        if events not in LAYOUTS:
            raise ValueError
        shared = None
        if name == "postgres":
            from .shared.state import State

            settings = document["shared"]
            if set(settings) != {"workspace", "actor"}:
                raise ValueError
            shared = State(os.environ["PCAP_POSTGRES_DSN"], **settings)
            shared.authorize()
        elif "shared" in document:
            raise ValueError
        return dict(session_provider=name, shared=shared, event_layout=events)
    except Problem:
        raise
    except (OSError, ValueError, AttributeError, KeyError, TypeError) as exc:
        raise Problem("invalid_profile", "profile", "configure_binding") from exc
