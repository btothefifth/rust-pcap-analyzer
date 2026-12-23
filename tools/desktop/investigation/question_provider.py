"""Host-side bindings for offline investigation questions."""

import re
from collections.abc import Callable
from dataclasses import dataclass


class ProviderUnavailable(Exception):
    """An adapter can decline a call without exposing its error details."""


@dataclass(frozen=True)
class QuestionProvider:
    """A trusted host supplies both byte transformations before opening a workspace."""

    name: str
    plan: Callable[[bytes], bytes]
    complete: Callable[[bytes], bytes]

    def __post_init__(self):
        if (
            not isinstance(self.name, str)
            or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", self.name)
            or self.name in {"none", "builtin"}
        ):
            raise ValueError("invalid question provider name")
        if not callable(self.plan) or not callable(self.complete):
            raise TypeError("question providers require plan and complete callbacks")
