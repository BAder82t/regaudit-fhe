"""Bounded error text (dependency-free).

Error messages quote untrusted input so that a reader can see what was refused. Without a bound, a 4 MiB report could
put megabytes into a log, a terminal or a stored result.
"""

from __future__ import annotations

MAX_MESSAGE = 2000


def shorten(message: str) -> str:
    """``message``, cut to at most :data:`MAX_MESSAGE` characters with a note saying how much is missing."""
    if len(message) <= MAX_MESSAGE:
        return message
    kept = MAX_MESSAGE - 60  # room for the note, whatever the count
    return f"{message[:kept]}... ({len(message) - kept} more characters)"
