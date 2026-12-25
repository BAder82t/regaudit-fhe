"""Shared strict RFC 3339 timestamp parsing (dependency-free)."""

from __future__ import annotations

import re
from datetime import datetime

# Date, "T" (or "t"), time with optional fraction of at most 6 digits, and a
# "Z"/"z" or +hh:mm / -hh:mm offset. Basic format, space separators, offsets
# with seconds and sub-microsecond fractions are not accepted. The hour is 00 to 23: from
# Python 3.14, fromisoformat reads "24:00:00" as midnight of the next day, and a report
# must not get another verdict on another Python version. The offset is at most 23:59, with
# minutes 00 to 59: fromisoformat reads "+00:99" as one hour and 39 minutes.
_RFC3339 = re.compile(  # fullmatch: "$" with match would accept a final "\n"
    r"(\d{4})-(\d{2})-(\d{2})[Tt]([01]\d|2[0-3]):(\d{2}):(\d{2})(\.\d{1,6})?"
    r"([Zz]|[+-]([01]\d|2[0-3]):[0-5]\d)"
)


_FRACTION = re.compile(r"\.(\d{1,6})")


def parse_rfc3339(value: str) -> datetime:
    """Parse a strict RFC 3339 timestamp; it must carry a UTC offset."""
    if not isinstance(value, str):  # not quoted: it can be nested too deeply to print
        raise ValueError("not an RFC 3339 timestamp: not text")
    if not _RFC3339.fullmatch(value):
        raise ValueError(f"not an RFC 3339 timestamp: {value!r}")
    text = value[:-1] + "+00:00" if value[-1] in "Zz" else value
    text = text.replace("t", "T", 1)
    # Python 3.10's fromisoformat accepts only 3 or 6 fractional digits, so always
    # hand it exactly 6 (the regex above already limits the input to 1..6).
    text = _FRACTION.sub(lambda m: "." + m.group(1).ljust(6, "0"), text, count=1)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"not an RFC 3339 timestamp: {value!r}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"timestamp {value!r} has no UTC offset")
    return parsed
