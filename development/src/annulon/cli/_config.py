"""Reading typed values out of a configuration file, strictly.

``bool("false")`` is ``True``. The entry points used to coerce: a
configuration saying ``"propose_containment": "false"`` -- a string, the
kind of thing a templating tool or a hurried edit produces -- switched
containment proposals **on** (KF-135). The same coercion read
``"require_privilege": "false"`` as "privilege required", which happened
to be the safe direction, and would have read ``int(True)`` as a
one-second containment.

Nothing here guesses. A value of the wrong type stops the process before
it starts, naming the key. A security agent that starts with a setting
it misread is worse than one that does not start.
"""

from __future__ import annotations

from typing import Mapping

__all__ = ["flag", "integer", "number"]


def _fail(key: str, expected: str, value: object) -> SystemExit:
    # The value itself is not echoed: a configuration file can hold
    # things that do not belong in a log.
    return SystemExit(
        f"configuration error: {key!r} must be {expected}, "
        f"but a {type(value).__name__} was given")


def flag(config: Mapping, key: str, default: bool) -> bool:
    """A JSON boolean, or the default when the key is absent.

    Present-but-null is refused: it is not the same as absent, and
    silently treating it as the default hides a mistake.
    """
    if key not in config:
        return default
    value = config[key]
    if type(value) is not bool:
        raise _fail(key, "true or false (a JSON boolean, unquoted)", value)
    return value


def integer(config: Mapping, key: str, default: int, *,
            minimum: int | None = None) -> int:
    """A JSON integer. Not a boolean, not a string, not a float."""
    if key not in config:
        return default
    value = config[key]
    if type(value) is not int:
        raise _fail(key, "a whole number (unquoted)", value)
    if minimum is not None and value < minimum:
        raise SystemExit(
            f"configuration error: {key!r} must be at least {minimum}")
    return value


def number(config: Mapping, key: str, default: float, *,
           minimum: float | None = None) -> float:
    """A JSON number. Not a boolean and not a string."""
    if key not in config:
        return default
    value = config[key]
    if type(value) not in (int, float) or value != value \
            or value in (float("inf"), float("-inf")):
        raise _fail(key, "a finite number (unquoted)", value)
    if minimum is not None and value < minimum:
        raise SystemExit(
            f"configuration error: {key!r} must be at least {minimum}")
    return float(value)
