"""What the broker needs from a telemetry stream it can hand to the core.

Platform-neutral. The broker speaks to this interface and never to a
kernel: the Darwin stream is ``audit_provisioning.BsmAuditTelemetry``,
and a broker configured with no stream gets :class:`UnavailableTelemetry`,
which refuses with a reason rather than returning a descriptor that
reads nothing.
"""

from __future__ import annotations

from typing import Protocol

__all__ = ["TelemetrySource", "TelemetryUnavailable", "UnavailableTelemetry"]


class TelemetryUnavailable(Exception):
    """No descriptor can be handed out, and the message says why."""


class TelemetrySource(Protocol):
    stream_id: str

    def start(self) -> bool:
        """Make the stream available. False, with a reason in ``status``,
        when it cannot be; never raises for an unavailable stream."""

    def stop(self) -> tuple[str, ...]:
        """Undo whatever ``start`` changed. Returns what could not be undone."""

    def open_descriptor(self) -> tuple[int, dict]:
        """A fresh read-only descriptor and how it was configured. The
        caller owns the descriptor. Raises :class:`TelemetryUnavailable`."""

    def maintain(self) -> tuple[str, ...]:
        """Periodic upkeep. Returns notes worth logging."""

    def status(self) -> dict:
        """Bounded, and free of anything read from the stream itself."""

    def counters(self) -> dict:
        """The kernel's loss counters for the stream, for a holder that
        cannot read them itself: names to non-negative integers. Empty
        when the holder's own descriptor already answers the question.
        Raises :class:`TelemetryUnavailable` when they cannot be read --
        never returns zeros for "unknown"."""


class UnavailableTelemetry:
    """The stream a broker has when it was not configured with one."""

    stream_id = "none"

    def __init__(self, reason: str = "no telemetry stream is configured "
                                     "on this broker") -> None:
        self._reason = reason

    def start(self) -> bool:
        return False

    def stop(self) -> tuple[str, ...]:
        return ()

    def open_descriptor(self) -> tuple[int, dict]:
        raise TelemetryUnavailable(self._reason)

    def maintain(self) -> tuple[str, ...]:
        return ()

    def status(self) -> dict:
        return {"stream": self.stream_id, "available": False,
                "detail": self._reason}

    def counters(self) -> dict:
        raise TelemetryUnavailable(self._reason)
