"""The in-kernel flow tier: one capability, one contract, many adapters.

``NETWORK_TELEMETRY_INKERNEL`` (ADR-062) is a *requirement*, not a
mechanism: capture the identity of the process making an outbound
connection, in the kernel, at the moment of the connection, without
reading mutable userland state afterwards. eBPF is how Linux would do
it; it is not what the requirement says.

This module holds the parts of that statement which must not be
duplicated per platform:

* :data:`REQUIREMENT` -- the capability in one sentence, so an adapter
  author can tell whether they have met it.
* :class:`AdapterStatus` and :data:`ADAPTERS` -- which platforms have an
  adapter and what its assurance actually is. A platform with no adapter
  is listed as ``NOT_IMPLEMENTED`` and a platform with an untested one as
  ``NOT_RUN``. Both are listed rather than omitted, because an absent
  row reads as "no gap" and AGENTS.md forbids rendering ``NOT_RUN`` as
  ``PASS``.

The shared contract suite lives in
``development/tests/collectors/test_inkernel_contract.py``. An adapter is not finished when its own
tests pass; it is finished when it passes the same suite as every other
adapter, which is the rule that keeps a second platform from quietly
redefining what the tier means.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field

__all__ = ["REQUIREMENT", "Assurance", "AdapterStatus", "ADAPTERS",
           "adapter_for", "unimplemented_platforms"]

REQUIREMENT = (
    "Bind the identity of the process performing an outbound connection "
    "to that connection's destination, using a record the kernel emitted "
    "at the moment of the connection, without a subsequent read of "
    "mutable userland state."
)


class Assurance(enum.Enum):
    """The repository's status vocabulary (AGENTS.md §4), narrowed to the
    states an adapter can be in."""

    VERIFIED = "VERIFIED"
    SUPPORTED = "SUPPORTED"
    SUPPORTED_BY_STATIC_ANALYSIS = "SUPPORTED_BY_STATIC_ANALYSIS"
    NOT_RUN = "NOT_RUN"
    NOT_IMPLEMENTED = "NOT_IMPLEMENTED"


@dataclass(frozen=True)
class AdapterStatus(object):
    """One platform's in-kernel adapter, and what is actually known
    about it.

    ``assurance`` is about *this adapter on its own platform*. It is
    never inherited: ADR-055 forbids promoting a result between
    reference profiles, and the same reasoning applies with more force
    between operating systems.
    """

    platform: str
    mechanism: str
    module: str = ""
    assurance: Assurance = Assurance.NOT_IMPLEMENTED
    #: Why this mechanism and not another, in one line. Present so that a
    #: future reader does not re-litigate a decision with an ADR behind
    #: it.
    rationale: str = ""
    #: Things this adapter cannot do, stated by the adapter's author
    #: rather than discovered by its users.
    limitations: tuple[str, ...] = field(default_factory=tuple)

    @property
    def implemented(self) -> bool:
        return self.assurance is not Assurance.NOT_IMPLEMENTED

    @property
    def claims_evidence(self) -> bool:
        """Whether this adapter may be cited as supporting the
        capability."""
        return self.assurance in (Assurance.VERIFIED, Assurance.SUPPORTED)


ADAPTERS: dict[str, AdapterStatus] = {
    "darwin": AdapterStatus(
        platform="darwin",
        mechanism="BSM kernel audit via /dev/auditpipe",
        module="annulon.collectors.bsm.sensor:BsmAuditSensor",
        assurance=Assurance.VERIFIED,
        rationale=(
            "The only mechanism that supplies the requirement without an "
            "Apple-granted entitlement. EndpointSecurity has no TCP "
            "connect event and needs one; NetworkExtension needs one and "
            "sits in the enforcement path; DTrace is silently partial "
            "under SIP (ADR-062)."),
        limitations=(
            "AUT_SUBJECT32 carries no process start time, so a reused pid "
            "cannot be distinguished: attribution is CORRELATED, never "
            "INSTANCE_BOUND",
            "most AUE_CONNECT records carry AUT_SOCKINET32, which has no "
            "socket type, so transport is unknown rather than TCP",
            "reading the device requires root; the broker opens it and "
            "passes a read-only descriptor",
            "the kernel drop counter is behind an ioctl absent from the "
            "public SDK, and where it cannot be read, loss is unknown and "
            "absence proves nothing",
            "enabling kernel auditing is a global, reversible host "
            "provisioning step performed outside the core",
            "Apple has signalled the audit subsystem is deprecated; there "
            "is no com.apple.auditd launchd job on Darwin 27",
            "a non-blocking connect is reported as pending: the record "
            "is the syscall's return, not the connection's eventual fate",
            "connect records carry no socket type, so transport is "
            "reported as unknown rather than assumed to be TCP",
            "the wire number for ENETUNREACH is unmeasured and maps to "
            "a generic error (KF-124)",
        ),
    ),
    "linux": AdapterStatus(
        platform="linux",
        mechanism="eBPF, or a kprobe/tracepoint equivalent",
        assurance=Assurance.NOT_IMPLEMENTED,
        rationale=(
            "The existing Linux tier is tracefs-based and loses "
            "attribution when a process exits before /proc can be read: "
            "V2-REL-01 measured 37 of 54 starts unenrichable. Closing "
            "that needs in-kernel capture at the connect."),
        limitations=(
            "not implemented; the tracefs tier remains the Linux "
            "mechanism and its attribution race is unclosed",
        ),
    ),
    "win32": AdapterStatus(
        platform="win32",
        mechanism="ETW kernel network provider with process correlation",
        assurance=Assurance.NOT_IMPLEMENTED,
        rationale=(
            "Named so the tier's shape is platform-neutral by "
            "construction rather than by later retrofit. No Windows work "
            "has been done and none is claimed."),
        limitations=("not implemented; no Windows platform work exists",),
    ),
}


def adapter_for(platform: str) -> AdapterStatus | None:
    """The adapter for a platform, or ``None`` if there is no row.

    Returning ``None`` rather than a permissive default is deliberate: a
    caller that cannot find an adapter must refuse to claim the tier, not
    fall back to something weaker while keeping the name.
    """
    return ADAPTERS.get(platform)


def unimplemented_platforms() -> tuple[str, ...]:
    """Platforms named in the registry with no adapter.

    Exists so the gap can be reported rather than inferred from an
    absence.
    """
    return tuple(sorted(name for name, status in ADAPTERS.items()
                        if not status.implemented))
