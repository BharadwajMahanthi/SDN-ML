"""The macOS in-kernel tier as a :class:`~annulon.collectors.base.HostSensor`.

One pipe, two outputs. ``AUE_FORK``, ``AUE_EXECVE``, ``AUE_POSIX_SPAWN``,
``AUE_EXIT`` and the ``setuid`` family become process
:class:`~annulon.events.Event` values that feed the process table;
``AUE_CONNECT`` becomes a
:class:`~annulon.network.contract.NetworkObservation`. They are drained
together because they arrive together, and that is the whole point of
the tier: on Linux the ordering of "this process started" against "this
process connected" is an assumption across two sensors with independent
queues, and here it is a property of one kernel-ordered stream
(ADR-062).

**What this sensor will not claim.**

*Completeness.* The kernel drops records when a pipe's queue fills. The
drop counter is behind an ioctl whose request number is a hypothesis, so
when it cannot be read, loss is *unknown* and
``attests_completeness`` is False. Silence from a sensor that cannot
measure its own loss is not evidence that nothing happened (ADR-054,
KF-103).

*Instance-bound attribution.* ``AUT_SUBJECT32`` carries no process start
time or generation, so a reused pid cannot be distinguished from the
original. Attribution is therefore ``CORRELATED``, never
``INSTANCE_BOUND``. It is nonetheless qualitatively better than the
Linux tracefs tier on the point that mattered: the uid arrives *in the
same record as the destination*, so attributing a connection needs no
table join and no ``/proc`` read, and a process that connects and exits
within microseconds is still attributed.

*Transport.* ``AUT_SOCKINET32`` has no socket type field, so most connect
records cannot say whether the flow was TCP or UDP. That is reported as
unknown rather than defaulted to TCP: an egress rule written for TCP and
silently applied to a UDP flow is a wrong decision, not a cautious one.

*Ancestry.* The subject token has no parent pid. Not claimed.
"""

from __future__ import annotations

import os
import platform
import sys
from datetime import datetime, timezone
from typing import Iterator

from annulon.collectors.base import (
    HostSensor,
    SensorCapability,
    SensorHealth,
    SensorStats,
    SensorUnavailable,
)
from annulon.collectors.bsm.auditpipe import (
    AUDITPIPE_DEVICE, CLASS_NETWORK, CLASS_PROCESS, AuditPipe,
)
from annulon.collectors.bsm.records import (
    BSM_SOCK_DGRAM, BSM_SOCK_STREAM, AuditEvent, AuditRecord,
)
from annulon.events import (
    CollectionQuality, DataClassification, Event, QualityFlag,
)
from annulon.identity import EntityKind, EntityRef
from annulon.network.contract import (
    AddressFamily, AttributionConfidence, ConnectionOutcome, Direction,
    Endpoint, NetworkObservation, NetworkOperation, ProcessRef,
    SocketSemantic, Transport,
)

__all__ = ["BsmAuditSensor", "BsmBatch", "DESTINATION_SEMANTIC"]

#: BSM records the address the application passed to ``connect(2)``, so
#: this is a pre-NAT, syscall-level view. Declared rather than assumed so
#: it is never merged with a wire-level observation (ADR-053's reasoning,
#: applied to a different mechanism).
DESTINATION_SEMANTIC = "application_requested_pre_nat"

_PROCESS_EVENTS = {
    AuditEvent.FORK: "host.process.fork",
    AuditEvent.VFORK: "host.process.fork",
    AuditEvent.POSIX_SPAWN: "host.process.fork",
    AuditEvent.EXEC: "host.process.exec",
    AuditEvent.EXECVE: "host.process.exec",
    AuditEvent.EXIT: "host.process.exit",
    AuditEvent.SETUID: "host.process.credential_change",
    AuditEvent.SETEUID: "host.process.credential_change",
    AuditEvent.SETREUID: "host.process.credential_change",
}

#: The status in a connect record's return token, mapped to the
#: contract's outcomes. A *failed* connect is still evidence of intent
#: and is emitted, not filtered -- dropping it would be the §53 family.
#:
#: **These are BSM error numbers, not Darwin's.** The kernel converts
#: before it writes: REF-MAC run 6 connected to a closed port and the
#: record carried 146, not ECONNREFUSED's 61; every non-blocking connect
#: carried 150, not EINPROGRESS's 36. This table was keyed on Darwin's
#: numbers until then, so every outcome on the device read OTHER_ERROR
#: (KF-124). In BSM numbering 61 is ENODATA.
#:
#: An entry is here only if it was measured from the kernel (146, 150)
#: or if Apple's header and Apple's library agree on it. ENETUNREACH is
#: deliberately absent: the header says 128 and libbsm does not
#: recognise 128, so its number on the wire is unknown and it falls to
#: OTHER_ERROR until it is measured.
_OUTCOMES = {
    0: ConnectionOutcome.ESTABLISHED,
    150: ConnectionOutcome.PENDING,            # BSM EINPROGRESS, measured
    11: ConnectionOutcome.PENDING,             # BSM EAGAIN
    146: ConnectionOutcome.REFUSED,            # BSM ECONNREFUSED, measured
    145: ConnectionOutcome.TIMED_OUT,          # BSM ETIMEDOUT
    148: ConnectionOutcome.UNREACHABLE,        # BSM EHOSTUNREACH
    1: ConnectionOutcome.PERMISSION_DENIED,    # BSM EPERM
    13: ConnectionOutcome.PERMISSION_DENIED,   # BSM EACCES
}


class BsmBatch(object):
    """One drain's worth of both outputs, in arrival order.

    Kept as one object because splitting the drain into two calls would
    reintroduce the ordering question this tier exists to answer.
    """

    __slots__ = ("events", "observations", "records", "unmapped")

    def __init__(self) -> None:
        self.events: list[Event] = []
        self.observations: list[NetworkObservation] = []
        self.records = 0
        self.unmapped = 0

    def __repr__(self) -> str:
        return (f"BsmBatch(records={self.records}, "
                f"events={len(self.events)}, "
                f"observations={len(self.observations)}, "
                f"unmapped={self.unmapped})")


class BsmAuditSensor(object):
    """Reads BSM audit records and normalises them.

    Constructed either with a descriptor the broker opened, or with a
    device path for the privileged case (the lab harness, and the broker
    itself). It never attempts to raise its own privilege and never
    enables auditing: both are host provisioning actions outside this
    component's authority (ADR-062, decision 4).
    """

    name = "bsm_audit"
    version = "1"

    def __init__(self, *, fd: int | None = None,
                 device: str = AUDITPIPE_DEVICE,
                 host_id: str | None = None,
                 classes: int = CLASS_PROCESS | CLASS_NETWORK,
                 configure_pipe: bool = True) -> None:
        if fd is not None and (isinstance(fd, bool) or not isinstance(fd, int)):
            raise TypeError(f"fd must be an int, got {type(fd).__name__}")
        self._fd = fd
        self._device = device
        self._classes = classes
        self._configure_pipe = configure_pipe
        self.host_id = host_id or platform.node()
        self._pipe: AuditPipe | None = None
        self._stats = SensorStats()
        self._config_report: dict = {}
        self._detail = "not started"
        self._pending: BsmBatch | None = None
        self._kernel_unmeasurable = True
        self._last_kernel_stats: dict = {}

    # -- contract -----------------------------------------------------

    def capabilities(self) -> frozenset[SensorCapability]:
        """What this tier actually observes.

        ``PROCESS_ANCESTRY`` is absent: the subject token has no parent
        pid, and claiming ancestry we would have to reconstruct from
        ``/proc``-equivalents would reintroduce the race the tier
        removes.
        """
        return frozenset({
            SensorCapability.PROCESS_FORK,
            SensorCapability.PROCESS_EXEC,
            SensorCapability.PROCESS_EXIT,
            SensorCapability.PROCESS_ARGV,
            SensorCapability.CREDENTIAL_CHANGE,
            SensorCapability.NETWORK_CONNECT,
        })

    def requires_root(self) -> bool:
        """``/dev/auditpipe`` is ``crw------- root:wheel``.

        A declared upper bound, per the protocol. It is True because
        *opening* the device needs root on every supported Darwin
        release. It is not the whole answer: a descriptor passed in by
        the broker lets this sensor run unprivileged, which is the
        intended deployment, and ``preflight`` is what answers for the
        host actually running (KF-99).
        """
        return True

    def preflight(self) -> tuple[bool, str]:
        """Can this run here, now? Checked, never assumed."""
        if sys.platform != "darwin":
            return False, (
                f"BSM kernel audit is a Darwin interface; this host is "
                f"{sys.platform}. The in-kernel tier for this platform is "
                f"a different adapter (ADR-062).")

        if self._fd is not None:
            return True, f"using descriptor {self._fd} supplied by the caller"

        if not os.path.exists(self._device):
            return False, (
                f"{self._device} is absent; the audit subsystem is not "
                f"present on this host")
        if not os.access(self._device, os.R_OK):
            return False, (
                f"{self._device} is not readable as uid {os.geteuid()}. "
                f"The device is root-only by design; the broker is expected "
                f"to open it and pass the descriptor (ADR-062). This sensor "
                f"refuses rather than attempting to elevate.")
        return True, f"{self._device} is readable as uid {os.geteuid()}"

    def start(self) -> None:
        ok, detail = self.preflight()
        if not ok:
            self._detail = detail
            raise SensorUnavailable(detail)

        if self._fd is not None:
            self._pipe = AuditPipe.from_fd(self._fd)
        else:
            try:
                self._pipe = AuditPipe.open_device(self._device)
            except OSError as exc:
                self._detail = f"cannot open {self._device}: {exc}"
                raise SensorUnavailable(self._detail) from exc

        if self._configure_pipe:
            self._config_report = self._pipe.configure(self._classes)
            self._pipe.flush()

        # Whether loss is measurable is established at start and
        # re-checked on every health report. It is never assumed.
        stats = self._pipe.kernel_stats()
        self._kernel_unmeasurable = not stats.loss_is_measurable
        self._last_kernel_stats = stats.as_dict()

        mode = ("per-pipe preselection"
                if self._config_report.get("local_preselect")
                else "the host's global audit configuration")
        self._detail = (
            f"reading {'descriptor' if self._fd is not None else self._device}"
            f" under {mode}; "
            + ("kernel loss counters unavailable, so absence proves nothing"
               if self._kernel_unmeasurable
               else "kernel loss counters available"))

    def stop(self) -> None:
        if self._pipe is not None:
            self._pipe.close()
        self._pipe = None
        self._pending = None
        self._detail = "stopped"

    def health(self) -> SensorHealth:
        """Honest health, including the loss this sensor cannot see.

        ``attests_completeness`` is the field that decides whether a
        detector may treat silence as meaningful, so it has to be earned
        on three counts, and failing any one withholds it:

        1. the kernel's drop counters are readable -- a sensor reporting
           zero drops because it could not ask would make a degraded
           observation read as a security success;
        2. those counters report no loss;
        3. the stream has demonstrably carried at least one record.

        The third was missing until REF-MAC run 3, and its absence
        produced the worst artifact of the whole exercise: every counter
        readable, every counter zero, ``attests_completeness: true`` --
        on a pipe the kernel had never submitted a record to. A sensor
        wired perfectly to a dead stream reported itself complete
        (KF-119). The first two conditions guard against losing events.
        Only the third guards against never having been able to see any.
        """
        running = self._pipe is not None and not self._pipe.closed
        blind_spot = ""
        attests = True

        if not running:
            attests = False
            blind_spot = "sensor is not running"
        else:
            stats = self._pipe.kernel_stats()
            self._last_kernel_stats = stats.as_dict()
            if not stats.loss_is_measurable:
                attests = False
                blind_spot = (
                    "the kernel's drop and truncate counters are "
                    "unreadable on this pipe, so loss is unknown rather "
                    "than zero and absence of events is not evidence")
                self._kernel_unmeasurable = True
            else:
                self._kernel_unmeasurable = False
                self._stats.dropped = stats.known_loss
                if stats.known_loss:
                    attests = False
                    blind_spot = (
                        f"the kernel reported {stats.known_loss} dropped or "
                        f"truncated records")
                elif not stats.stream_is_live:
                    attests = False
                    blind_spot = (
                        "the kernel has never submitted a record to this "
                        "pipe, so this sensor has not demonstrated that it "
                        "would observe an event if one occurred; zero "
                        "drops on a stream that has carried nothing is not "
                        "evidence of completeness, and absence of events "
                        "is not evidence")

        if self._pipe is not None:
            self._stats.decode_errors = self._pipe.decode_errors
            # A record the parser refused is an event this sensor
            # received and could not report. Run 4 decoded one record in
            # four and still attested completeness with an empty blind
            # spot, because only the kernel's counters were consulted
            # and the kernel had, truthfully, dropped nothing (KF-122).
            if running and self._pipe.decode_errors:
                attests = False
                if not blind_spot:
                    blind_spot = (
                        f"{self._pipe.decode_errors} audit record(s) were "
                        f"received and could not be decoded, so events "
                        f"reached this sensor that it did not report")

        return SensorHealth(
            running=running,
            detail=self._detail,
            stats=self._stats,
            attests_completeness=attests,
            blind_spot=blind_spot,
        )

    def kernel_stats(self) -> dict:
        """The raw counters, for evidence artifacts."""
        return dict(self._last_kernel_stats)

    def configuration(self) -> dict:
        """What the pipe actually accepted, so a run on global
        preselection is visibly doing so."""
        return dict(self._config_report)

    # -- draining -----------------------------------------------------

    def drain_all(self, timeout: float = 0.0,
                  limit: int = 20000) -> BsmBatch:
        """Read both outputs from one pass over the stream."""
        batch = BsmBatch()
        if self._pipe is None or self._pipe.closed:
            return batch

        for record in self._pipe.drain(timeout=timeout, limit=limit):
            batch.records += 1
            self._stats.sequence += 1
            if record.event == AuditEvent.CONNECT:
                observation = self._observation(record)
                if observation is None:
                    batch.unmapped += 1
                else:
                    batch.observations.append(observation)
                    self._stats.emitted += 1
                continue

            event = self._event(record)
            if event is None:
                batch.unmapped += 1
            else:
                batch.events.append(event)
                self._stats.emitted += 1
        return batch

    def events(self, timeout: float = 1.0) -> Iterator[Event]:
        """Process-lifecycle events, as :class:`HostSensor` requires.

        Network observations from the same drain are buffered rather than
        discarded, and collected by :meth:`observations`. Discarding them
        would make this protocol's shape silently lose half the tier.
        """
        batch = self.drain_all(timeout=timeout)
        self._pending = batch
        for event in batch.events:
            yield event

    def observations(self) -> list[NetworkObservation]:
        """Network observations from the most recent drain.

        Draining again here would read new records and reorder them
        against the events already yielded, so this returns what the last
        pass produced and nothing more.
        """
        if self._pending is None:
            batch = self.drain_all()
            self._pending = batch
        pending = self._pending.observations
        self._pending.observations = []
        return pending

    # -- normalisation ------------------------------------------------

    def _observation(self, record: AuditRecord) -> NetworkObservation | None:
        endpoint = record.socket_endpoint
        if endpoint is None or record.subject is None:
            # A connect record with no destination, or none with an
            # identity, is not something to guess at. Counted as
            # unmapped so the gap is visible.
            return None
        if endpoint.is_unix_domain:
            # Unix-domain connects are real but they are not egress, and
            # feeding them to a network-destination policy would produce
            # findings about a socket path.
            return None

        subject = record.subject
        status = record.return_status
        outcome = _OUTCOMES.get(
            status if status is not None else -1,
            ConnectionOutcome.ESTABLISHED if status == 0
            else ConnectionOutcome.OTHER_ERROR)

        family = self._family(endpoint.address_version)
        if family is None:
            # An address we cannot classify as v4 or v6 is not something
            # to label arbitrarily; counted as unmapped instead.
            return None

        return NetworkObservation(
            observation_id=f"bsm-{self._stats.sequence:016d}",
            operation=NetworkOperation.CONNECT_RESULT,
            transport=self._transport(endpoint.socket_type),
            direction=Direction.OUTBOUND,
            process=ProcessRef(
                pid=subject.pid,
                # No start time or generation in the subject token, so a
                # reused pid is indistinguishable. CORRELATED is the
                # honest ceiling; see the module docstring.
                confidence=AttributionConfidence.CORRELATED,
                entity=EntityRef(
                    EntityKind.PROCESS_INSTANCE,
                    f"host={self.host_id}", str(subject.pid)),
            ),
            local=(Endpoint(address=endpoint.local_address,
                            port=endpoint.local_port,
                            family=family)
                   if endpoint.local_address else None),
            remote=Endpoint(address=endpoint.address, port=endpoint.port,
                            family=family),
            observed_at=self._timestamp(record),
            sensor_id=self.name,
            outcome=outcome,
            errno=status if status else None,
            socket_semantic=SocketSemantic.CONNECT_INITIATOR,
            destination_semantic=DESTINATION_SEMANTIC,
        )

    @staticmethod
    def _family(version: int) -> AddressFamily | None:
        """Address family from the address *form*, not from the record's
        numeric family field.

        That field is not dependable: libbsm writes Darwin's
        ``AF_INET6`` (30) where a BSM constant would be 26, and the
        kernel writes these records with a different implementation
        again. An address length cannot disagree with itself (KF-107's
        reasoning).
        """
        if version == 4:
            return AddressFamily.IPV4
        if version == 6:
            return AddressFamily.IPV6
        return None

    @staticmethod
    def _transport(socket_type: int | None) -> Transport:
        """Transport from the record, or ``OTHER`` when it did not say.

        Deliberately not defaulting to TCP. Most ``AUE_CONNECT`` records
        carry ``AUT_SOCKINET32``, which has no type field, so defaulting
        would mean most flows were labelled TCP on no evidence -- and a
        UDP flow silently judged by a TCP rule.
        """
        if socket_type == BSM_SOCK_STREAM:
            return Transport.TCP
        if socket_type == BSM_SOCK_DGRAM:
            return Transport.UDP
        return Transport.OTHER

    def _event(self, record: AuditRecord) -> Event | None:
        try:
            kind = AuditEvent(record.event)
        except ValueError:
            return None
        event_type = _PROCESS_EVENTS.get(kind)
        if event_type is None or record.subject is None:
            return None

        subject = record.subject
        attributes: dict = {
            "pid": subject.pid,
            "uid": subject.effective_uid,
            "audit_uid": subject.audit_uid,
            "real_uid": subject.real_uid,
            "gid": subject.effective_gid,
            "session_id": subject.session_id,
            "audit_event": kind.name,
            # Recorded because the kernel's "unset" audit id is -1 as
            # unsigned, and normalising that to 0 would read as root.
            "audit_uid_unset": subject.unset_audit_uid,
        }
        if record.path:
            attributes["executable"] = record.path
        if record.exec_args:
            attributes["argv"] = list(record.exec_args)
        if record.signing_id:
            # A claim the record carries, not a verification performed.
            attributes["signing_id_claimed"] = record.signing_id
        if record.exit_status is not None:
            attributes["exit_status"] = record.exit_status
        if not record.succeeded:
            attributes["syscall_failed"] = True
            attributes["errno"] = record.return_status

        now = self._timestamp(record)
        return Event(
            event_id=f"bsm-{self._stats.sequence:016d}",
            event_type=event_type,
            sensor=self.name,
            sensor_version=self.version,
            sequence=self._stats.sequence,
            observed_time=now,
            received_time=datetime.now(timezone.utc),
            entity_refs=(
                EntityRef(EntityKind.PROCESS_INSTANCE,
                          f"host={self.host_id}", str(subject.pid)),
                EntityRef(EntityKind.HOST, "", self.host_id),
            ),
            attributes=attributes,
            data_classification=DataClassification.INTERNAL,
            quality=CollectionQuality(
                flags=self._quality_flags(),
                dropped_events=self._stats.dropped),
        )

    def _quality_flags(self) -> tuple[QualityFlag, ...]:
        flags: list[QualityFlag] = []
        if self._stats.dropped:
            flags.append(QualityFlag.EVENTS_DROPPED)
        if self._kernel_unmeasurable:
            # The sensor cannot attest completeness, and that travels
            # with every event rather than living only in health().
            flags.append(QualityFlag.PARTIAL_FIELDS)
        return tuple(flags) if flags else (QualityFlag.OK,)

    @staticmethod
    def _timestamp(record: AuditRecord) -> datetime:
        """The kernel's own time for the record.

        Falls back to wall clock only if the record carried no usable
        time, which would itself be a malformed record.
        """
        try:
            return datetime.fromtimestamp(record.seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return datetime.now(timezone.utc)


_: HostSensor = BsmAuditSensor()  # structural conformance, checked at import
