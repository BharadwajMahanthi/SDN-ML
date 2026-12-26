"""Kernel audit provisioning: what it leaves behind when it goes wrong.

Written from ADR-065, not from the implementation. The question asked
throughout is not "does provisioning work" but "in what state can it
leave the host", and the answer the ADR commits to is: provisioned, or
exactly as found, or -- only if the kernel itself refuses the undo --
with a restore record still on disk and the failure named.

The kernel here is a model (``audit_kernel_model``). That makes every
result in this file offline assurance about the *decisions*. Whether a
Darwin kernel behaves as modelled is the device verifier's question.
The two tests at the end do use the real kernel, as the unprivileged
user this suite runs as, where the true answer is a refusal.
"""

from __future__ import annotations

import copy
import errno
import json
import os
import random
import stat
import sys
from pathlib import Path

import pytest

from annulon.collectors.bsm.records import AuditEvent
from annulon.response import audit_provisioning as ap
from annulon.response.audit_provisioning import (
    AuditProvisioner, BsmAuditTelemetry, ProvisioningFailed,
    ProvisioningRefused,
)
from annulon.response.telemetry import TelemetryUnavailable

from .audit_kernel_model import Killed, ModelAuditKernel, SETTERS

PC, NT = 0x80, 0x100
CLASSES = PC | NT
EVENTS = tuple(int(e) for e in AuditEvent)
ME = os.getpid()

CLASS_FILE = """#
0x00000000:no:invalid class
0x00000001:fr:file read
0x00000080:pc:process
0x00000100:nt:network
0x00000200:ip:ipc
"""
#: number:name:description:classes -- the format of /etc/security/audit_event.
_EVENT_CLASSES = {1: "pc", 2: "pc", 7: "pc,ex", 23: "pc,ex", 25: "pc",
                  32: "nt", 40: "pc", 183: "nt", 200: "pc", 215: "pc",
                  43190: "pc"}
EVENT_FILE = "# comment\n" + "".join(
    f"{number}:AUE_{number}:event {number}:{names}\n"
    for number, names in _EVENT_CLASSES.items()) + "0:AUE_NULL:indir:no\n"


def expected_class(event: int) -> int:
    """Independent of the product: read straight from the table above."""
    return NT if _EVENT_CLASSES[event].startswith("nt") else PC


@pytest.fixture
def definitions(tmp_path: Path):
    (tmp_path / "audit_class").write_text(CLASS_FILE)
    (tmp_path / "audit_event").write_text(EVENT_FILE)
    return tmp_path


def make(kernel, tmp_path: Path, **overrides) -> AuditProvisioner:
    arguments = dict(state_dir=tmp_path / "audit",
                     event_file=tmp_path / "audit_event",
                     class_file=tmp_path / "audit_class", own_pid=ME)
    arguments.update(overrides)
    return AuditProvisioner(kernel, **arguments)


def random_kernel(rng: random.Random) -> ModelAuditKernel:
    """A host as it might be found: arbitrary policy bits (never AHLT,
    which is refused and tested on its own), arbitrary masks, a partly
    loaded class table, and processes carrying assorted masks."""
    bits = [0, 0x1, 0x4, 0x8, 0x10, 0x200, 0x400]
    policy = 0
    for bit in rng.sample(bits, rng.randrange(0, 4)):
        policy |= bit
    policy &= ~ap.AUDIT_AHLT
    mask = lambda: rng.choice([0, 0, PC, NT, CLASSES, 0x1, 0x201, 0xFFFFFFFF])
    classes = {event: rng.choice([0, 0, expected_class(event), 0x1, 0x200])
               for event in rng.sample(EVENTS, rng.randrange(0, len(EVENTS)))}
    processes = {ME: (mask(), mask())}
    for pid in rng.sample(range(2, 5000), rng.randrange(0, 12)):
        if pid != ME:
            processes[pid] = (mask(), mask())
    return ModelAuditKernel(policy=policy, kernel_mask=(mask(), mask()),
                            classes=classes, processes=processes)


def leftovers(tmp_path: Path) -> list[str]:
    directory = tmp_path / "audit"
    return sorted(os.listdir(directory)) if directory.exists() else []


# ---------------------------------------------------------------------------


class TestWhatProvisioningLeaves:
    def test_the_host_ends_as_the_adr_describes(self, definitions):
        rng = random.Random(6501)
        for _ in range(100):
            kernel = random_kernel(rng)
            before = copy.deepcopy(kernel.state())
            provisioner = make(kernel, definitions)
            provisioner.provision()

            assert kernel.auditing
            assert kernel.policy == before["policy"] | 0x1 | 0x4
            assert kernel.kernel_mask == (before["kernel_mask"][0] | CLASSES,
                                          before["kernel_mask"][1] | CLASSES)
            for event in EVENTS:
                assert kernel.classes[event] == (
                    before["classes"].get(event, 0) | expected_class(event))
            for pid, (success, failure) in before["processes"].items():
                assert kernel.processes[pid] == (success | CLASSES,
                                                 failure | CLASSES)
            assert provisioner.verify() == []
            provisioner.restore()

    def test_nothing_is_removed_from_what_the_host_already_had(self, definitions):
        kernel = ModelAuditKernel(policy=0x408, kernel_mask=(0x1, 0x200),
                                  classes={23: 0x200},
                                  processes={ME: (0x1, 0)})
        make(kernel, definitions).provision()
        assert kernel.policy & 0x408 == 0x408
        assert kernel.kernel_mask[0] & 0x1 and kernel.kernel_mask[1] & 0x200
        assert kernel.classes[23] & 0x200
        assert kernel.processes[ME][0] & 0x1

    def test_the_trail_is_private_and_inside_the_state_directory(self, definitions):
        kernel = ModelAuditKernel()
        make(kernel, definitions).provision()
        trail = Path(kernel.trail)
        assert trail.parent == definitions / "audit"
        info = os.lstat(trail)
        assert stat.S_ISREG(info.st_mode)
        assert stat.S_IMODE(info.st_mode) == 0o600
        assert stat.S_IMODE(os.lstat(trail.parent).st_mode) == 0o700

    def test_the_trail_exists_before_the_kernel_is_given_it(self, definitions):
        """KF-115. The model refuses ENOENT exactly as the kernel did,
        so reaching 'auditing' at all is the assertion."""
        kernel = ModelAuditKernel()
        make(kernel, definitions).provision()
        assert kernel.auditing

    def test_the_restore_record_is_on_disk_before_the_first_write(self, definitions):
        kernel = ModelAuditKernel()
        seen: list[bool] = []
        original = kernel.auditon

        def watching(command, payload):
            if command in SETTERS:
                seen.append((definitions / "audit" / ap.STATE_FILE).exists())
            return original(command, payload)

        kernel.auditon = watching
        make(kernel, definitions).provision()
        assert seen and all(seen)

    def test_the_order_is_the_measured_one(self, definitions):
        kernel = ModelAuditKernel()
        make(kernel, definitions).provision()
        order = [call[0] for call in kernel.writes()]
        first = lambda command: order.index(command)
        assert (first(ap.A_SETPOLICY) < first(ap.A_SETKMASK)
                < first(ap.A_SETCLASS) < first(ap.A_SETPMASK)
                < first(ap.A_SETCOND) < first("auditctl"))

    def test_provisioning_twice_is_refused(self, definitions):
        kernel = ModelAuditKernel()
        provisioner = make(kernel, definitions)
        provisioner.provision()
        writes = len(kernel.writes())
        with pytest.raises(ProvisioningRefused):
            provisioner.provision()
        assert len(kernel.writes()) == writes


class TestRestoreIsIdentity:
    def test_over_generated_hosts(self, definitions):
        rng = random.Random(6502)
        for _ in range(200):
            kernel = random_kernel(rng)
            before = copy.deepcopy(kernel.state())
            provisioner = make(kernel, definitions)
            provisioner.provision()
            assert provisioner.restore() == ()
            assert kernel.state() == before
            assert leftovers(definitions) == []
            assert not provisioner.active

    def test_restore_without_provisioning_touches_nothing(self, definitions):
        kernel = ModelAuditKernel()
        assert make(kernel, definitions).restore() == ()
        assert kernel.calls == []

    def test_a_process_born_while_provisioned_is_put_back_too(self, definitions):
        kernel = ModelAuditKernel(processes={ME: (0, 0), 50: (0, 0)})
        provisioner = make(kernel, definitions)
        provisioner.provision()
        kernel.spawn(51, parent=50)          # inherits the selected mask
        kernel.spawn(52, mask=(0x1, 0x1))    # a new session, unselected
        provisioner.sweep()
        provisioner.restore()
        assert kernel.processes[51] == (0, 0)
        assert kernel.processes[52] == (0x1, 0x1)

    def test_bits_a_process_already_carried_survive_restore(self, definitions):
        kernel = ModelAuditKernel(processes={
            ME: (0, 0), 60: (PC, 0), 61: (CLASSES, CLASSES), 62: (0, NT)})
        provisioner = make(kernel, definitions)
        provisioner.provision()
        provisioner.restore()
        assert kernel.processes == {ME: (0, 0), 60: (PC, 0),
                                    61: (CLASSES, CLASSES), 62: (0, NT)}


class TestRefusalsChangeNothing:
    """Each of these must leave no write in the kernel's call log and no
    file behind. 'Refused' and 'tried and gave up' are different."""

    def assert_untouched(self, kernel, tmp_path, match):
        before = copy.deepcopy(kernel.state())
        with pytest.raises(ProvisioningRefused, match=match):
            make(kernel, tmp_path).provision()
        assert kernel.writes() == []
        assert kernel.state() == before
        assert leftovers(tmp_path) == []

    def test_auditing_already_active(self, definitions):
        kernel = ModelAuditKernel()
        foreign = definitions / "someone-elses.trail"
        foreign.write_bytes(b"")
        kernel.suspended, kernel.trail = False, str(foreign)
        self.assert_untouched(kernel, definitions, "already active")
        assert kernel.trail == str(foreign)

    def test_the_host_halts_on_audit_failure(self, definitions):
        self.assert_untouched(ModelAuditKernel(policy=ap.AUDIT_AHLT | 0x1),
                              definitions, "AUDIT_AHLT")

    @pytest.mark.parametrize("command", [ap.A_GETCOND, ap.A_GETPOLICY,
                                         ap.A_GETKMASK, ap.A_GETCLASS])
    def test_any_value_that_cannot_be_read(self, definitions, command):
        kernel = ModelAuditKernel()
        kernel.refuse_commands = {command}
        self.assert_untouched(kernel, definitions, "cannot be read")

    def test_an_event_the_host_does_not_list(self, definitions):
        (definitions / "audit_event").write_text(
            EVENT_FILE.replace("43190:", "43191:"))
        self.assert_untouched(ModelAuditKernel(), definitions, "43190")

    def test_an_event_listed_only_in_a_class_we_do_not_select(self, definitions):
        (definitions / "audit_event").write_text(
            EVENT_FILE.replace("32:AUE_32:event 32:nt", "32:AUE_32:event 32:ip"))
        self.assert_untouched(ModelAuditKernel(), definitions, "event 32")

    @pytest.mark.parametrize("missing", ["audit_event", "audit_class"])
    def test_definitions_that_cannot_be_read(self, definitions, missing):
        (definitions / missing).unlink()
        self.assert_untouched(ModelAuditKernel(), definitions, "definitions")

    def test_a_symlink_where_the_directory_should_be(self, definitions):
        elsewhere = definitions / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        (definitions / "audit").symlink_to(elsewhere)
        kernel = ModelAuditKernel()
        with pytest.raises(ProvisioningRefused, match="is not a directory"):
            make(kernel, definitions).provision()
        assert kernel.writes() == [] and os.listdir(elsewhere) == []

    def test_a_file_where_the_directory_should_be(self, definitions):
        (definitions / "audit").write_text("")
        os.chmod(definitions / "audit", 0o600)
        kernel = ModelAuditKernel()
        with pytest.raises(ProvisioningRefused, match="is not a directory"):
            make(kernel, definitions).provision()
        assert kernel.writes() == []

    def test_a_directory_owned_by_someone_else(self, definitions, monkeypatch):
        (definitions / "audit").mkdir(mode=0o700)
        real = os.geteuid()
        monkeypatch.setattr(os, "geteuid", lambda: real + 1)
        kernel = ModelAuditKernel()
        with pytest.raises(ProvisioningRefused, match="is owned by uid"):
            make(kernel, definitions).provision()
        assert kernel.writes() == []

    def test_a_policy_that_reads_back_negative(self, definitions):
        """No AUDIT_AHLT bit, so only the sign check stands in its way."""
        kernel = ModelAuditKernel(policy=-2147483648)
        with pytest.raises(ProvisioningRefused, match="negative"):
            make(kernel, definitions).provision()
        assert kernel.writes() == [] and leftovers(definitions) == []

    @pytest.mark.parametrize("mode", [0o750, 0o705, 0o777, 0o701])
    def test_a_directory_others_can_reach(self, definitions, mode):
        (definitions / "audit").mkdir()
        os.chmod(definitions / "audit", mode)
        kernel = ModelAuditKernel()
        with pytest.raises(ProvisioningRefused, match="group or others"):
            make(kernel, definitions).provision()
        assert kernel.writes() == []

    def test_a_relative_state_directory_is_not_accepted(self, definitions):
        with pytest.raises(ValueError):
            AuditProvisioner(ModelAuditKernel(), state_dir=Path("audit"))


class TestAFailedStepIsUndone:
    def total_calls(self, tmp_path) -> int:
        kernel = ModelAuditKernel(processes={ME: (0, 0), 70: (0, 0)})
        make(kernel, tmp_path / "count").provision()
        return len(kernel.calls)

    def test_a_refusal_at_any_single_call(self, definitions):
        """Every kernel call provisioning makes is refused in turn. The
        host must come back exactly, whichever one it was."""
        (definitions / "count").mkdir()
        for name in ("audit_event", "audit_class"):
            (definitions / "count" / name).write_text(
                (definitions / name).read_text())
        total = self.total_calls(definitions)
        assert total > 30, "the sweep below would prove nothing"
        outcomes = set()
        for index in range(total):
            kernel = ModelAuditKernel(policy=0x8, kernel_mask=(0x1, 0),
                                      classes={23: 0x200},
                                      processes={ME: (0, 0), 70: (0x1, 0)})
            before = copy.deepcopy(kernel.state())
            kernel.refuse_at = {index}
            provisioner = make(kernel, definitions)
            try:
                provisioner.provision()
            except ProvisioningRefused:
                outcomes.add("refused")
                assert kernel.writes() == []
            except ProvisioningFailed as failure:
                outcomes.add("failed")
                assert failure.restore_failures == (), (index, failure)
            else:
                # A refused read of one process's mask is survivable:
                # that process is counted as refused, not fatal.
                outcomes.add("survived")
                assert provisioner.verify() == []
                provisioner.restore()
            assert kernel.state() == before, f"call {index}"
            assert not kernel.auditing, f"call {index}"
            assert leftovers(definitions) == [], f"call {index}"
        assert {"refused", "failed"} <= outcomes

    def test_a_kernel_that_stops_cooperating_part_way(self, definitions):
        """From some call onward everything is refused, so the undo is
        refused too. That cannot be fixed; it must be *reported*, the
        restore record must survive, and the next broker must finish
        the job."""
        (definitions / "count").mkdir()
        for name in ("audit_event", "audit_class"):
            (definitions / "count" / name).write_text(
                (definitions / name).read_text())
        total = self.total_calls(definitions)
        reported = 0
        for index in range(total):
            kernel = ModelAuditKernel(policy=0x8, processes={ME: (0, 0),
                                                             70: (0, 0)})
            before = copy.deepcopy(kernel.state())
            kernel.refuse_from = index
            try:
                make(kernel, definitions).provision()
            except ProvisioningRefused:
                assert kernel.state() == before
            except ProvisioningFailed as failure:
                if kernel.state() != before:
                    assert failure.restore_failures, f"call {index}"
                    assert ap.STATE_FILE in leftovers(definitions)
                    reported += 1
            else:
                pytest.fail("provisioned against a kernel refusing everything")
            kernel.heal()
            successor = make(kernel, definitions)
            successor.provision()
            assert successor.restore() == ()
            assert kernel.state() == before, f"call {index}"
            assert leftovers(definitions) == []
        assert reported > 5

    def test_this_process_cannot_be_selected(self, definitions):
        kernel = ModelAuditKernel(processes={ME: (0, 0), 71: (0, 0)})
        kernel.protected = {ME}
        before = copy.deepcopy(kernel.state())
        with pytest.raises(ProvisioningFailed, match="own audit mask"):
            make(kernel, definitions).provision()
        assert kernel.state() == before and not kernel.auditing

    def test_the_kernel_will_not_take_the_trail(self, definitions):
        kernel = ModelAuditKernel()
        kernel.refuse_auditctl = True
        before = copy.deepcopy(kernel.state())
        with pytest.raises(ProvisioningFailed,
                           match="attaching the trail: EPERM"):
            make(kernel, definitions).provision()
        assert kernel.state() == before
        assert leftovers(definitions) == []

    @pytest.mark.parametrize("command, what", [
        (ap.A_SETPOLICY, "audit policy"), (ap.A_SETKMASK, "kernel mask"),
        (ap.A_SETCLASS, "class of event"), (ap.A_SETCOND, "audit condition"),
    ])
    def test_the_failure_names_the_step_and_the_kernels_reason(
            self, definitions, command, what):
        """The message is what an operator has to go on. A refused set
        must be reported as that set being refused, not as whatever
        later check happened to notice."""
        kernel = ModelAuditKernel()
        original = kernel.auditon
        provisioning = [True]

        def refusing(cmd, payload):
            if cmd == command and provisioning[0]:
                kernel.calls.append((cmd, bytes(payload)))
                provisioning[0] = command != ap.A_SETCOND
                return errno.EPERM, bytes(payload)
            return original(cmd, payload)

        kernel.auditon = refusing
        with pytest.raises(ProvisioningFailed) as info:
            make(kernel, definitions).provision()
        assert f"setting {what}" in str(info.value)
        assert "EPERM" in str(info.value)

    def test_a_set_that_reports_success_and_changes_nothing(self, definitions):
        """KF-113's family: the call returns 0 and the value is not
        there. Believing the return code would leave a host half
        configured and reported healthy."""
        for command in (ap.A_SETPOLICY, ap.A_SETKMASK, ap.A_SETCLASS):
            kernel = ModelAuditKernel()
            before = copy.deepcopy(kernel.state())
            original = kernel.auditon

            def lying(cmd, payload, _c=command, _o=original, _k=kernel):
                if cmd == _c and not getattr(_k, "honest", False):
                    _k.calls.append((cmd, bytes(payload)))
                    return 0, bytes(payload)
                return _o(cmd, payload)

            kernel.auditon = lying
            with pytest.raises(ProvisioningFailed, match="read back"):
                make(kernel, definitions).provision()
            assert not kernel.auditing
            kernel.honest = True
            successor = make(kernel, definitions)
            successor.provision()
            successor.restore()
            assert kernel.state() == before
            assert leftovers(definitions) == []


class TestAnUndoThatCannotBeCompleted:
    """Each part of the undo, refused on its own. The requirement is the
    same for all of them: say which part, keep the restore record, and
    still attempt every other part."""

    def provisioned(self, tmp_path, **kw):
        kernel = ModelAuditKernel(policy=0x8, kernel_mask=(0x1, 0),
                                  classes={23: 0x200},
                                  processes={ME: (0, 0), 75: (0, 0)}, **kw)
        before = copy.deepcopy(kernel.state())
        provisioner = make(kernel, tmp_path)
        provisioner.provision()
        return kernel, provisioner, before

    def finish(self, kernel, tmp_path, before):
        assert ap.STATE_FILE in leftovers(tmp_path), "the record was dropped"
        kernel.heal()
        successor = make(kernel, tmp_path)
        successor.provision()
        assert successor.restore() == ()
        assert kernel.state() == before
        assert leftovers(tmp_path) == []

    @pytest.mark.parametrize("command, named, also_restored", [
        (ap.A_SETPOLICY, "audit policy: EPERM", "kernel_mask"),
        (ap.A_SETKMASK, "kernel mask: EPERM", "policy"),
        (ap.A_SETCLASS, "class of event", "policy"),
        (ap.A_SETCOND, "suspending auditing: EPERM", "policy"),
    ])
    def test_the_kernel_refuses_one_part(self, definitions, command, named,
                                         also_restored):
        kernel, provisioner, before = self.provisioned(definitions)
        kernel.refuse_commands = {command}
        failures = provisioner.restore()
        assert any(named in failure for failure in failures), failures
        assert kernel.state()[also_restored] == before[also_restored], (
            "one refusal stopped the rest of the undo")
        self.finish(kernel, definitions, before)

    @pytest.mark.parametrize("command, named", [
        (ap.A_SETPOLICY, "audit policy: not restored"),
        (ap.A_SETKMASK, "kernel mask: not restored"),
        (ap.A_SETCLASS, "not restored"),
    ])
    def test_the_kernel_says_yes_and_does_nothing(self, definitions, command,
                                                  named):
        kernel, provisioner, before = self.provisioned(definitions)
        original = kernel.auditon
        lying = [True]

        def liar(cmd, payload):
            if cmd == command and lying[0]:
                kernel.calls.append((cmd, bytes(payload)))
                return 0, bytes(payload)
            return original(cmd, payload)

        kernel.auditon = liar
        failures = provisioner.restore()
        assert any(named in failure for failure in failures), failures
        lying[0] = False
        self.finish(kernel, definitions, before)

    def test_auditing_that_will_not_switch_off(self, definitions):
        kernel, provisioner, before = self.provisioned(definitions)
        original = kernel.auditon
        stuck = [True]

        def liar(cmd, payload):
            if cmd == ap.A_SETCOND and stuck[0]:
                kernel.calls.append((cmd, bytes(payload)))
                return 0, bytes(payload)
            return original(cmd, payload)

        kernel.auditon = liar
        failures = provisioner.restore()
        assert "auditing is still reported active" in failures
        assert not any("suspending" in failure for failure in failures)
        stuck[0] = False
        kernel.suspended = True
        self.finish(kernel, definitions, before)

    def test_a_process_whose_mask_cannot_be_put_back(self, definitions):
        kernel, provisioner, before = self.provisioned(definitions)
        kernel.protected = {75}
        failures = provisioner.restore()
        assert failures == ("mask of pid 75: EPERM",)
        assert kernel.processes[ME] == (0, 0)
        kernel.protected = set()
        self.finish(kernel, definitions, before)

    def test_a_process_that_has_gone_is_not_a_failure(self, definitions):
        kernel, provisioner, before = self.provisioned(definitions)
        original = kernel.auditon

        def racing(cmd, payload):
            if cmd == ap.A_SETPMASK and ap.PINFO.unpack(payload)[0] == 75:
                kernel.exit(75)
            return original(cmd, payload)

        kernel.auditon = racing
        assert provisioner.restore() == ()

    def test_a_trail_that_cannot_be_removed(self, definitions, monkeypatch):
        kernel, provisioner, before = self.provisioned(definitions)
        real = os.unlink

        def stubborn(path, *a, **k):
            if os.path.basename(str(path)).startswith("trail-"):
                raise PermissionError(errno.EPERM, "immutable")
            return real(path, *a, **k)

        monkeypatch.setattr(os, "unlink", stubborn)
        failures = provisioner.restore()
        assert len(failures) == 1 and failures[0].startswith("trail trail-")
        assert failures[0].endswith(": EPERM")
        monkeypatch.setattr(os, "unlink", real)
        self.finish(kernel, definitions, before)

    def test_undo_writes_nothing_it_does_not_need_to(self, definitions):
        """An event class that was already right is not rewritten."""
        kernel = ModelAuditKernel(
            classes={event: expected_class(event) for event in EVENTS})
        provisioner = make(kernel, definitions)
        provisioner.provision()
        mark = len(kernel.calls)
        provisioner.restore()
        assert not [c for c in kernel.calls[mark:] if c[0] == ap.A_SETCLASS]

    def test_the_next_broker_refuses_while_the_undo_still_fails(self, definitions):
        kernel, provisioner, before = self.provisioned(definitions)
        kernel.refuse_commands = {ap.A_SETKMASK}
        assert provisioner.restore()
        successor = make(kernel, definitions)
        with pytest.raises(ProvisioningRefused,
                           match="could not be fully undone"):
            successor.provision()
        assert not successor.active and not kernel.auditing
        self.finish(kernel, definitions, before)


class TestVerifyNamesWhatIsWrong:
    """``verify`` is what the broker uses to stop issuing descriptors, and
    what the device verifier asks. Each thing it checks is broken alone."""

    def provisioned(self, tmp_path):
        kernel = ModelAuditKernel()
        provisioner = make(kernel, tmp_path)
        provisioner.provision()
        assert provisioner.verify() == []
        return kernel, provisioner

    def test_auditing_off(self, definitions):
        kernel, provisioner = self.provisioned(definitions)
        kernel.suspended = True
        assert provisioner.verify() == ["auditing is not active"]

    def test_the_halt_policy_appearing(self, definitions):
        kernel, provisioner = self.provisioned(definitions)
        kernel.policy |= ap.AUDIT_AHLT
        assert provisioner.verify() == ["AUDIT_AHLT is set"]

    @pytest.mark.parametrize("bit", [ap.AUDIT_CNT, ap.AUDIT_ARGV])
    def test_a_policy_bit_cleared(self, definitions, bit):
        kernel, provisioner = self.provisioned(definitions)
        kernel.policy &= ~bit
        assert provisioner.verify() == ["policy lacks AUDIT_CNT or AUDIT_ARGV"]

    @pytest.mark.parametrize("mask", [(PC, CLASSES), (CLASSES, NT), (0, 0)])
    def test_the_kernel_mask_narrowed(self, definitions, mask):
        kernel, provisioner = self.provisioned(definitions)
        kernel.kernel_mask = mask
        assert provisioner.verify() == [
            "kernel mask does not select the classes"]

    def test_one_event_dropped_from_its_class(self, definitions):
        kernel, provisioner = self.provisioned(definitions)
        kernel.classes[32] = 0x200
        assert provisioner.verify() == ["event 32 is not in its class"]

    @pytest.mark.parametrize("mask", [(PC, CLASSES), (CLASSES, PC), (0, 0)])
    def test_this_process_deselected(self, definitions, mask):
        kernel, provisioner = self.provisioned(definitions)
        kernel.processes[ME] = mask
        assert provisioner.verify() == ["this process is not selected"]

    def test_the_trail_file_gone(self, definitions):
        kernel, provisioner = self.provisioned(definitions)
        os.unlink(kernel.trail)
        assert provisioner.verify() == ["no trail file"]

    def test_values_that_cannot_be_read(self, definitions):
        kernel, provisioner = self.provisioned(definitions)
        kernel.refuse_commands = {ap.A_GETPOLICY}
        assert "policy unreadable" in provisioner.verify()


class TestTheHostsDefinitionFiles:
    def wanted(self, tmp_path):
        return make(ModelAuditKernel(), tmp_path)._wanted_classes()

    def test_blank_lines_comments_and_short_lines_are_skipped(self, definitions):
        (definitions / "audit_class").write_text(
            "\n# 0x00000100:nt:not a real line\n\nrubbish\n" + CLASS_FILE
            + "zz:bad:not hex\n0x00000400\n")
        (definitions / "audit_event").write_text(
            "\n#32:AUE_X:commented out:ip\nshort:line\n1:2:3\n"
            "notanumber:AUE:x:pc\n" + EVENT_FILE)
        assert self.wanted(definitions) == {
            event: expected_class(event) for event in EVENTS}

    def test_a_class_line_with_only_mask_and_name(self, definitions):
        (definitions / "audit_class").write_text(
            "0x00000080:pc\n0x00000100:nt\n")
        assert self.wanted(definitions)[32] == NT

    def test_an_event_in_several_classes_keeps_only_ours(self, definitions):
        (definitions / "audit_event").write_text(
            EVENT_FILE.replace("32:AUE_32:event 32:nt",
                               "32:AUE_32:event 32:ip, nt ,fr"))
        assert self.wanted(definitions)[32] == NT

    def test_the_size_bound(self, definitions, monkeypatch):
        size = len((definitions / "audit_event").read_bytes())
        monkeypatch.setattr(ap, "_MAX_DEFINITION_BYTES", size)
        assert self.wanted(definitions)
        monkeypatch.setattr(ap, "_MAX_DEFINITION_BYTES", size - 1)
        with pytest.raises(ProvisioningRefused, match="definitions"):
            self.wanted(definitions)


class TestMessages:
    def test_an_oserror_is_named_by_its_errno(self):
        assert ap._why(PermissionError(errno.EACCES, "x")) == "EACCES"
        assert ap._why(OSError("no errno at all")) == "errno 0"


class TestWhatTheConstructorWillNotAccept:
    @pytest.mark.parametrize("classes", [0, -1, 1 << 32, True, "384", None])
    def test_classes(self, tmp_path, classes):
        with pytest.raises(ValueError):
            AuditProvisioner(ModelAuditKernel(), state_dir=tmp_path / "a",
                             classes=classes)

    def test_no_events(self, tmp_path):
        with pytest.raises(ValueError):
            AuditProvisioner(ModelAuditKernel(), state_dir=tmp_path / "a",
                             events=())

    @pytest.mark.parametrize("limit", [0, -1])
    def test_a_trail_limit_that_is_not_positive(self, tmp_path, limit):
        with pytest.raises(ValueError):
            AuditProvisioner(ModelAuditKernel(), state_dir=tmp_path / "a",
                             max_trail_bytes=limit)

    def test_a_trail_limit_of_one_byte_is_accepted(self, tmp_path):
        AuditProvisioner(ModelAuditKernel(), state_dir=tmp_path / "a",
                         max_trail_bytes=1)

    @pytest.mark.parametrize("interval", [0, -1.0])
    def test_a_sweep_interval_that_is_not_positive(self, tmp_path, interval):
        provisioner = AuditProvisioner(ModelAuditKernel(),
                                       state_dir=tmp_path / "a")
        with pytest.raises(ValueError):
            BsmAuditTelemetry(provisioner, sweep_interval=interval)
        BsmAuditTelemetry(provisioner, sweep_interval=0.001)

    def test_the_process_checked_is_this_one_by_default(self, definitions):
        kernel = ModelAuditKernel(processes={ME: (0, 0), 76: (0, 0)})
        kernel.protected = {ME}
        provisioner = AuditProvisioner(
            kernel, state_dir=definitions / "audit",
            event_file=definitions / "audit_event",
            class_file=definitions / "audit_class")
        with pytest.raises(ProvisioningFailed, match="own audit mask"):
            provisioner.provision()


class TestABrokerKilledWithoutWarning:
    def test_killed_at_any_call_the_next_broker_restores(self, definitions):
        probe = ModelAuditKernel(processes={ME: (0, 0), 80: (0, 0)})
        counting = make(probe, definitions)
        counting.provision()
        total = len(probe.calls)
        counting.restore()
        assert total > 30

        for index in range(total):
            kernel = ModelAuditKernel(policy=0x8, kernel_mask=(0x1, 0x1),
                                      classes={7: 0x200},
                                      processes={ME: (0, 0), 80: (0, 0)})
            before = copy.deepcopy(kernel.state())
            kernel.kill_at = index
            with pytest.raises(Killed):
                make(kernel, definitions).provision()
            kernel.heal()                       # a new process
            successor = make(kernel, definitions)
            successor.provision()
            assert successor.verify() == []
            assert successor.restore() == ()
            assert kernel.state() == before, f"killed at call {index}"
            assert leftovers(definitions) == []

    def test_killed_while_running_then_restarted(self, definitions):
        kernel = ModelAuditKernel(processes={ME: (0, 0), 81: (0x1, 0)})
        before = copy.deepcopy(kernel.state())
        make(kernel, definitions).provision()   # and never restored
        assert kernel.auditing
        successor = make(kernel, definitions)
        successor.provision()
        assert successor.recovered
        successor.restore()
        assert kernel.state() == before

    @pytest.mark.parametrize("content", [
        b"", b"{", b"[]", b"null", b'{"version": 2}',
        b'{"version":1,"condition":2,"policy":-1,"kernel_mask":[0,0],'
        b'"event_classes":{},"class_bits":384}',
        b'{"version":1,"condition":2,"policy":0,"kernel_mask":[0],'
        b'"event_classes":{},"class_bits":384}',
        b'{"version":1,"condition":2,"policy":0,"kernel_mask":[0,4294967296],'
        b'"event_classes":{},"class_bits":384}',
        b'{"version":1,"condition":true,"policy":0,"kernel_mask":[0,0],'
        b'"event_classes":{},"class_bits":384}',
        b'{"version":1,"condition":2,"policy":0,"kernel_mask":[0,0],'
        b'"event_classes":{"x":1},"class_bits":384}',
        b'{"version":1,"condition":2,"policy":0,"kernel_mask":[0,0],'
        b'"event_classes":{"70000":1},"class_bits":384}',
        b'{"version":1,"condition":2,"policy":0,"kernel_mask":[0,0],'
        b'"event_classes":{},"class_bits":1}',
        b"[" * 100000,
        b"\xff\xfe",
    ])
    def test_an_unusable_restore_record_is_a_refusal_not_a_guess(
            self, definitions, content):
        directory = definitions / "audit"
        directory.mkdir(mode=0o700)
        record = directory / ap.STATE_FILE
        record.write_bytes(content)
        os.chmod(record, 0o600)
        kernel = ModelAuditKernel()
        with pytest.raises(ProvisioningRefused):
            make(kernel, definitions).provision()
        assert kernel.writes() == []
        assert record.read_bytes() == content, "the evidence was destroyed"

    def record(self, tmp_path, events, pad=0):
        directory = tmp_path / "audit"
        directory.mkdir(mode=0o700)
        body = json.dumps({"version": 1, "condition": 2, "policy": 0,
                           "kernel_mask": [0, 0], "event_classes": events,
                           "class_bits": CLASSES})
        path = directory / ap.STATE_FILE
        path.write_text(body + " " * pad)
        os.chmod(path, 0o600)
        return path, len(body)

    @pytest.mark.parametrize("key, accepted", [("65535", True),
                                               ("65536", False)])
    def test_the_largest_event_number(self, definitions, key, accepted):
        self.record(definitions, {key: 0})
        kernel = ModelAuditKernel()
        if accepted:
            make(kernel, definitions).provision()
        else:
            with pytest.raises(ProvisioningRefused):
                make(kernel, definitions).provision()
            assert kernel.writes() == []

    @pytest.mark.parametrize("count, accepted", [(4096, True), (4097, False)])
    def test_the_most_events_a_record_may_name(self, definitions, monkeypatch,
                                               count, accepted):
        monkeypatch.setattr(ap, "MAX_STATE_BYTES", 1 << 20)
        self.record(definitions, {str(n): 0 for n in range(count)})
        kernel = ModelAuditKernel()
        if accepted:
            make(kernel, definitions).provision()
        else:
            with pytest.raises(ProvisioningRefused):
                make(kernel, definitions).provision()
            assert kernel.writes() == []

    @pytest.mark.parametrize("over, accepted", [(0, True), (1, False)])
    def test_the_largest_record(self, definitions, over, accepted):
        path, size = self.record(definitions, {})
        path.write_text(path.read_text().rstrip()
                        + " " * (ap.MAX_STATE_BYTES - size + over))
        os.chmod(path, 0o600)
        assert os.path.getsize(path) == ap.MAX_STATE_BYTES + over
        kernel = ModelAuditKernel()
        if accepted:
            make(kernel, definitions).provision()
        else:
            with pytest.raises(ProvisioningRefused):
                make(kernel, definitions).provision()
            assert kernel.writes() == []

    def test_a_restore_record_that_is_a_symlink_is_not_followed(self, definitions):
        directory = definitions / "audit"
        directory.mkdir(mode=0o700)
        target = definitions / "target.json"
        target.write_text(json.dumps({
            "version": 1, "condition": 2, "policy": 0x7FFF,
            "kernel_mask": [0xFFFFFFFF, 0xFFFFFFFF], "event_classes": {},
            "class_bits": CLASSES}))
        os.chmod(target, 0o600)
        (directory / ap.STATE_FILE).symlink_to(target)
        kernel = ModelAuditKernel()
        with pytest.raises(ProvisioningRefused):
            make(kernel, definitions).provision()
        assert kernel.writes() == []

    def test_a_restore_record_others_could_have_written(self, definitions):
        directory = definitions / "audit"
        directory.mkdir(mode=0o700)
        record = directory / ap.STATE_FILE
        record.write_text(json.dumps({
            "version": 1, "condition": 2, "policy": 0,
            "kernel_mask": [0, 0], "event_classes": {},
            "class_bits": CLASSES}))
        os.chmod(record, 0o666)
        kernel = ModelAuditKernel()
        with pytest.raises(ProvisioningRefused):
            make(kernel, definitions).provision()
        assert kernel.writes() == []


class TestTheHaltPolicyIsNeverWritten:
    """AUDIT_AHLT makes an audit failure halt the machine. No path may
    write it: not provisioning, not undo, not recovery from a record
    that has been tampered with to contain it."""

    @staticmethod
    def policies_written(kernel) -> list[int]:
        return [ap.POLICY.unpack(payload)[0] for command, payload
                in kernel.calls if command == ap.A_SETPOLICY]

    def test_across_generated_runs_with_faults(self, definitions):
        rng = random.Random(6503)
        written = 0
        for _ in range(150):
            kernel = random_kernel(rng)
            if rng.random() < 0.5:
                kernel.refuse_at = {rng.randrange(0, 80)}
            provisioner = make(kernel, definitions)
            try:
                provisioner.provision()
                provisioner.restore()
            except (ProvisioningRefused, ProvisioningFailed):
                pass
            policies = self.policies_written(kernel)
            written += len(policies)
            assert not any(p & ap.AUDIT_AHLT for p in policies)
            kernel.heal()
            for name in leftovers(definitions):
                os.unlink(definitions / "audit" / name)
        assert written > 100

    def test_a_tampered_restore_record_cannot_introduce_it(self, definitions):
        directory = definitions / "audit"
        directory.mkdir(mode=0o700)
        record = directory / ap.STATE_FILE
        record.write_text(json.dumps({
            "version": 1, "condition": 2, "policy": ap.AUDIT_AHLT | 0x1,
            "kernel_mask": [0, 0], "event_classes": {},
            "class_bits": CLASSES}))
        os.chmod(record, 0o600)
        kernel = ModelAuditKernel()
        make(kernel, definitions).provision()
        policies = self.policies_written(kernel)
        assert policies and not any(p & ap.AUDIT_AHLT for p in policies)
        assert not kernel.policy & ap.AUDIT_AHLT


class TestTheSweep:
    def test_a_process_from_a_new_session_is_found_and_counted(self, definitions):
        kernel = ModelAuditKernel()
        provisioner = make(kernel, definitions)
        provisioner.provision()
        assert provisioner.gap_processes == 0
        kernel.spawn(90)
        kernel.spawn(91, mask=(PC, PC))
        report = provisioner.sweep()
        assert report.newly_selected == 2
        assert provisioner.gap_processes == 2
        assert kernel.processes[90] == (CLASSES, CLASSES)
        assert kernel.processes[91] == (CLASSES, CLASSES)
        assert provisioner.sweep().newly_selected == 0

    def test_the_first_sweep_is_not_counted_as_a_gap(self, definitions):
        kernel = ModelAuditKernel(processes={ME: (0, 0), 92: (0, 0)})
        provisioner = make(kernel, definitions)
        provisioner.provision()
        assert provisioner.last_sweep.newly_selected == 2
        assert provisioner.gap_processes == 0

    def test_an_inherited_mask_is_not_a_gap(self, definitions):
        kernel = ModelAuditKernel()
        provisioner = make(kernel, definitions)
        provisioner.provision()
        kernel.spawn(93, parent=ME)
        assert provisioner.sweep().newly_selected == 0

    def test_a_process_that_will_not_be_set_is_counted_and_survivable(self, definitions):
        kernel = ModelAuditKernel(processes={ME: (0, 0), 94: (0, 0)})
        kernel.protected = {94}
        provisioner = make(kernel, definitions)
        provisioner.provision()
        assert provisioner.last_sweep.refused == {errno.EPERM: 1}
        assert provisioner.last_sweep.as_dict()["refused"] == {"EPERM": 1}
        assert kernel.processes[94] == (0, 0)
        assert provisioner.restore() == ()

    def test_a_process_that_exits_mid_sweep(self, definitions):
        kernel = ModelAuditKernel(processes={ME: (0, 0), 95: (0, 0)})
        provisioner = make(kernel, definitions)
        provisioner.provision()
        original = kernel.process_ids
        kernel.process_ids = lambda: original() + (96,)
        report = provisioner.sweep()
        assert report.vanished == 1 and not report.refused

    def test_a_pid_reused_by_a_new_process_does_not_keep_the_old_ones_bits(self, definitions):
        """Pid 98 carried the process class before we came. It exits; a
        new process is given the same number and inherits a fully
        selected mask from a swept parent. Restore must clear all of it:
        what pid 98 used to carry belonged to a process that is gone."""
        kernel = ModelAuditKernel(processes={ME: (0, 0), 98: (PC, PC)})
        provisioner = make(kernel, definitions)
        provisioner.provision()
        kernel.exit(98)
        provisioner.sweep()                  # notices that 98 has gone
        kernel.spawn(98, parent=ME)
        provisioner.restore()
        assert kernel.processes[98] == (0, 0)

    def test_what_a_live_process_carried_is_remembered_across_sweeps(self, definitions):
        kernel = ModelAuditKernel(processes={ME: (0, 0), 98: (PC, PC)})
        provisioner = make(kernel, definitions)
        provisioner.provision()
        for _ in range(3):
            provisioner.sweep()
        provisioner.restore()
        assert kernel.processes[98] == (PC, PC)

    def test_an_unreadable_process_list_is_said_out_loud(self, definitions):
        now = [0.0]
        kernel = ModelAuditKernel()
        read_end, write_end = os.pipe()
        os.close(write_end)
        source = BsmAuditTelemetry(make(kernel, definitions),
                                   opener=lambda: os.dup(read_end),
                                   clock=lambda: now[0], sweep_interval=5.0)
        try:
            source.start()
            kernel.process_ids = lambda: ()
            now[0] = 5.0
            assert any("process list could not be read" in note
                       for note in source.maintain())
        finally:
            del kernel.process_ids
            source.stop()
            os.close(read_end)

    def test_the_selected_classes_are_exactly_the_configured_ones(self, definitions):
        kernel = ModelAuditKernel(processes={ME: (0, 0), 97: (0x1, 0x200)})
        make(kernel, definitions).provision()
        assert kernel.processes[97] == (0x1 | CLASSES, 0x200 | CLASSES)


class TestTrailRotation:
    def provisioned(self, tmp_path, limit=1024):
        kernel = ModelAuditKernel()
        provisioner = make(kernel, tmp_path, max_trail_bytes=limit)
        provisioner.provision()
        return kernel, provisioner

    def test_under_the_limit_nothing_happens(self, definitions):
        kernel, provisioner = self.provisioned(definitions)
        trail = kernel.trail
        Path(trail).write_bytes(b"x" * 1023)
        assert provisioner.rotate_trail() is None
        assert kernel.trail == trail

    def test_at_the_limit_the_trail_is_replaced_and_the_old_one_removed(self, definitions):
        kernel, provisioner = self.provisioned(definitions)
        old = kernel.trail
        Path(old).write_bytes(b"x" * 1024)
        assert provisioner.rotate_trail() == "trail rotated"
        assert kernel.trail != old and not os.path.exists(old)
        assert os.path.exists(kernel.trail)
        assert provisioner.verify() == []
        assert len([n for n in leftovers(definitions) if n.startswith("trail-")]) == 1

    def test_a_refused_rotation_keeps_the_trail_the_kernel_has(self, definitions):
        kernel, provisioner = self.provisioned(definitions)
        old = kernel.trail
        Path(old).write_bytes(b"x" * 4096)
        kernel.refuse_auditctl = True
        note = provisioner.rotate_trail()
        assert note and "refused" in note
        assert kernel.trail == old and os.path.exists(old)
        assert len([n for n in leftovers(definitions) if n.startswith("trail-")]) == 1

    def test_repeated_rotation_never_accumulates_files(self, definitions):
        kernel, provisioner = self.provisioned(definitions, limit=1)
        for _ in range(50):
            Path(kernel.trail).write_bytes(b"xx")
            provisioner.rotate_trail()
        assert len(leftovers(definitions)) == 2     # one trail, one record
        provisioner.restore()
        assert leftovers(definitions) == []

    def test_only_files_named_exactly_like_a_trail_are_removed(self, definitions):
        """Restore deletes as root. A name that merely resembles a trail
        -- a prefix, a suffix, a trailing newline (KF-43) -- is not ours
        to delete."""
        kernel, provisioner = self.provisioned(definitions)
        directory = definitions / "audit"
        strangers = ["trail-0123456789abcdef.bsm\n", "xtrail-0123456789abcdef.bsm",
                     "trail-0123456789abcdef.bsm.bak", "trail-0123456789ABCDEF.bsm",
                     "trail-0123456789abcde.bsm", "notes.txt"]
        for name in strangers:
            (directory / name).write_bytes(b"keep")
        stale = directory / "trail-00000000000000aa.bsm"
        stale.write_bytes(b"old")
        provisioner.restore()
        assert sorted(os.listdir(directory)) == sorted(strangers)

    def test_nothing_rotates_when_not_provisioned(self, definitions):
        kernel = ModelAuditKernel()
        assert make(kernel, definitions).rotate_trail(force=True) is None
        assert kernel.calls == []


class TestTheTelemetrySource:
    def source(self, kernel, tmp_path, clock=None, **kw):
        read_end, write_end = os.pipe()
        os.close(write_end)
        opened: list[int] = []

        def opener():
            duplicate = os.dup(read_end)
            opened.append(duplicate)
            return duplicate

        source = BsmAuditTelemetry(make(kernel, tmp_path), opener=opener,
                                   clock=clock or (lambda: 0.0), **kw)
        return source, opened, read_end

    def test_no_descriptor_before_start(self, definitions):
        source, opened, read_end = self.source(ModelAuditKernel(), definitions)
        try:
            with pytest.raises(TelemetryUnavailable):
                source.open_descriptor()
            assert opened == []
        finally:
            os.close(read_end)

    def test_a_refused_provisioning_is_reported_and_nothing_is_issued(self, definitions):
        kernel = ModelAuditKernel(policy=ap.AUDIT_AHLT)
        source, opened, read_end = self.source(kernel, definitions)
        try:
            assert source.start() is False
            assert "AUDIT_AHLT" in source.status()["detail"]
            assert source.status()["available"] is False
            with pytest.raises(TelemetryUnavailable, match="AUDIT_AHLT"):
                source.open_descriptor()
            assert opened == []
        finally:
            os.close(read_end)

    def test_someone_else_switching_auditing_off(self, definitions):
        """The broker reports it and stops issuing descriptors. It does
        not switch auditing back on: it does not know why it went off."""
        now = [0.0]
        kernel = ModelAuditKernel()
        source, opened, read_end = self.source(
            kernel, definitions, clock=lambda: now[0], sweep_interval=5.0)
        try:
            assert source.start() is True
            fd, _ = source.open_descriptor()
            os.close(fd)
            kernel.suspended = True                 # an administrator
            now[0] = 6.0
            calls = len(kernel.calls)
            notes = source.maintain()
            assert any("not active" in note for note in notes)
            with pytest.raises(TelemetryUnavailable, match="not active"):
                source.open_descriptor()
            assert not [c for c in kernel.calls[calls:]
                        if c[0] == ap.A_SETCOND]
            assert not kernel.auditing
            assert source.status()["available"] is False
        finally:
            source.stop()
            os.close(read_end)

    def test_the_sweep_runs_on_its_interval_not_on_every_call(self, definitions):
        now = [0.0]
        kernel = ModelAuditKernel()
        source, _, read_end = self.source(
            kernel, definitions, clock=lambda: now[0], sweep_interval=5.0)
        try:
            source.start()
            sweeps = source.provisioner.sweeps
            source.maintain()
            now[0] = 4.9
            source.maintain()
            assert source.provisioner.sweeps == sweeps
            now[0] = 5.0
            source.maintain()
            assert source.provisioner.sweeps == sweeps + 1
        finally:
            source.stop()
            os.close(read_end)

    def test_stop_restores_and_says_so(self, definitions):
        kernel = ModelAuditKernel(policy=0x8)
        before = copy.deepcopy(kernel.state())
        source, _, read_end = self.source(kernel, definitions)
        try:
            source.start()
            assert source.stop() == ()
            assert kernel.state() == before
            with pytest.raises(TelemetryUnavailable):
                source.open_descriptor()
        finally:
            os.close(read_end)

    def test_upkeep_before_start_touches_nothing(self, definitions):
        kernel = ModelAuditKernel()
        source, _, read_end = self.source(kernel, definitions)
        try:
            assert source.maintain() == ()
            assert kernel.calls == []
        finally:
            os.close(read_end)

    def test_upkeep_reports_a_rotation_and_a_gap(self, definitions):
        now = [0.0]
        kernel = ModelAuditKernel()
        read_end, write_end = os.pipe()
        os.close(write_end)
        source = BsmAuditTelemetry(
            make(kernel, definitions, max_trail_bytes=8),
            opener=lambda: os.dup(read_end), clock=lambda: now[0],
            sweep_interval=5.0)
        try:
            source.start()
            Path(kernel.trail).write_bytes(b"x" * 8)
            kernel.spawn(99)
            kernel.spawn(100)
            now[0] = 5.0
            notes = source.maintain()
            assert "trail rotated" in notes
            assert ("2 processes were running unselected since the last "
                    "sweep") in notes
            now[0] = 10.0
            assert source.maintain() == ()
        finally:
            source.stop()
            os.close(read_end)

    def test_an_undo_that_failed_is_in_the_status(self, definitions):
        kernel = ModelAuditKernel()
        source, _, read_end = self.source(kernel, definitions)
        try:
            original = kernel.auditon

            def refusing(cmd, payload):
                if cmd in (ap.A_SETCOND, ap.A_SETKMASK):
                    kernel.calls.append((cmd, bytes(payload)))
                    if cmd == ap.A_SETCOND or kernel.kernel_mask != (0, 0):
                        return errno.EPERM, bytes(payload)
                return original(cmd, payload)

            kernel.auditon = refusing
            assert source.start() is False
            detail = source.status()["detail"]
            assert "provisioning failed" in detail
            assert "NOT fully undone" in detail
            assert source.restore_failures
        finally:
            os.close(read_end)

    def test_a_device_path_that_is_not_a_device(self, definitions, tmp_path):
        from .test_descriptor_transport import open_descriptors
        ordinary = tmp_path / "not-a-device"
        ordinary.write_bytes(b"")
        kernel = ModelAuditKernel()
        source = BsmAuditTelemetry(make(kernel, definitions),
                                   device=str(ordinary))
        source.start()
        try:
            before = open_descriptors()
            with pytest.raises(TelemetryUnavailable, match="ENOTTY"):
                source.open_descriptor()
            assert open_descriptors() == before
        finally:
            source.stop()

    def test_a_device_that_cannot_be_opened_names_the_reason(self, definitions, tmp_path):
        kernel = ModelAuditKernel()
        source = BsmAuditTelemetry(make(kernel, definitions),
                                   device=str(tmp_path / "absent"))
        source.start()
        try:
            with pytest.raises(TelemetryUnavailable, match="ENOENT"):
                source.open_descriptor()
        finally:
            source.stop()

    def test_a_descriptor_is_closed_if_configuring_it_blows_up(self, definitions, monkeypatch):
        kernel = ModelAuditKernel()
        source, opened, read_end = self.source(kernel, definitions)
        try:
            source.start()

            def explode(self, classes):
                raise RuntimeError("unexpected")

            monkeypatch.setattr(ap.AuditPipe, "configure", explode)
            with pytest.raises(RuntimeError):
                source.open_descriptor()
            (fd,) = opened
            with pytest.raises(OSError):
                os.fstat(fd)
        finally:
            source.stop()
            os.close(read_end)


# ---------------------------------------------------------------------------
# The real kernel, as the unprivileged user this suite runs as.

darwin_unprivileged = pytest.mark.skipif(
    sys.platform != "darwin" or os.geteuid() == 0,
    reason="needs a Darwin kernel and an unprivileged user")


@darwin_unprivileged
class TestTheRealKernelUnprivileged:
    """Negative controls on a real kernel. An unprivileged process -- which
    is what the core is -- must not be able to read the audit
    configuration, let alone change it, and provisioning attempted as
    one must leave nothing behind."""

    def test_the_kernel_refuses_every_command_we_use(self):
        from annulon.response.audit_darwin import LibSystemAuditKernel
        kernel = LibSystemAuditKernel()
        for command, layout in ((ap.A_GETCOND, ap.COND),
                                (ap.A_GETPOLICY, ap.POLICY),
                                (ap.A_GETKMASK, ap.MASK),
                                (ap.A_GETCLASS, ap.EVCLASS),
                                (ap.A_GETPINFO, ap.PINFO)):
            code, _ = kernel.auditon(command, bytes(layout.size))
            assert code == errno.EPERM, (command, code)
        assert ME in kernel.process_ids()

    def test_provisioning_is_refused_and_leaves_nothing(self, tmp_path):
        from annulon.response.audit_darwin import LibSystemAuditKernel
        provisioner = AuditProvisioner(LibSystemAuditKernel(),
                                       state_dir=tmp_path / "audit")
        with pytest.raises(ProvisioningRefused, match="cannot be read"):
            provisioner.provision()
        assert os.listdir(tmp_path / "audit") == []
        assert not provisioner.active

    def test_this_hosts_own_definitions_place_every_consumed_event(self, tmp_path):
        """The real /etc/security files, not the table at the top of
        this file: every event the sensor consumes is listed by this
        host in the process or network class."""
        provisioner = AuditProvisioner(ModelAuditKernel(),
                                       state_dir=tmp_path / "audit")
        wanted = provisioner._wanted_classes()
        assert set(wanted) == set(EVENTS)
        assert wanted[int(AuditEvent.CONNECT)] == NT
        assert wanted[int(AuditEvent.POSIX_SPAWN)] == PC
