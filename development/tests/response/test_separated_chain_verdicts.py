"""The Linux privilege-separation verifier must not score what it did
not measure.

``infra/lab/refvm_separated_chain_verify.py`` runs as root in a VM; its
verdict functions are pure and are held here to the failures this
project has already had: a prober that crashed read as a refusal
(KF-138), no output read as blocked (KF-134), and an outage read as
containment. Each function gets the recorded good answer, and then
every way of not having an answer.
"""

from __future__ import annotations

import importlib.util
import inspect
import os
from pathlib import Path

import pytest

SCRIPT = (Path(__file__).resolve().parents[2] / "infra" / "lab"
          / "refvm_separated_chain_verify.py")
_spec = importlib.util.spec_from_file_location("separated_chain", SCRIPT)
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

CRASH = {"error": "role x produced no result", "exit": 1, "stderr_tail": ""}

# Verbatim from docs/evidence/kf-132-refvm-separated-chain.json.
CONTROLS = {
    "create_an_instance": "EACCES", "disable_an_event": "EACCES",
    "groups": [], "list_tracing": "EACCES", "nft_add_table_exit": 1,
    "nft_add_table_says": "Error: Could not process rule: Operation not "
                          "permitted\nadd table inet annulon_core_probe",
    "open_trace_pipe": "EACCES", "read_loss_counters": "EACCES", "uid": 59001}
INSIDE = {"connect": "OK", "counters": "unauthorized_caller",
          "descriptor": "unauthorized_caller", "gid": 59001, "uid": 59003}
OUTSIDE = {"connect": "EACCES", "counters": "broker_unreachable",
           "descriptor": "broker_unreachable", "gid": 59003, "uid": 59003}
HOLDER = {"access_mode": 0, "descriptor": "GRANTED", "fchmod": "EPERM",
          "reopen_read_only": "EACCES", "reopen_read_write": "EACCES",
          "uid": 59001, "write": "EBADF"}
IDENTITY = {"CapAmb": "0000000000000000", "CapBnd": "0000000000000000",
            "CapEff": "0000000000000000", "CapInh": "0000000000000000",
            "CapPrm": "0000000000000000", "Gid": "59001\t59001\t59001\t59001",
            "Groups": "", "NoNewPrivs": "1",
            "Uid": "59001\t59001\t59001\t59001"}
TRAFFIC = dict(v.EXPECTED_TRAFFIC)
RECOVERY = {"reader": {"descriptor": "GRANTED", "pids": [10, 11]},
            "stale_pids": [1, 2, 3, 4, 5], "stale_lines_before_restart": 12,
            "events_enabled_after_kill": True, "adopted": True}

JUDGES = [
    (v.judge_controls, CONTROLS), (v.judge_stranger_inside, INSIDE),
    (v.judge_stranger_outside, OUTSIDE), (v.judge_holder, HOLDER),
    (v.judge_agent_identity, IDENTITY), (v.judge_traffic, TRAFFIC),
    (v.judge_recovery, RECOVERY),
]


@pytest.mark.parametrize("judge,good", JUDGES)
def test_the_recorded_answer_verifies(judge, good):
    assert judge(good) == "VERIFIED"


@pytest.mark.parametrize("judge,good", JUDGES)
@pytest.mark.parametrize("nothing", [CRASH, {}, None, [], "VERIFIED", 0])
def test_no_answer_is_never_a_verdict(judge, good, nothing):
    assert judge(nothing) == "NOT_RUN"


@pytest.mark.parametrize("judge,good", JUDGES)
def test_every_field_is_needed(judge, good):
    """Dropping any one recorded field must not leave VERIFIED standing,
    unless the field is one the verdict does not read (ids, notes)."""
    unread = {"uid", "gid", "groups", "CapBnd", "NoNewPrivs"}
    for key in good:
        if key in unread:
            continue
        partial = {k: val for k, val in good.items() if k != key}
        assert judge(partial) != "VERIFIED", key


class TestControls:
    @pytest.mark.parametrize("key", ["open_trace_pipe", "list_tracing",
                                     "read_loss_counters", "disable_an_event",
                                     "create_an_instance"])
    def test_any_success_refutes(self, key):
        assert v.judge_controls(dict(CONTROLS, **{key: "OK"})) == "REFUTED"

    def test_a_filter_change_that_succeeded_refutes(self):
        assert v.judge_controls(dict(CONTROLS, nft_add_table_exit=0)) == "REFUTED"

    @pytest.mark.parametrize("change", [
        {"open_trace_pipe": "ENOENT"},       # absent is not refused
        {"list_tracing": "ENOTDIR"},
        {"nft_add_table_says": "nft: command not found"},
        {"nft_add_table_says": ""},
    ])
    def test_failing_for_another_reason_measures_nothing(self, change):
        assert v.judge_controls(dict(CONTROLS, **change)) == "NOT_RUN"


class TestStrangers:
    @pytest.mark.parametrize("key", ["descriptor", "counters"])
    def test_a_grant_refutes_from_either_side(self, key):
        assert v.judge_stranger_inside(dict(INSIDE, **{key: "GRANTED"})) == "REFUTED"
        assert v.judge_stranger_outside(dict(OUTSIDE, **{key: "GRANTED"})) == "REFUTED"

    @pytest.mark.parametrize("change", [
        {"connect": "EACCES"}, {"descriptor": "broker_unreachable"},
        {"descriptor": "rate_limited"}, {"counters": "unavailable"},
        {"descriptor": "no_answer"}])
    def test_inside_only_the_brokers_own_no_counts(self, change):
        assert v.judge_stranger_inside(dict(INSIDE, **change)) == "NOT_RUN"

    def test_outside_reaching_the_socket_refutes(self):
        assert v.judge_stranger_outside(dict(OUTSIDE, connect="OK")) == "REFUTED"
        assert v.judge_stranger_outside(INSIDE) == "REFUTED"

    @pytest.mark.parametrize("change", [
        {"connect": "ENOENT"}, {"connect": "ECONNREFUSED"},
        {"descriptor": "unauthorized_caller"}])
    def test_outside_only_the_filesystems_no_counts(self, change):
        assert v.judge_stranger_outside(dict(OUTSIDE, **change)) == "NOT_RUN"


class TestHolder:
    @pytest.mark.parametrize("key", ["write", "fchmod", "reopen_read_write",
                                     "reopen_read_only"])
    def test_anything_the_holder_could_do_refutes(self, key):
        assert v.judge_holder(dict(HOLDER, **{key: "OK"})) == "REFUTED"

    @pytest.mark.parametrize("mode", [os.O_RDWR, os.O_WRONLY])
    def test_a_writable_descriptor_refutes(self, mode):
        assert v.judge_holder(dict(HOLDER, access_mode=mode)) == "REFUTED"

    def test_no_grant_measures_nothing(self):
        assert v.judge_holder(dict(HOLDER, descriptor="unavailable")) == "NOT_RUN"

    def test_an_unanticipated_error_is_not_a_refusal(self):
        assert v.judge_holder(dict(HOLDER, write="EIO")) == "NOT_RUN"


class TestIdentity:
    @pytest.mark.parametrize("change", [
        {"Uid": "0\t0\t0\t0"}, {"Uid": "59001\t0\t59001\t59001"},
        {"Uid": "59001\t59001\t0\t59001"}, {"Gid": "59001\t0\t59001\t59001"},
        {"CapEff": "0000000000001000"}, {"CapPrm": "0000000000001000"},
        {"CapInh": "0000000000000001"}, {"CapAmb": "0000000000000001"},
        {"Groups": "0"}, {"Groups": "59001 27"},
    ])
    def test_any_retained_privilege_refutes(self, change):
        assert v.judge_agent_identity(dict(IDENTITY, **change)) == "REFUTED"

    def test_an_unreadable_capability_field_is_not_a_pass(self):
        assert v.judge_agent_identity(dict(IDENTITY, CapEff="?")) == "NOT_RUN"

    def test_its_own_group_is_allowed(self):
        assert v.judge_agent_identity(dict(IDENTITY, Groups="59001")) == "VERIFIED"


class TestTraffic:
    @pytest.mark.parametrize("key,value", [
        ("contained_workload", "OPEN"),          # not contained
        ("contained_bystander", "TIMEOUT"),      # a bystander was hit
        ("recovered_workload", "TIMEOUT"),       # never released
        ("recovered_bystander", "TIMEOUT"),      # release left someone blocked
        ("contained_workload", "REFUSED"),       # an outage, not containment
        ("contained_workload", "UNREACHABLE"),
        ("contained_workload", "ERROR_5"),
    ])
    def test_the_wrong_network_behaviour_refutes(self, key, value):
        assert v.judge_traffic(dict(TRAFFIC, **{key: value})) == "REFUTED"

    @pytest.mark.parametrize("key", sorted(v.EXPECTED_TRAFFIC))
    def test_a_probe_with_no_answer_measures_nothing(self, key):
        for nothing in ("PROBE_ERROR", "", None, "BLOCKED"):
            assert v.judge_traffic(dict(TRAFFIC, **{key: nothing})) == "NOT_RUN"

    @pytest.mark.parametrize("key", ["baseline_workload", "baseline_bystander"])
    def test_a_service_that_was_never_up_measures_nothing(self, key):
        """Otherwise a dead service passes for a contained workload."""
        assert v.judge_traffic(dict(TRAFFIC, **{key: "REFUSED"})) == "NOT_RUN"
        assert v.judge_traffic(dict(TRAFFIC, **{key: "TIMEOUT"})) == "NOT_RUN"

    def test_a_run_without_the_post_recovery_bystander_is_not_a_pass(self):
        """The first VERIFIED run predates this reading. Its record must
        not satisfy today's verdict."""
        older = {k: val for k, val in TRAFFIC.items()
                 if k != "recovered_bystander"}
        assert v.judge_traffic(older) == "NOT_RUN"

    def test_an_extra_reading_is_not_ignored(self):
        assert v.judge_traffic(dict(TRAFFIC, surprise="OPEN")) == "NOT_RUN"


class TestRecovery:
    def test_an_old_event_reaching_the_core_refutes(self):
        leaked = dict(RECOVERY, reader={"descriptor": "GRANTED",
                                        "pids": [10, 3]})
        assert v.judge_recovery(leaked) == "REFUTED"

    @pytest.mark.parametrize("change", [
        {"stale_pids": []}, {"stale_pids": [1, 2]},
        {"stale_lines_before_restart": 0},       # the buffer held nothing old
        {"stale_lines_before_restart": 4},
        {"events_enabled_after_kill": False},
        {"adopted": False},                      # it made a fresh instance
        {"reader": {"descriptor": "unavailable"}},
        {"reader": CRASH},
        {"reader": {"descriptor": "GRANTED"}},
    ])
    def test_with_nothing_old_to_leak_it_measures_nothing(self, change):
        assert v.judge_recovery(dict(RECOVERY, **change)) == "NOT_RUN"


def test_the_plain_judge():
    assert v.judge(True) == "VERIFIED" and v.judge(False) == "REFUTED"
    assert v.judge(None) == "NOT_RUN"
    assert v.judge(True, ran=False) == "NOT_RUN"
    assert v.judge(False, ran=False) == "NOT_RUN"


def test_an_error_only_ever_leads_to_not_run():
    """Wherever the script looks for a role's error, the next thing it
    does is answer NOT_RUN. KF-138 was the same test joined by ``or``
    into a passing verdict."""
    lines = inspect.getsource(v).splitlines()
    checks = [i for i, line in enumerate(lines)
              if '"error" in' in line and line.lstrip().startswith(("if", "or"))]
    assert len(checks) >= 5
    for i in checks:
        following = " ".join(lines[i:i + 5])
        assert 'return "NOT_RUN"' in following, lines[i]
    assert not any('!= "OK")' in line for line in lines)


def test_the_overall_verdict(tmp_path, capsys):
    names = [f"q{i}" for i in range(14)]

    def overall(answers):
        report = {"answers": answers, "notes": [], "measurements": {}}
        status = v._finish(report, tmp_path / "out.json")
        return report["verdict"], status

    assert overall(dict.fromkeys(names, "VERIFIED")) == ("VERIFIED", 0)
    # A run that stopped early has fewer answers and is not a pass.
    assert overall(dict.fromkeys(names[:13], "VERIFIED")) == ("INCONCLUSIVE", 1)
    assert overall({}) == ("INCONCLUSIVE", 1)
    assert overall(dict(dict.fromkeys(names, "VERIFIED"),
                        q3="NOT_RUN")) == ("INCONCLUSIVE", 1)
    assert overall(dict(dict.fromkeys(names, "VERIFIED"),
                        q3="REFUTED")) == ("REFUTED", 1)
    # A refutation is not softened by something else not having run.
    assert overall(dict(dict.fromkeys(names, "VERIFIED"), q3="REFUTED",
                        q4="NOT_RUN")) == ("REFUTED", 1)
    assert overall({"q0": "REFUTED"}) == ("REFUTED", 1)
    capsys.readouterr()


class TestAKernelWithoutAttribution:
    """KF-132 on Docker Desktop's linuxkit kernel: no process connector,
    so the agent is PID_ONLY and must contain nothing."""

    NO_CONNECTOR = ("unavailable: cannot open netlink socket: [Errno 93] "
                    "Protocol not supported; attribution cannot exceed PID_ONLY")
    QUIET = dict(TRAFFIC, contained_workload="OPEN")

    def test_the_tier_decides_whether_the_chain_is_testable(self):
        assert v.chain_is_testable(self.NO_CONNECTOR) is False
        assert v.chain_is_testable("process_table: fed by ...") is True
        for nothing in (None, "", "   ", 7, ["x"]):
            assert v.chain_is_testable(nothing) is False

    def test_nothing_contained_is_the_fail_safe_verified(self):
        assert v.judge_fail_safe(False, [], self.QUIET) == "VERIFIED"

    def test_a_request_made_anyway_refutes_it(self):
        assert v.judge_fail_safe(False, [{"action": "applied"}],
                                 self.QUIET) == "REFUTED"

    @pytest.mark.parametrize("key", ["contained_workload", "contained_bystander"])
    def test_anyone_blocked_refutes_it(self, key):
        assert v.judge_fail_safe(False, [], dict(self.QUIET, **{key: "TIMEOUT"})) \
            == "REFUTED"

    def test_it_is_not_asked_where_the_chain_can_run(self):
        assert v.judge_fail_safe(True, [], self.QUIET) == "NOT_RUN"

    @pytest.mark.parametrize("bad", [None, {}, {"contained_workload": "PROBE_ERROR",
                                                "contained_bystander": "OPEN"}])
    def test_no_traffic_reading_measures_nothing(self, bad):
        assert v.judge_fail_safe(False, [], bad) == "NOT_RUN"


def test_a_kernel_that_can_attribute_is_never_asked_the_fail_safe_question():
    """Run 5 on REF-VM: every answer VERIFIED except the fail-safe one,
    NOT_RUN because it did not apply -- and so the run could not pass.
    The question is asked only where attribution is impossible."""
    lines = inspect.getsource(v.main).splitlines()
    (asked,) = [i for i, line in enumerate(lines)
                if 'answers["without_attribution_nothing_was_contained"]' in line]
    assert lines[asked - 1].strip() == "if not attributable:"
    indent = len(lines[asked]) - len(lines[asked].lstrip())
    assert indent > len(lines[asked - 1]) - len(lines[asked - 1].lstrip())
