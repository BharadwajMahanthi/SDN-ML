"""Nothing tested whether the shipped agent proposes containment correctly.

Mutation testing of `annulon/cli/agent.py` against every test directory
that mentions containment left three predicates in `turn()` undetected:

    if finding.assessments[-1].outcome is not AssessmentOutcome.SUPPORTED:
    if not self.propose:
    if proposal.request is None:

Each can be inverted, and the second can be inverted *silently*, with no
test in the repository failing. These are the predicates that decide
whether a privileged action is requested at all:

* inverting the first proposes containment for findings the detector
  declined to support -- an accusation the evidence does not carry;
* inverting the second makes an agent deployed with
  `propose_containment: false` propose containment, and an agent deployed
  to act observe instead. Observe-only is the posture an operator chooses
  when they do not yet trust the detector, and it has to mean what it says;
* inverting the third sends a null request to the broker.

The broker still decides independently -- that boundary is why none of
these is arbitrary privileged execution -- but "the broker would have
caught it" is not a reason to leave the core's own predicate untested.

Findings here are produced by the real detector and proposals by the real
`ContainmentPolicy`. Only the broker client is a stand-in, because it
speaks to another process over a socket, and the real one is exercised
against a real broker elsewhere.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from annulon.cli.agent import Agent
from annulon.detect.egress_policy import (
    EgressAllowlist, EgressPolicyDetector, WorkloadRule,
)
from annulon.finding import AssessmentOutcome
from annulon.identity import EntityKind, EntityRef
from annulon.network.contract import (
    AddressFamily, AttributionConfidence, ConnectionOutcome, Direction,
    Endpoint, NetworkObservation, NetworkOperation, ProcessRef,
    SocketSemantic, Transport,
)

NOW = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
UID = 1500


def _observation(address="203.0.113.9", port=443) -> NetworkObservation:
    return NetworkObservation(
        observation_id="netobs-000000000001",
        operation=NetworkOperation.CONNECT_ATTEMPT,
        transport=Transport.TCP, direction=Direction.OUTBOUND,
        process=ProcessRef(pid=4242, tgid=4242, comm="worker",
                           confidence=AttributionConfidence.CORRELATED,
                           entity=EntityRef(EntityKind.WORKLOAD,
                                            "host=h;boot=b", str(UID))),
        local=Endpoint("10.0.0.2", 51234, AddressFamily.IPV4),
        remote=Endpoint(address, port, AddressFamily.IPV4),
        observed_at=NOW, sensor_id="tracefs_network",
        outcome=ConnectionOutcome.UNKNOWN,
        socket_semantic=SocketSemantic.CONNECT_INITIATOR)


def _findings(*, trustworthy: bool, address="203.0.113.9"):
    """Real findings from the real detector, at a stated collection health."""
    detector = EgressPolicyDetector(
        EgressAllowlist((WorkloadRule(uid=UID, service_name="worker",
                                      permitted_destinations=("10.0.0.0/24",)),)),
        host_id="h", boot_id="b")
    return detector.evaluate([_observation(address)],
                             trustworthy_absence=trustworthy,
                             health_detail="" if trustworthy else "sensor down")


class _Broker:
    """Records what the core asked for, and answers nothing."""

    def __init__(self) -> None:
        self.sent = []

    def send(self, request):
        self.sent.append(request)
        raise AssertionError(
            "the broker was asked to act; the test that allows this must say "
            "so explicitly by replacing this method")


class _AnsweringBroker(_Broker):
    def send(self, request):
        self.sent.append(request)

        class _Reason:
            value = "permitted"

        class _Decision:
            outcome = _Reason()
            reasons = [_Reason()]

        return _Decision()


@pytest.fixture
def agent(monkeypatch):
    def build(*, propose: bool, result):
        instance = Agent({"host_id": "h", "boot_id": "b", "workloads": [],
                          "process_table": False,
                          "liveness_enabled": False,
                          "propose_containment": propose})
        monkeypatch.setattr(instance.sensor, "drain", lambda: [])
        monkeypatch.setattr(instance.detector, "evaluate",
                            lambda *a, **k: result)
        return instance
    return build


class TestASupportedFindingIsRequiredBeforeAnythingIsProposed:

    def test_an_inconclusive_finding_is_never_proposed(self, agent):
        """The detector declined to support it, so the core must not act."""
        result = _findings(trustworthy=False)
        assert result.findings, "the fixture must produce a finding to skip"
        assert all(f.assessments[-1].outcome is not AssessmentOutcome.SUPPORTED
                   for f in result.findings)
        instance = agent(propose=True, result=result)
        instance.client = _Broker()          # raises if asked to act
        report = instance.turn()
        assert instance.client.sent == []
        assert report["outcomes"] == []

    def test_a_supported_finding_is_proposed(self, agent):
        """Positive control. A core that never proposes is not safe either."""
        result = _findings(trustworthy=True)
        assert any(f.assessments[-1].outcome is AssessmentOutcome.SUPPORTED
                   for f in result.findings)
        instance = agent(propose=True, result=result)
        instance.client = _AnsweringBroker()
        report = instance.turn()
        assert len(instance.client.sent) == 1
        assert report["outcomes"][0]["action"] == "permitted"

    def test_the_two_healths_really_do_differ(self):
        """Guards the fixture: if both produced the same outcome, the test
        above would pass without discriminating anything."""
        healthy = _findings(trustworthy=True).findings
        blind = _findings(trustworthy=False).findings
        assert [f.assessments[-1].outcome for f in healthy] != \
               [f.assessments[-1].outcome for f in blind]


class TestObserveOnlyMeansObserveOnly:

    def test_observe_only_sends_nothing_to_the_broker(self, agent):
        result = _findings(trustworthy=True)
        instance = agent(propose=False, result=result)
        instance.client = _Broker()          # raises if asked to act
        report = instance.turn()
        assert instance.client.sent == []
        assert [o["action"] for o in report["outcomes"]] == ["observe_only"]

    def test_the_finding_is_still_reported_when_not_proposing(self, agent):
        """Observe-only must not mean invisible."""
        result = _findings(trustworthy=True)
        instance = agent(propose=False, result=result)
        instance.client = _Broker()
        report = instance.turn()
        assert report["findings"] == len(result.findings)
        assert report["outcomes"][0]["finding"]

    def test_propose_defaults_to_off(self):
        """An agent with no explicit setting must not act on the host."""
        instance = Agent({"host_id": "h", "boot_id": "b", "workloads": [],
                          "process_table": False,
                          "liveness_enabled": False})
        assert instance.propose is False


class TestAPolicyRefusalIsNotSentToTheBroker:
    """The third predicate: `if proposal.request is None`.

    `ContainmentPolicy` declines for reasons of its own -- no assessment,
    not SUPPORTED, degraded collection, or an assessment that does not
    permit containment. A declined proposal has no request, and the agent
    must report the reason instead of handing `None` to the broker.

    The assessment is adjusted directly to exclude temporary containment,
    because the egress detector always permits it for a supported violation
    and so cannot produce this case. It is still a real `Finding` from the
    real detector; one field of its assessment is changed.
    """

    @staticmethod
    def _without_containment(result):
        from dataclasses import replace
        from annulon.finding import ResponseClass
        findings = []
        for finding in result.findings:
            assessment = finding.assessments[-1]
            allowed = tuple(r for r in assessment.allowed_responses
                            if r is not ResponseClass.TEMPORARY_CONTAINMENT)
            findings.append(replace(
                finding, assessments=finding.assessments[:-1]
                + (replace(assessment, allowed_responses=allowed),)))
        return replace(result, findings=findings)

    def test_a_declined_proposal_reports_the_reason_and_sends_nothing(
            self, agent):
        result = self._without_containment(_findings(trustworthy=True))
        assert result.findings
        assert result.findings[0].assessments[-1].outcome \
            is AssessmentOutcome.SUPPORTED, "must get past the first predicate"
        instance = agent(propose=True, result=result)
        instance.client = _Broker()          # raises if asked to act
        report = instance.turn()
        assert instance.client.sent == []
        from annulon.response.from_finding import ProposalOutcome
        assert (report["outcomes"][0]["action"]
                == ProposalOutcome.NOT_PERMITTED_BY_ASSESSMENT)


class TestWhereLoopbackIsActuallyProtected:
    """Not in the core. Recorded because it looks like it should be.

    A connection to loopback produces a supported finding and the core does
    propose containment for it. The protection is the broker's: it refuses
    to restrict `127.0.0.0/8` because its own IPC and health checks run
    over that path (KF-50). Asserted here so that a later session does not
    "fix" the core by adding a second destination policy beside the
    broker's, which is how two policies drift apart and the narrower one
    stops being consulted.
    """

    def test_the_core_proposes_and_does_not_adjudicate_the_destination(
            self, agent):
        result = _findings(trustworthy=True, address="127.0.0.1")
        assert result.findings
        instance = agent(propose=True, result=result)
        instance.client = _AnsweringBroker()
        instance.turn()
        assert len(instance.client.sent) == 1, (
            "the core proposes; if this ever becomes 0, the core has taken "
            "on a destination judgement that belongs to the broker")


class TestTheConfigurationIsActuallyRead:
    """Mutation testing left four `or` defaults undetected.

    They look like formatting. They are not:

    * `host_id` and `boot_id` form the scope of every `EntityRef` the agent
      emits (`host=<id>;boot=<id>`), so getting them from the wrong place
      attributes one host's findings to another;
    * `workloads` is the allowlist. `config.get("workloads") or []` turned
      into `and` yields `[]` whenever workloads ARE configured, so the
      allowlist loads empty, every destination is uncovered, and the agent
      reports zero findings forever while looking entirely healthy. A
      detector that cannot fire is the failure this project keeps finding
      (KF-56), and here it is reachable from one operator-supplied key.
    """

    def test_the_configured_identity_is_used_not_the_machine_name(self):
        instance = Agent({"host_id": "configured-host",
                          "boot_id": "configured-boot",
                          "workloads": [], "process_table": False,
                          "liveness_enabled": False})
        assert instance.host_id == "configured-host"
        assert instance.boot_id == "configured-boot"

    def test_an_absent_identity_falls_back_rather_than_being_empty(self):
        instance = Agent({"workloads": [], "process_table": False,
                          "liveness_enabled": False})
        assert instance.host_id             # the machine name
        assert instance.boot_id == "unknown-boot"

    def test_the_configured_broker_socket_is_used(self, tmp_path):
        socket_path = tmp_path / "broker.sock"
        instance = Agent({"broker_socket": str(socket_path),
                          "workloads": [], "process_table": False,
                          "liveness_enabled": False})
        assert str(socket_path) in str(instance.client._path)

    def test_configured_workloads_reach_the_allowlist(self):
        """The allowlist must not load empty when workloads are configured."""
        instance = Agent({"host_id": "h", "boot_id": "b",
                          "process_table": False,
                          "liveness_enabled": False,
                          "workloads": [{"uid": UID, "service": "worker",
                                         "permitted_destinations": ["10.0.0.0/24"],
                                         "permitted_ports": [443]}]})
        rules = instance.detector._allowlist.rules
        assert len(rules) == 1
        assert rules[0].uid == UID
        assert rules[0].permitted_destinations == ("10.0.0.0/24",)

    def test_an_empty_allowlist_covers_nothing(self):
        """Negative control, so the test above cannot pass by coincidence."""
        instance = Agent({"host_id": "h", "boot_id": "b",
                          "workloads": [], "process_table": False,
                          "liveness_enabled": False})
        assert instance.detector._allowlist.rules == ()
