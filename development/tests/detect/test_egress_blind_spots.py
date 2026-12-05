"""What the detector could not assess, told apart from what it cleared.

KF-88. `DetectionResult` carried two counters and reported both. One,
`unattributable_violations`, could never be incremented: `_violation` has no
`return None` path, so the `if finding is None` branch guarding it was
unreachable and the field read `0` on every run -- a reader checking "did any
violation go unattributed?" always saw no.

The other, `skipped_uncovered_workload`, absorbed two different outcomes:

  * a workload was identified and the allowlist has no rule for it -- out of
    scope, correctly silent; and
  * the observation could not be bound to any workload at all -- a blind
    spot, where the connection went untested.

Those are not the same fact. An outbound connection nobody could attribute is
the case an operator most needs to see, and it was being reported under a
name that means "this host has no policy for that service".

The detector still does not accuse a workload it cannot identify, and still
does not decide its own collection health -- `trustworthy_absence` is passed
in (ADR-054). It only has to say what it could not look at.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from annulon.detect.egress_policy import (
    EgressAllowlist, EgressPolicyDetector, WorkloadRule,
)
from annulon.identity import EntityKind, EntityRef
from annulon.network.contract import (
    AddressFamily, AttributionConfidence, ConnectionOutcome, Direction,
    Endpoint, NetworkObservation, NetworkOperation, ProcessRef,
    SocketSemantic, Transport,
)

NOW = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
UID = 1500


def _observation(*, entity, address="203.0.113.9", port=443,
                 confidence=AttributionConfidence.CORRELATED):
    return NetworkObservation(
        observation_id="netobs-000000000001",
        operation=NetworkOperation.CONNECT_ATTEMPT,
        transport=Transport.TCP, direction=Direction.OUTBOUND,
        process=ProcessRef(pid=4242, comm="worker", confidence=confidence,
                           entity=entity),
        local=Endpoint("10.0.0.2", 51234, AddressFamily.IPV4),
        remote=Endpoint(address, port, AddressFamily.IPV4),
        observed_at=NOW, sensor_id="tracefs_network",
        outcome=ConnectionOutcome.UNKNOWN,
        socket_semantic=SocketSemantic.CONNECT_INITIATOR)


def _workload(uid):
    return EntityRef(EntityKind.WORKLOAD, "host=h;boot=b", str(uid))


def _detector():
    return EgressPolicyDetector(
        EgressAllowlist((WorkloadRule(
            uid=UID, service_name="worker",
            permitted_destinations=("10.0.0.0/24",)),)),
        host_id="h", boot_id="b")


# --- the negative control --------------------------------------------------

class TestTheDetectorStillDetects:
    def test_a_covered_workload_outside_policy_is_a_finding(self):
        result = _detector().evaluate([_observation(entity=_workload(UID))],
                                      trustworthy_absence=True)
        assert len(result.findings) == 1
        assert result.observations_considered == 1
        assert result.unattributed_observations == 0
        assert result.skipped_uncovered_workload == 0

    def test_a_permitted_destination_is_not_a_finding(self):
        result = _detector().evaluate(
            [_observation(entity=_workload(UID), address="10.0.0.9", port=80)],
            trustworthy_absence=True)
        assert result.findings == []
        assert result.unattributed_observations == 0
        assert result.skipped_uncovered_workload == 0


# --- the two outcomes are told apart ---------------------------------------

class TestABlindSpotIsNotAnEmptyScope:
    def test_an_unattributed_observation_is_counted_as_unattributed(self):
        result = _detector().evaluate([_observation(entity=None)],
                                      trustworthy_absence=True)
        assert result.findings == []
        assert result.unattributed_observations == 1
        assert result.skipped_uncovered_workload == 0, (
            "a connection nobody could attribute was reported as a workload "
            "with no policy")

    def test_a_known_workload_with_no_rule_is_counted_as_uncovered(self):
        result = _detector().evaluate([_observation(entity=_workload(9999))],
                                      trustworthy_absence=True)
        assert result.findings == []
        assert result.skipped_uncovered_workload == 1
        assert result.unattributed_observations == 0

    @pytest.mark.parametrize("entity", [
        None,
        EntityRef(EntityKind.HOST, "host=h;boot=b", "h"),
        EntityRef(EntityKind.WORKLOAD, "host=h;boot=b", "not-a-uid"),
        EntityRef(EntityKind.WORKLOAD, "host=h;boot=b", "1500x"),
    ])
    def test_every_unusable_identity_counts_as_unattributed(self, entity):
        # An entity of the wrong kind and an unparseable identifier are both
        # "no usable workload identity", not "no policy for this workload".
        result = _detector().evaluate([_observation(entity=entity)],
                                      trustworthy_absence=True)
        assert result.unattributed_observations == 1
        assert result.skipped_uncovered_workload == 0

    def test_both_counters_appear_in_the_reported_dict(self):
        result = _detector().evaluate(
            [_observation(entity=None),
             _observation(entity=_workload(9999)),
             _observation(entity=_workload(UID))],
            trustworthy_absence=True)
        assert result.to_dict() == {
            "findings": 1,
            "observations_considered": 3,
            "unattributed_observations": 1,
            "skipped_uncovered_workload": 1,
        }

    def test_the_dead_counter_is_gone(self):
        # It read 0 on every run, which answered "did anything go
        # unattributed?" with "no" regardless of the truth.
        result = _detector().evaluate([], trustworthy_absence=True)
        assert not hasattr(result, "unattributable_violations")
        assert "unattributable_violations" not in result.to_dict()


# --- the refusals that were already right stay right -----------------------

class TestTheDetectorStillRefuses:
    def test_an_unattributed_observation_produces_no_accusation(self):
        result = _detector().evaluate([_observation(entity=None)],
                                      trustworthy_absence=True)
        assert result.findings == []

    def test_weak_attribution_is_inconclusive_rather_than_silent(self):
        from annulon.finding import AssessmentOutcome
        result = _detector().evaluate(
            [_observation(entity=_workload(UID),
                          confidence=AttributionConfidence.PID_ONLY)],
            trustworthy_absence=True)
        assert len(result.findings) == 1
        assert result.findings[0].assessments[-1].outcome \
            is AssessmentOutcome.INCONCLUSIVE

    def test_the_detector_does_not_decide_its_own_health(self):
        from annulon.finding import CollectionHealth
        result = _detector().evaluate(
            [_observation(entity=None), _observation(entity=_workload(UID))],
            trustworthy_absence=True, health_detail="")
        # Six unattributed observations would be a blind spot, and the
        # detector still reports HEALTHY, because health is the sensor's
        # statement and not the detector's inference (ADR-054).
        assert result.findings[0].assessments[-1].collection_health \
            is CollectionHealth.HEALTHY


# --- mutation survivors in the same module ---------------------------------

class TestEveryFindingStatesWhatItCouldNotSee:
    """KF-91. `tools/mutate.py` could delete these guards undetected.

    `python tools/mutate.py --module development/src/annulon/detect/
    egress_policy.py --tests development/tests/detect` reported 11 survivors.
    Three matter for the finding's honesty and one for how a consumer filters
    it:

      * L274 `if not confidence_ok:` -- deletable, and `not X -> X`
        survived too, so a finding could be emitted without declaring that
        the process identity is missing, or declare it on a finding that has
        one. The whole point of `missing` is that a reader sees the gap.
      * L282 `if health is CollectionHealth.DEGRADED:` -- deletable, so a
        finding produced while the sensor was blind need not say so.
      * L341 the `FindingState` mapping -- `Is -> IsNot` survived, which
        swaps INCONCLUSIVE and OPEN. State is what a consumer filters on, so
        an inconclusive finding arriving as OPEN is one an operator acts on.

    Each test below names a mutation it kills.
    """

    @staticmethod
    def _evaluate(*, confidence, trustworthy, detail=""):
        return _detector().evaluate(
            [_observation(entity=_workload(UID), confidence=confidence)],
            trustworthy_absence=trustworthy, health_detail=detail)

    # L274
    def test_weak_attribution_is_declared_as_missing_evidence(self):
        from annulon.evidence import MissingReason
        result = self._evaluate(
            confidence=AttributionConfidence.PID_ONLY, trustworthy=True)
        finding = result.findings[0]
        reasons = [m.reason for m in finding.missing]
        assert MissingReason.CAPABILITY_UNSUPPORTED in reasons
        assert any("process-instance identity" in m.expected
                   for m in finding.missing)

    # L274, `not X -> X`
    def test_firm_attribution_does_not_declare_identity_as_missing(self):
        result = self._evaluate(
            confidence=AttributionConfidence.INSTANCE_BOUND, trustworthy=True)
        assert not any("process-instance identity" in m.expected
                       for m in result.findings[0].missing)

    # L282
    def test_degraded_collection_is_declared_as_missing_evidence(self):
        from annulon.evidence import MissingReason
        result = self._evaluate(
            confidence=AttributionConfidence.INSTANCE_BOUND,
            trustworthy=False, detail="the ring buffer lost 12 events")
        missing = result.findings[0].missing
        assert any(m.reason is MissingReason.SENSOR_UNAVAILABLE
                   for m in missing)
        assert any("complete view" in m.expected for m in missing)

    # L287, `or -> and`
    def test_the_health_detail_is_carried_into_the_missing_evidence(self):
        result = self._evaluate(
            confidence=AttributionConfidence.INSTANCE_BOUND,
            trustworthy=False, detail="the ring buffer lost 12 events")
        assert any("the ring buffer lost 12 events" in m.detail
                   for m in result.findings[0].missing)

    def test_a_blind_sensor_with_no_detail_still_says_something(self):
        result = self._evaluate(
            confidence=AttributionConfidence.INSTANCE_BOUND,
            trustworthy=False, detail="")
        details = [m.detail for m in result.findings[0].missing]
        assert any(d for d in details), "the gap was declared with no reason"

    # L282, counting from a fault
    def test_a_collection_fault_is_counted_as_one(self):
        healthy = self._evaluate(
            confidence=AttributionConfidence.INSTANCE_BOUND, trustworthy=True)
        blind = self._evaluate(
            confidence=AttributionConfidence.INSTANCE_BOUND, trustworthy=False)
        assert blind.findings[0].assessments[-1].summary.missing_from_fault \
            > healthy.findings[0].assessments[-1].summary.missing_from_fault

    # L341
    @pytest.mark.parametrize("confidence,trustworthy,expected_state", [
        (AttributionConfidence.INSTANCE_BOUND, True, "OPEN"),
        (AttributionConfidence.PID_ONLY, True, "INCONCLUSIVE"),
        (AttributionConfidence.INSTANCE_BOUND, False, "INCONCLUSIVE"),
        (AttributionConfidence.PID_ONLY, False, "INCONCLUSIVE"),
    ])
    def test_the_finding_state_matches_the_assessment(
            self, confidence, trustworthy, expected_state):
        from annulon.finding import AssessmentOutcome, FindingState
        result = self._evaluate(confidence=confidence,
                                trustworthy=trustworthy)
        finding = result.findings[0]
        assert finding.state is getattr(FindingState, expected_state)
        # And the two agree, which is the invariant the mutation broke.
        inconclusive = (finding.assessments[-1].outcome
                        is AssessmentOutcome.INCONCLUSIVE)
        assert inconclusive is (finding.state is FindingState.INCONCLUSIVE)

    # L318, L321: the rationale names the reason, not just the verdict
    def test_the_rationale_names_degraded_collection(self):
        result = self._evaluate(
            confidence=AttributionConfidence.INSTANCE_BOUND, trustworthy=False)
        assert "degraded" in result.findings[0].assessments[-1].rationale

    def test_the_rationale_names_weak_attribution(self):
        result = self._evaluate(
            confidence=AttributionConfidence.PID_ONLY, trustworthy=True)
        rationale = result.findings[0].assessments[-1].rationale
        assert "process instance" in rationale
        assert "degraded" not in rationale


class TestTheInputGuardsAreTested:
    """L182, L191, L98: guards whose bodies were deletable undetected."""

    # L182
    @pytest.mark.parametrize("junk", [
        None, 0, "", "netobs-1", [], {}, object(),
    ])
    def test_a_non_observation_is_ignored_rather_than_crashing(self, junk):
        result = _detector().evaluate([junk], trustworthy_absence=True)
        assert result.findings == []
        assert result.observations_considered == 0

    def test_junk_does_not_hide_a_real_observation_beside_it(self):
        result = _detector().evaluate(
            [None, _observation(entity=_workload(UID)), "junk"],
            trustworthy_absence=True)
        assert len(result.findings) == 1

    # L191. The operation must be CONNECT_ATTEMPT: a CONNECT_RESULT is
    # filtered one guard earlier, so testing with one left this guard
    # unexercised while the assertion still passed.
    def test_an_observation_with_no_remote_is_not_considered(self):
        observation = NetworkObservation(
            observation_id="netobs-000000000002",
            operation=NetworkOperation.CONNECT_ATTEMPT,
            transport=Transport.TCP, direction=Direction.OUTBOUND,
            process=ProcessRef(pid=4242, comm="worker",
                               confidence=AttributionConfidence.CORRELATED,
                               entity=_workload(UID)),
            local=None, remote=None, observed_at=NOW,
            sensor_id="tracefs_network", outcome=ConnectionOutcome.UNKNOWN,
            socket_semantic=SocketSemantic.CONNECT_INITIATOR,
            destination_semantic="not_applicable")
        result = _detector().evaluate([observation], trustworthy_absence=True)
        # No destination means no rule can be applied to it. It must not be
        # counted as considered, and must not produce a finding.
        assert result.findings == []
        assert result.observations_considered == 0

    def test_a_remoteless_observation_does_not_hide_a_real_one(self):
        remoteless = NetworkObservation(
            observation_id="netobs-000000000003",
            operation=NetworkOperation.CONNECT_ATTEMPT,
            transport=Transport.TCP, direction=Direction.OUTBOUND,
            process=ProcessRef(pid=4242, comm="worker",
                               confidence=AttributionConfidence.CORRELATED,
                               entity=_workload(UID)),
            local=None, remote=None, observed_at=NOW,
            sensor_id="tracefs_network", outcome=ConnectionOutcome.UNKNOWN,
            socket_semantic=SocketSemantic.CONNECT_INITIATOR,
            destination_semantic="not_applicable")
        result = _detector().evaluate(
            [remoteless, _observation(entity=_workload(UID))],
            trustworthy_absence=True)
        assert len(result.findings) == 1
        assert result.observations_considered == 1

    # L98. `rule_for(None)` returns None with or without the guard, because
    # `None == uid` is false for every rule -- an equivalent mutant rather
    # than a gap. Asserted anyway, because the guard states the intent.
    def test_the_allowlist_refuses_a_none_uid(self):
        allowlist = EgressAllowlist((WorkloadRule(
            uid=UID, service_name="worker",
            permitted_destinations=("10.0.0.0/24",)),))
        assert allowlist.rule_for(None) is None
        assert allowlist.rule_for(UID) is not None
        assert allowlist.rule_for(9999) is None
