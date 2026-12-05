"""The shipped agent must wire the process tier, and say which tier it got.

KF-65: the agent reported an attribution figure measured with a process
table fed by the experiment harness, while the agent itself wired no table
at all. Its `attribution_tier` was a constant string -- correct at the
moment it was written, and silently wrong the moment a table was wired,
which is the shape of the hard-coded profile label in KF-52.

Two properties are tested here, and they pull in opposite directions on
purpose:

* when the process tier IS available, it is used, because an agent that
  could name a workload and does not leaves every finding INCONCLUSIVE and
  containment never fires;
* when it is NOT available, the agent says so in a way an operator can
  read, and attribution stays at PID_ONLY rather than being presented as
  though a guard had run.

The wired path is driven here with stand-ins for the sensor and table,
which are tested on their own elsewhere; the real netlink connector and a
real kernel are exercised by the REF-VM full-chain run, and no capability
is claimed on the strength of these tests.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from annulon.cli.agent import Agent

SRC = Path(__file__).resolve().parents[2] / "src" / "annulon"


def _agent(**config) -> Agent:
    base = {"host_id": "test-host", "boot_id": "test-boot",
            "workloads": [], "liveness_enabled": False}
    base.update(config)
    return Agent(base)


class TestTheTierIsReportedNotAssumed:

    def test_the_tier_string_is_not_a_constant(self):
        """Two differently-configured agents must not describe one tier."""
        disabled = _agent(process_table=False).attribution_tier
        default = _agent().attribution_tier
        assert disabled != default

    def test_disabling_the_table_is_distinguishable_from_lacking_it(self):
        """An operator choice and a platform limit are different facts."""
        disabled = _agent(process_table=False).attribution_tier
        assert disabled.startswith("disabled:")
        assert "process_table is false" in disabled

    def test_an_unavailable_sensor_names_the_reason(self):
        """Not merely "unavailable" -- the preflight detail reaches the report."""
        agent = _agent()
        tier = agent.attribution_tier
        if agent.table is not None:          # a host that does have it
            pytest.skip("the process tier is available on this host")
        assert tier.startswith("unavailable:")
        # Something diagnostic, not just the word.
        assert len(tier.split(";")[0]) > len("unavailable: ") + 5

    def test_every_unwired_tier_states_the_ceiling(self):
        """A reader must not have to know the tiers to see the limit."""
        for agent in (_agent(process_table=False), _agent()):
            if agent.table is None:
                assert "PID_ONLY" in agent.attribution_tier

    def test_stop_is_safe_with_no_tier_wired(self):
        _agent(process_table=False).stop()        # must not raise


class TestPreflightDecidesWhetherTheSensorIsStarted:
    """Mutation testing found `if not ok:` could be inverted undetected.

    Inverting it makes the agent try to start a sensor that just said it
    could not work. On this platform that start then fails and the tier
    string still begins `unavailable:` -- a different code path reaching a
    similar-looking string, which is precisely why the assertion had to
    stop at the prefix and start looking at the reason.
    """

    class _RefusingSensor:
        """Enough of the HostSensor interface for a manifest to be built."""

        name = "stub_process_sensor"
        version = "0"

        def __init__(self, **_kwargs): self.started = False
        def preflight(self): return False, "SENTINEL-PREFLIGHT-REASON"
        def start(self): self.started = True
        def stop(self): pass
        def events(self, timeout=1.0): return iter(())

        def capabilities(self):
            from annulon.collectors.base import SensorCapability
            return frozenset({SensorCapability.PROCESS_EXEC})

        def requires_root(self): return False

        def health(self):
            from annulon.collectors.base import SensorHealth
            return SensorHealth(running=True, detail="stub")

    def test_the_preflight_reason_reaches_the_report(self, monkeypatch):
        """And via the preflight path specifically.

        `HostAgent.start()` re-runs preflight and raises with the same
        detail, so there are two independent refusals carrying the same
        reason, and an assertion that merely looks for the reason is
        satisfied by either. That is why deleting this guard's body left
        every test passing: a downstream check rejects exactly what it
        rejects. The guard is still correct -- a sensor that said it cannot
        work should not be constructed and started -- so the distinction is
        asserted here rather than the guard being removed as redundant.
        """
        import annulon.cli.agent as module
        monkeypatch.setattr(module, "ProcConnectorSensor", self._RefusingSensor)
        tier = _agent().attribution_tier
        assert tier == ("unavailable: SENTINEL-PREFLIGHT-REASON; "
                        "attribution cannot exceed PID_ONLY")
        # The start-failure path would also carry the reason. It is a real
        # second line of defence, and it is not this one.
        assert "failed to start" not in tier

    def test_a_refused_sensor_is_never_started(self, monkeypatch):
        import annulon.cli.agent as module
        made = []

        class Recording(self._RefusingSensor):
            def __init__(self, **kwargs):
                super().__init__(**kwargs)
                made.append(self)

        monkeypatch.setattr(module, "ProcConnectorSensor", Recording)
        agent = _agent()
        assert made and not any(s.started for s in made)
        assert agent.table is None

    def test_a_sensor_that_passes_preflight_is_started_and_gets_a_table(
            self, monkeypatch):
        """Negative control: the refusal must not be the only outcome."""
        import annulon.cli.agent as module

        class Working(self._RefusingSensor):
            def preflight(self): return True, "available"

        monkeypatch.setattr(module, "ProcConnectorSensor", Working)
        agent = _agent()
        assert agent.table is not None
        assert agent.attribution_tier.startswith("process_table:")
        assert "CORRELATED" in agent.attribution_tier
        agent.stop()


class TestTheWiredPathUsesTheTable:
    """When a table exists, resolution must go through it, not through /proc."""

    class _Source:
        def __init__(self, events): self._events, self.drained = events, 0
        def drain(self, limit=1000):
            self.drained += 1
            events, self._events = self._events, []
            return events
        def stop(self): pass

    class _Table:
        def __init__(self):
            from annulon.detect.process_table import ProcessTableStats
            self.ingested, self.resolved = [], 0
            # The real stats object: `attribution_tier` reads it to report
            # the measured feed, and a stub without one would hide the
            # wired-but-unfed case this exists to make visible (KF-101).
            self.stats = ProcessTableStats()

        def ingest(self, event):
            self.ingested.append(event)
            self.stats.observed_starts += 1
        def resolve_all(self, observations):
            self.resolved += 1
            return list(observations)
        def health(self): return {"marker": "from_the_table"}

    @pytest.fixture
    def wired(self, monkeypatch):
        agent = _agent(process_table=False)
        source = self._Source([{"kind": "process.exec",
                                "attributes": {"pid": 4242}}])
        table = self._Table()
        agent.process_source, agent.table = source, table
        monkeypatch.setattr(agent.sensor, "drain", lambda: [])
        return agent, source, table

    def test_process_events_are_ingested_before_resolution(self, wired):
        agent, source, table = wired
        agent.turn()
        assert source.drained == 1
        assert table.ingested == [{"kind": "process.exec",
                                   "attributes": {"pid": 4242}}]
        assert table.resolved == 1

    def test_the_report_carries_the_table_not_the_late_resolver(self, wired):
        agent, _, _ = wired
        assert agent.turn()["attribution"] == {"marker": "from_the_table"}

    def test_the_late_resolver_is_not_consulted_when_a_table_exists(self, wired):
        agent, _, _ = wired
        before = agent.resolver.stats.to_dict()
        agent.turn()
        assert agent.resolver.stats.to_dict() == before

    def test_stop_actually_stops_the_source(self, wired):
        """Mutation testing found `stop()`'s body could be deleted undetected."""
        agent, source, _ = wired
        stopped = []
        source.stop = lambda: stopped.append(True)
        agent.stop()
        assert stopped == [True]

    @pytest.mark.parametrize("missing", ["process_source", "table"])
    def test_a_half_wired_agent_does_not_take_the_table_path(
            self, wired, missing):
        """Both halves are required, not either.

        `_wire_process_tier` returns both or neither, so this cannot happen
        by that route -- which is exactly why the `and` could be changed to
        an `or` with no test noticing. A half-wired agent must fall back,
        not dereference the half that is None.
        """
        agent, _, _ = wired
        setattr(agent, missing, None)
        report = agent.turn()                    # must not raise
        assert report["attribution"] == agent.resolver.stats.to_dict()


class TestTheUnwiredPathStillReports:
    """Negative control: removing the table must change the report, not break it."""

    def test_the_resolver_stats_are_reported_when_no_table_is_wired(
            self, monkeypatch):
        agent = _agent(process_table=False)
        monkeypatch.setattr(agent.sensor, "drain", lambda: [])
        report = agent.turn()
        assert report["attribution"] == agent.resolver.stats.to_dict()
        assert "marker" not in report["attribution"]

    def test_the_turn_still_reports_the_other_fields(self, monkeypatch):
        agent = _agent(process_table=False)
        monkeypatch.setattr(agent.sensor, "drain", lambda: [])
        report = agent.turn()
        for key in ("observations", "findings", "trustworthy_absence",
                    "attribution_tier", "normalization", "outcomes"):
            assert key in report


class TestInstanceBoundIsNotClaimedByAnyProductionPath:
    """`INSTANCE_BOUND` is reserved for a tier that has not been built.

    The contract defines it as a start time captured at or near the moment
    of the event. The process table captures at process *start* and reads
    `/proc` shortly after, which leaves the residual race only an in-kernel
    capture closes -- that is `NETWORK_TELEMETRY_INKERNEL` (ADR-062,
    formerly named after eBPF), still NOT_RUN on every platform.

    The macOS BSM adapter added in V2-TEL-01 does not change this. It
    removes the `/proc` join for the *uid*, but `AUT_SUBJECT32` carries no
    process start time or generation, so a reused pid remains
    indistinguishable and its ceiling is `CORRELATED`.

    So no production path may emit it, and a later session must not promote
    table hits to it in order to make a report look stronger. That would be
    indistinguishable, in the output, from having built the in-kernel tier.
    """

    def test_no_module_uses_instance_bound(self):
        """Checked against the parsed module rather than its text.

        A line-level grep was the original form, and it had the wrong
        failure modes in both directions. It flagged prose *documenting*
        that the tier is not claimed -- which is the statement we want
        written down -- and it would have passed a real assignment that
        happened to share a line with an explanatory word.

        The AST sees uses and not prose: a docstring or comment mentioning
        the name produces no `Attribute` or `Name` node for it, while every
        genuine reference does. String literals are checked too, so the
        enum cannot be reached by value as `AttributionConfidence(
        "instance_bound")`.
        """
        import ast

        offenders = []
        for path in SRC.rglob("*.py"):
            # The enum's own definition and the membership test that makes
            # it sufficient are the two legitimate uses.
            if path.name == "contract.py":
                continue
            try:
                tree = ast.parse(path.read_text())
            except SyntaxError as exc:            # pragma: no cover
                offenders.append(f"{path.relative_to(SRC)}: unparseable: {exc}")
                continue
            for node in ast.walk(tree):
                where = getattr(node, "lineno", "?")
                if isinstance(node, ast.Attribute) and (
                        node.attr == "INSTANCE_BOUND"):
                    offenders.append(
                        f"{path.relative_to(SRC)}:{where}: attribute access")
                elif isinstance(node, ast.Name) and (
                        node.id == "INSTANCE_BOUND"):
                    offenders.append(
                        f"{path.relative_to(SRC)}:{where}: name reference")
                elif isinstance(node, ast.Constant) and isinstance(
                        node.value, str) and (
                            node.value == "instance_bound"):
                    offenders.append(
                        f"{path.relative_to(SRC)}:{where}: enum value "
                        f"literal")
        assert not offenders, (
            "INSTANCE_BOUND is reserved for the in-kernel capture tier "
            "(NETWORK_TELEMETRY_INKERNEL, NOT_RUN); these paths use it: "
            + "; ".join(offenders))

    def test_the_guard_would_catch_a_real_assignment(self):
        """A guard that cannot fail is worth nothing (KF-56, KF-108).

        The AST check is exercised against source that does what the
        guard forbids, so the mechanism is demonstrated rather than
        assumed.
        """
        import ast

        def offending(source: str) -> bool:
            tree = ast.parse(source)
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and (
                        node.attr == "INSTANCE_BOUND"):
                    return True
                if isinstance(node, ast.Name) and (
                        node.id == "INSTANCE_BOUND"):
                    return True
                if isinstance(node, ast.Constant) and (
                        node.value == "instance_bound"):
                    return True
            return False

        assert offending(
            "c = AttributionConfidence.INSTANCE_BOUND") is True
        assert offending(
            'c = AttributionConfidence("instance_bound")') is True
        assert offending("from x import INSTANCE_BOUND; c = INSTANCE_BOUND")
        # Prose must not trip it, or the honest documentation of the
        # limitation becomes un-writable.
        assert offending(
            '"""Attribution is CORRELATED, never INSTANCE_BOUND."""') is False
        assert offending("# INSTANCE_BOUND is not claimed here") is False

    def test_the_tier_is_still_defined_and_still_sufficient(self):
        """Reserving it must not mean deleting it."""
        from annulon.network.contract import AttributionConfidence as AC
        assert AC.INSTANCE_BOUND.value == "instance_bound"
        assert AC.INSTANCE_BOUND.sufficient_for_workload_attribution


class TestAWiredButUnfedTableReadsAsDegraded:
    """The first real-kernel run of this wiring found exactly this state.

    The connector was delivering 150 events for 50 processes, the agent had
    wired a table, and the table had `observed_starts: 0` because `ingest`
    read `kind` while the sensor emits `event_type` (KF-100). The tier
    string said the table was "fed by the netlink process connector", so the
    report was indistinguishable from a working one (KF-101).

    A statement about wiring is not a statement about a working feed.
    """

    def test_an_unfed_table_says_so_and_names_the_fallback(self):
        from annulon.detect.process_table import ProcessTable
        instance = Agent({"host_id": "h", "boot_id": "b", "workloads": [],
                          "process_table": False,
                          "liveness_enabled": False})
        instance.table = ProcessTable(host_id="h", boot_id="b")
        instance.process_source = object()
        tier = instance.attribution_tier
        assert "MEASURED: 0 process starts ingested" in tier
        assert "PID_ONLY" in tier
        assert "late /proc" in tier

    def test_a_fed_table_reports_what_it_ingested(self):
        from annulon.detect.process_table import ProcessTable
        instance = Agent({"host_id": "h", "boot_id": "b", "workloads": [],
                          "process_table": False,
                          "liveness_enabled": False})
        table = ProcessTable(host_id="h", boot_id="b")
        # A real connector event, with the attribute the real sensor uses.
        table.ingest({"event_type": "host.process.exec",
                      "attributes": {"pid": os.getpid()}})
        instance.table = table
        instance.process_source = object()
        tier = instance.attribution_tier
        assert "MEASURED: 1 start(s) ingested" in tier
        assert "0 process starts ingested" not in tier

    def test_the_two_states_are_distinguishable(self):
        """Negative control: if both read the same, nothing was measured."""
        from annulon.detect.process_table import ProcessTable
        unfed = Agent({"host_id": "h", "boot_id": "b", "workloads": [],
                       "process_table": False,
                          "liveness_enabled": False})
        unfed.table = ProcessTable(host_id="h", boot_id="b")
        unfed.process_source = object()
        fed = Agent({"host_id": "h", "boot_id": "b", "workloads": [],
                     "process_table": False,
                          "liveness_enabled": False})
        table = ProcessTable(host_id="h", boot_id="b")
        table.ingest({"event_type": "host.process.exec",
                      "attributes": {"pid": os.getpid()}})
        fed.table = table
        fed.process_source = object()
        assert unfed.attribution_tier != fed.attribution_tier


class TestIngestAcceptsTheSensorThatExists:
    """KF-100: the generic reader matched no real sensor.

    `ProcConnectorSensor` emits `host.process.exec` in an `Event` whose
    field is `event_type`. `ingest` read only `kind`, so every real event
    was dropped silently and the table stayed empty on a host where the
    sensor was working.
    """

    @pytest.mark.parametrize("field", ["event_type", "kind"])
    @pytest.mark.parametrize("suffix,counter", [
        ("exec", "observed_starts"), ("fork", "observed_starts"),
        ("exit", "observed_exits"),
    ])
    def test_both_event_shapes_are_accepted(self, field, suffix, counter):
        from annulon.detect.process_table import ProcessTable
        table = ProcessTable(host_id="h", boot_id="b")
        table.ingest({field: f"host.process.{suffix}",
                      "attributes": {"pid": os.getpid()}})
        assert getattr(table.stats, counter) == 1
        assert table.stats.ingest_uninterpretable == 0

    def test_an_event_object_not_a_dict_is_accepted(self):
        """The real sensor hands over an object, never a dict."""
        from annulon.detect.process_table import ProcessTable

        class _Event:
            event_type = "host.process.exec"
            attributes = {"pid": os.getpid()}

        table = ProcessTable(host_id="h", boot_id="b")
        table.ingest(_Event())
        assert table.stats.observed_starts == 1

    @pytest.mark.parametrize("event", [
        {"event_type": "host.network.connect", "attributes": {"pid": 1}},
        {"event_type": "host.process.exec", "attributes": {}},
        {"event_type": "", "attributes": {"pid": 1}},
        {"attributes": {"pid": 1}},
        {},
    ])
    def test_an_uninterpretable_event_is_counted_not_dropped(self, event):
        """A tolerant reader that discards in silence is how KF-100 hid."""
        from annulon.detect.process_table import ProcessTable
        table = ProcessTable(host_id="h", boot_id="b")
        table.ingest(event)
        assert table.stats.ingest_uninterpretable == 1
        assert table.stats.observed_starts == 0


class TestLivenessMustBeProvedNotAssumed:
    """KF-103: the shipped agent never fired a liveness probe.

    `NetworkLivenessMonitor` was constructed and `consider()` was called on
    every observation, but `run()` -- which actually fires a probe and waits
    for it to return -- was never called. So `status()` stayed
    `NEVER_PROBED`, `network_collection_health` recorded that the network
    path had never been proved, `trustworthy_absence` was false for the life
    of the process, and every finding came out INCONCLUSIVE. The agent could
    not propose containment for anything, ever.

    Measured on REF-VM before the fix: a nine-second run with a working
    sensor produced 18 observations and 12 table attributions, with
    `findings: 0` and `trustworthy_absence: false`.
    """

    def test_disabling_the_probe_does_not_make_absence_trustworthy(self,
                                                                   monkeypatch):
        """The flag must only ever make the agent more conservative."""
        from annulon.network.liveness import network_collection_health
        instance = _agent(liveness_enabled=False)
        monkeypatch.setattr(instance.sensor, "drain", lambda: [])
        monkeypatch.setattr(instance.sensor, "health",
                            lambda: {"running": True, "loss": {"total": 0}})
        instance.turn()
        assert instance.monitor.status() == "NEVER_PROBED"
        health = network_collection_health(instance.sensor.health(),
                                           instance.monitor)
        assert health.trustworthy_absence is False

    def test_an_unprobed_agent_reports_never_probed(self, monkeypatch):
        """The report must distinguish "blind" from "not yet asked"."""
        instance = _agent(liveness_enabled=False)
        monkeypatch.setattr(instance.sensor, "drain", lambda: [])
        assert instance.turn()["liveness"] == "NEVER_PROBED"

    def test_a_probe_is_due_immediately_on_a_fresh_agent(self):
        """Not after the first interval: an agent that waits five minutes
        before its first proof is blind for five minutes."""
        instance = _agent(liveness_enabled=True)
        assert instance._liveness_due == 0.0

    def test_the_probe_is_not_fired_again_until_the_interval_elapses(self,
                                                                    monkeypatch):
        fired = []
        instance = _agent(liveness_enabled=True, liveness_interval_seconds=100.0)
        monkeypatch.setattr(instance.monitor, "run",
                            lambda *a, **k: fired.append(True))
        assert instance.maybe_prove_liveness(now=1000.0) is True
        assert instance.maybe_prove_liveness(now=1050.0) is False
        assert instance.maybe_prove_liveness(now=1101.0) is True
        assert len(fired) == 2

    def test_a_probe_that_cannot_open_a_socket_does_not_stop_the_agent(
            self, monkeypatch):
        """An agent that stops observing because its self-check failed has
        traded all visibility for a diagnostic."""
        instance = _agent(liveness_enabled=True)

        def _refuse(*_args, **_kwargs):
            raise OSError("no sockets today")

        monkeypatch.setattr(instance.monitor, "run", _refuse)
        monkeypatch.setattr(instance.sensor, "drain", lambda: [])
        assert instance.maybe_prove_liveness(now=1.0) is False
        instance.turn()                       # must not raise

    def test_the_probe_uses_the_same_pipeline_as_real_traffic(self,
                                                              monkeypatch):
        """A probe down a second path proves that path, not this one."""
        instance = _agent(liveness_enabled=True)
        drained = []
        monkeypatch.setattr(instance.sensor, "drain",
                            lambda: drained.append(True) or [])
        instance._pump()
        assert drained == [True]
