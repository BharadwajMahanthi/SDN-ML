"""Configuration and wiring for a core that gets its kernel stream from
the broker (ADR-067, KF-132, KF-139).

The property under test is that the choice is *stated*. An agent that
decided by looking at its own uid would self-provision whenever it
happened to be root, and a misconfigured deployment would never notice
it was running the privileged path.
"""

from __future__ import annotations

import grp
import json
import os
import sys
import time
from pathlib import Path

import pytest

from annulon.cli import agent as agent_cli
from annulon.cli import broker as broker_cli
from annulon.cli.agent import Agent
from annulon.cli.broker import _socket_group, build_server
from annulon.network.tracefs import (
    BROKER_STREAM, TracefsNetworkSensor, TracefsUnavailable,
)
from annulon.response.client import TelemetryGrant, TelemetryRefused

BASE = {"host_id": "h", "boot_id": "b", "process_table": False,
        "liveness_enabled": False}
LINE = ("          python3-4242    [001] ..... 100.000001: "
        "inet_sock_set_state: family=AF_INET protocol=IPPROTO_TCP "
        "sport=40000 dport=443 saddr=10.0.0.5 daddr=10.0.0.9 "
        "saddrv6=::ffff:10.0.0.5 daddrv6=::ffff:10.0.0.9 "
        "oldstate=TCP_CLOSE newstate=TCP_SYN_SENT\n")


class StubClient:
    """Stands in for the broker client. A test double: the real client
    against a real broker is ``tests/response/test_telemetry_*``."""

    def __init__(self) -> None:
        self.read_end, self.write_end = os.pipe()
        self.refuse: str | None = None
        self.counters: object = {"overrun": 0, "commit_overrun": 0,
                                 "dropped": 0}
        self.streams: list[str] = []
        self.descriptor = self.read_end
        self.configuration: dict = {"events": ["sock/inet_sock_set_state"]}

    def request_telemetry_descriptor(self, stream):
        self.streams.append(stream)
        if self.refuse:
            raise TelemetryRefused(self.refuse, "detail")
        return TelemetryGrant(descriptor=self.descriptor, stream=stream,
                              configuration=self.configuration)

    def request_telemetry_counters(self, stream):
        self.streams.append(stream)
        if isinstance(self.counters, BaseException):
            raise self.counters
        return self.counters

    def close(self) -> None:
        for fd in (self.read_end, self.write_end):
            try:
                os.close(fd)
            except OSError:
                pass


@pytest.fixture
def client():
    made = StubClient()
    yield made
    made.close()


def broker_agent(client) -> Agent:
    agent = Agent(dict(BASE, telemetry_from_broker=True))
    agent.client = client
    return agent


class TestTheSettingIsStated:
    def test_the_default_is_self_provisioning(self):
        agent = Agent(dict(BASE))
        assert agent.telemetry_from_broker is False
        assert isinstance(agent.sensor, TracefsNetworkSensor)
        assert agent.sensor.reads_supplied_descriptor is False

    def test_told_to_ask_the_broker_it_builds_no_sensor_of_its_own(self):
        agent = Agent(dict(BASE, telemetry_from_broker=True))
        assert agent.telemetry_from_broker is True
        assert agent.sensor is None

    @pytest.mark.parametrize("value", ["true", "false", 1, 0, None, "yes", [True]])
    def test_only_a_boolean_is_accepted(self, value):
        """The string "false" must not turn this on, or off (KF-135)."""
        with pytest.raises(SystemExit) as caught:
            Agent(dict(BASE, telemetry_from_broker=value))
        assert "telemetry_from_broker" in str(caught.value)

    def test_being_root_does_not_change_the_choice(self, monkeypatch):
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        assert Agent(dict(BASE, telemetry_from_broker=True)).sensor is None
        monkeypatch.setattr(os, "geteuid", lambda: 59001)
        assert Agent(dict(BASE)).sensor is not None

    def test_the_socket_path_reaches_the_client_in_both_modes(self):
        for mode in (True, False):
            agent = Agent(dict(BASE, telemetry_from_broker=mode,
                               broker_socket="/x/y.sock"))
            assert agent.client._path == "/x/y.sock"


class TestStartingOnTheBrokersDescriptor:
    def test_it_asks_for_the_linux_stream_and_reads_it(self, client):
        agent = broker_agent(client)
        agent.start_sensor()
        try:
            assert client.streams == [BROKER_STREAM]
            assert agent.sensor.reads_supplied_descriptor is True
            os.write(client.write_end, LINE.encode())
            end = time.monotonic() + 3
            events = []
            while not events and time.monotonic() < end:
                events = agent.sensor.drain()
                time.sleep(0.02)
            assert events and events[0].pid == 4242
            assert agent.sensor.health()["enabled_events"] == [
                "sock/inet_sock_set_state"]
        finally:
            agent.sensor.stop()
        client.read_end = -1

    @pytest.mark.parametrize("reason", [
        "unauthorized_caller", "broker_unreachable", "rate_limited",
        "unavailable", "descriptor_not_read_only"])
    def test_a_refusal_is_a_sensor_failure_that_names_the_reason(
            self, client, reason):
        client.refuse = reason
        agent = broker_agent(client)
        with pytest.raises(TracefsUnavailable) as caught:
            agent.start_sensor()
        assert reason in str(caught.value) and BROKER_STREAM in str(caught.value)
        assert agent.sensor is None

    def test_a_refusal_does_not_fall_back_to_self_provisioning(
            self, client, monkeypatch):
        """Even as root. Falling back would put the core on the
        privileged path the operator configured it away from."""
        monkeypatch.setattr(os, "geteuid", lambda: 0)

        def forbidden(*a, **k):
            raise AssertionError("fell back to provisioning tracefs")

        monkeypatch.setattr(TracefsNetworkSensor, "_locate_tracefs",
                            staticmethod(forbidden))
        client.refuse = "unavailable"
        agent = broker_agent(client)
        with pytest.raises(TracefsUnavailable):
            agent.start_sensor()
        assert agent.sensor is None

    def test_a_descriptor_the_sensor_refuses_is_closed(self, client, tmp_path):
        target = tmp_path / "f"
        target.write_text("")
        writable = os.open(target, os.O_RDWR)
        client.descriptor = writable
        agent = broker_agent(client)
        with pytest.raises(TracefsUnavailable):
            agent.start_sensor()
        with pytest.raises(OSError):
            os.fstat(writable)                   # not leaked
        assert agent.sensor is None

    def test_starting_twice_does_not_take_a_second_descriptor(self, client):
        agent = broker_agent(client)
        agent.start_sensor()
        try:
            with pytest.raises(TracefsUnavailable):
                agent.start_sensor()
            assert client.streams == [BROKER_STREAM]
        finally:
            agent.sensor.stop()
        client.read_end = -1

    @pytest.mark.parametrize("configuration", [
        {}, {"events": None}, {"events": "sock/x"}, {"events": [1, 2]},
        {"events": ["a/b", None]}])
    def test_an_odd_configuration_is_not_trusted_for_event_names(
            self, client, configuration):
        client.configuration = configuration
        agent = broker_agent(client)
        agent.start_sensor()
        try:
            assert agent.sensor.health()["enabled_events"] == []
        finally:
            agent.sensor.stop()
        client.read_end = -1

    def test_the_self_provisioning_agent_does_not_ask_the_broker(
            self, client, monkeypatch):
        started = []
        monkeypatch.setattr(TracefsNetworkSensor, "start",
                            lambda self: started.append(self))
        agent = Agent(dict(BASE))
        agent.client = client
        agent.start_sensor()
        assert client.streams == [] and len(started) == 1


class TestLossThroughTheBroker:
    def test_the_three_counters_are_passed_on(self, client):
        client.counters = {"overrun": 4, "commit_overrun": 1, "dropped": 9,
                           "something_new": 3}
        assert broker_agent(client)._kernel_loss() == (4, 1, 9)
        assert client.streams == [BROKER_STREAM]

    @pytest.mark.parametrize("counters", [
        TelemetryRefused("broker_unreachable"), TelemetryRefused("rate_limited"),
        {}, {"overrun": 0, "dropped": 0}, {"overrun": 0, "commit_overrun": 0},
        {"commit_overrun": 0, "dropped": 0}])
    def test_a_refusal_or_a_missing_counter_is_unknown(self, client, counters):
        client.counters = counters
        assert broker_agent(client)._kernel_loss() is None

    def test_unknown_loss_stops_the_sensor_attesting(self, client):
        agent = broker_agent(client)
        agent.start_sensor()
        try:
            assert agent.sensor.health()["attests_completeness"] is True
            client.counters = TelemetryRefused("broker_unreachable")
            health = agent.sensor.health()
            assert health["attests_completeness"] is False
            assert health["loss"]["known"] is False
        finally:
            agent.sensor.stop()
        client.read_end = -1


class TestTheCommandSaysWhatItLacks:
    def _run(self, tmp_path, monkeypatch, config, *, uid):
        path = tmp_path / "agent.json"
        path.write_text(json.dumps(dict(BASE, **config)))
        monkeypatch.setattr(os, "geteuid", lambda: uid)

        def unavailable(self):
            raise TracefsUnavailable("tracefs is not accessible")

        monkeypatch.setattr(Agent, "start_sensor", unavailable)
        with pytest.raises(SystemExit) as caught:
            agent_cli.main(["--config", str(path), "--once"])
        return str(caught.value)

    def test_unprivileged_and_not_told_to_ask_names_the_setting(
            self, tmp_path, monkeypatch):
        said = self._run(tmp_path, monkeypatch, {}, uid=59001)
        assert "network sensor unavailable" in said
        assert '"telemetry_from_broker": true' in said

    def test_root_is_not_told_to_change_the_setting(self, tmp_path, monkeypatch):
        said = self._run(tmp_path, monkeypatch, {}, uid=0)
        assert "network sensor unavailable" in said
        assert "telemetry_from_broker" not in said

    def test_already_asking_the_broker_is_not_told_to_ask_it(
            self, tmp_path, monkeypatch):
        said = self._run(tmp_path, monkeypatch,
                         {"telemetry_from_broker": True}, uid=59001)
        assert "telemetry_from_broker" not in said


class TestTheBrokersConfiguration:
    def config(self, tmp_path, **changes) -> Path:
        raw = {"socket_path": str(tmp_path / "r" / "b.sock"),
               "journal_path": str(tmp_path / "j" / "a.jsonl"),
               "caller_uids": {"59001": "annulon-core"},
               "backend": "unavailable"}
        raw.update(changes)
        path = tmp_path / "broker.json"
        path.write_text(json.dumps(raw))
        return path

    def telemetry(self, **changes) -> dict:
        section = {"stream": "tracefs_network", "callers": ["annulon-core"]}
        section.update(changes)
        return section

    @pytest.mark.skipif(sys.platform.startswith("linux"),
                        reason="on Linux the stream is legitimately built")
    def test_the_linux_stream_is_refused_on_another_platform(self, tmp_path):
        with pytest.raises(SystemExit) as caught:
            build_server(self.config(tmp_path, telemetry=self.telemetry()))
        assert "Linux" in str(caught.value) and sys.platform in str(caught.value)

    def test_the_linux_stream_is_built_on_linux(self, tmp_path, monkeypatch):
        monkeypatch.setattr(broker_cli.sys, "platform", "linux")
        broker, _ = build_server(self.config(
            tmp_path, telemetry=self.telemetry(buffer_kb=256)))
        status = broker.telemetry_status()
        assert status["stream"] == "tracefs_network"
        assert status["buffer_kb"] == 256 and status["available"] is False
        assert broker.status()["telemetry_stream"] == "tracefs_network"

    @pytest.mark.parametrize("setting", [
        {"state_dir": "/var/db/x"}, {"max_trail_bytes": 10},
        {"sweep_seconds": 1.0}])
    def test_the_other_streams_settings_are_refused_not_ignored(
            self, tmp_path, monkeypatch, setting):
        monkeypatch.setattr(broker_cli.sys, "platform", "linux")
        with pytest.raises(SystemExit) as caught:
            build_server(self.config(tmp_path,
                                     telemetry=self.telemetry(**setting)))
        assert "has no setting" in str(caught.value)

    def test_a_linux_setting_on_the_darwin_stream_is_refused(self, tmp_path):
        with pytest.raises(SystemExit) as caught:
            build_server(self.config(tmp_path, telemetry={
                "stream": "bsm_audit", "callers": ["annulon-core"],
                "buffer_kb": 64}))
        assert "has no setting" in str(caught.value)

    @pytest.mark.parametrize("size", [0, -4, True, "4096", 4096.5, 1 << 19])
    def test_a_bad_buffer_size_is_fatal(self, tmp_path, monkeypatch, size):
        monkeypatch.setattr(broker_cli.sys, "platform", "linux")
        with pytest.raises(SystemExit):
            build_server(self.config(tmp_path,
                                     telemetry=self.telemetry(buffer_kb=size)))

    @pytest.mark.parametrize("stream", [None, "", "tracefs", ["tracefs_network"],
                                        "TRACEFS_NETWORK", 7])
    def test_an_unknown_stream_is_fatal_and_lists_the_known_ones(
            self, tmp_path, stream):
        with pytest.raises(SystemExit) as caught:
            build_server(self.config(tmp_path,
                                     telemetry=self.telemetry(stream=stream)))
        assert "bsm_audit" in str(caught.value)
        assert "tracefs_network" in str(caught.value)

    def test_the_socket_group_reaches_the_server(self, tmp_path):
        own = grp.getgrgid(os.getgid())
        for given in (own.gr_gid, own.gr_name):
            _, server = build_server(self.config(tmp_path, socket_group=given))
            assert server._config.socket_group == own.gr_gid
        _, server = build_server(self.config(tmp_path))
        assert server._config.socket_group is None


class TestTheSocketGroupSetting:
    def test_absent_is_none_and_zero_is_zero(self):
        assert _socket_group(None) is None
        assert _socket_group(0) == 0
        assert _socket_group(59001) == 59001

    def test_a_name_resolves(self):
        own = grp.getgrgid(os.getgid())
        assert _socket_group(own.gr_name) == own.gr_gid

    @pytest.mark.parametrize("value", [True, False, -1, "", 1.0, [20],
                                       {"gid": 20}])
    def test_anything_else_is_fatal(self, value):
        with pytest.raises(SystemExit) as caught:
            _socket_group(value)
        assert "socket_group" in str(caught.value)

    def test_a_group_that_does_not_exist_is_fatal_and_not_echoed(self):
        """A broker that started anyway would be one its core can never
        reach, with nothing in the log to say why."""
        with pytest.raises(SystemExit) as caught:
            _socket_group("no-such-group-annulon-test")
        assert "does not exist" in str(caught.value)
        assert "no-such-group-annulon-test" not in str(caught.value)


class TestTheBrokerRefusesAConfigurationItCannotHonour:
    """Survivors of the first mutation run on ``cli/broker.py``: each of
    these checks could be deleted without a test noticing. Every one is
    a way of starting a broker that is not the one the operator asked
    for."""

    def write(self, tmp_path, raw) -> Path:
        path = tmp_path / "broker.json"
        path.write_text(json.dumps(raw))
        return path

    def base(self, tmp_path, **changes) -> dict:
        raw = {"socket_path": str(tmp_path / "b.sock"),
               "journal_path": str(tmp_path / "j" / "a.jsonl"),
               "caller_uids": {"59001": "annulon-core"},
               "backend": "unavailable"}
        raw.update(changes)
        return raw

    @pytest.mark.parametrize("document", [[], "x", 7, None, True])
    def test_a_configuration_that_is_not_an_object(self, tmp_path, document):
        with pytest.raises(SystemExit):
            build_server(self.write(tmp_path, document))

    def test_an_unknown_backend_is_fatal_and_lists_the_known_ones(self, tmp_path):
        with pytest.raises(SystemExit) as caught:
            build_server(self.write(tmp_path, self.base(
                tmp_path, backend="iptables-or-something")))
        assert "unknown enforcement backend" in str(caught.value)
        assert "known:" in str(caught.value)

    @pytest.mark.parametrize("section", [[], "tracefs_network", 7, True])
    def test_a_telemetry_section_that_is_not_an_object(self, tmp_path, section):
        with pytest.raises(SystemExit) as caught:
            build_server(self.write(tmp_path, self.base(
                tmp_path, telemetry=section)))
        assert "telemetry must be an object" in str(caught.value)

    @pytest.mark.parametrize("callers", [
        "annulon-core", {"annulon-core": True}, [1], [""], ["annulon-core", ""],
        [None], [["annulon-core"]]])
    def test_callers_that_are_not_a_list_of_names(self, tmp_path, monkeypatch,
                                                  callers):
        monkeypatch.setattr(broker_cli.sys, "platform", "linux")
        with pytest.raises(SystemExit) as caught:
            build_server(self.write(tmp_path, self.base(tmp_path, telemetry={
                "stream": "tracefs_network", "callers": callers})))
        assert "must be a list of caller names" in str(caught.value)

    def test_a_caller_no_uid_maps_to_is_fatal(self, tmp_path, monkeypatch):
        """Almost certainly a typo, and it would grant nobody, silently."""
        monkeypatch.setattr(broker_cli.sys, "platform", "linux")
        with pytest.raises(SystemExit) as caught:
            build_server(self.write(tmp_path, self.base(tmp_path, telemetry={
                "stream": "tracefs_network",
                "callers": ["annulon-core", "anulon-core"]})))
        assert "anulon-core" in str(caught.value)
        assert "no caller_uids entry maps to" in str(caught.value)

    def test_no_callers_is_allowed_and_grants_nobody(self, tmp_path, monkeypatch):
        monkeypatch.setattr(broker_cli.sys, "platform", "linux")
        for section in ({"stream": "tracefs_network"},
                        {"stream": "tracefs_network", "callers": []},
                        {"stream": "tracefs_network", "callers": None}):
            _, server = build_server(self.write(
                tmp_path, self.base(tmp_path, telemetry=section)))
            assert server._config.telemetry_callers == frozenset()

    def test_the_darwin_stream_is_refused_on_another_platform(
            self, tmp_path, monkeypatch):
        monkeypatch.setattr(broker_cli.sys, "platform", "linux")
        with pytest.raises(SystemExit) as caught:
            build_server(self.write(tmp_path, self.base(tmp_path, telemetry={
                "stream": "bsm_audit", "callers": ["annulon-core"]})))
        assert "Darwin" in str(caught.value) and "linux" in str(caught.value)

    def test_stated_identity_is_used_and_absent_identity_is_the_hosts(
            self, tmp_path):
        _, server = build_server(self.write(tmp_path, self.base(
            tmp_path, host_id="stated-host", boot_id="stated-boot")))
        assert server._config.host_id == "stated-host"
        assert server._config.boot_id == "stated-boot"
        _, server = build_server(self.write(tmp_path, self.base(tmp_path)))
        assert server._config.host_id == os.uname().nodename
        assert server._config.boot_id not in ("", "stated-boot", "None")


class TestStillMoreRefusals:
    def test_a_misspelt_setting_is_refused_and_named(self, tmp_path, monkeypatch):
        monkeypatch.setattr(broker_cli.sys, "platform", "linux")
        path = tmp_path / "broker.json"
        path.write_text(json.dumps({
            "socket_path": str(tmp_path / "b.sock"),
            "journal_path": str(tmp_path / "j" / "a.jsonl"),
            "caller_uids": {"59001": "annulon-core"}, "backend": "unavailable",
            "telemetry": {"stream": "tracefs_network",
                          "callers": ["annulon-core"], "bufer_kb": 64}}))
        with pytest.raises(SystemExit) as caught:
            build_server(path)
        assert "bufer_kb" in str(caught.value)

    def test_a_broker_off_darwin_never_loads_the_darwin_modules(self, tmp_path):
        """The check before the import is what keeps them unloaded; a
        second refusal inside the Darwin module would still produce the
        error message, so the message alone does not prove this."""
        import subprocess
        config = tmp_path / "broker.json"
        config.write_text(json.dumps({
            "socket_path": str(tmp_path / "b.sock"),
            "journal_path": str(tmp_path / "j" / "a.jsonl"),
            "caller_uids": {"59001": "annulon-core"}, "backend": "unavailable",
            "telemetry": {"stream": "bsm_audit", "callers": ["annulon-core"]}}))
        src = Path(broker_cli.__file__).resolve().parents[2]
        script = (
            "import sys, json\n"
            "from pathlib import Path\n"
            "from annulon.cli import broker as b\n"
            "b.sys.platform = 'linux'\n"
            "try:\n"
            f"    b.build_server(Path({str(config)!r}))\n"
            "except SystemExit as e:\n"
            "    said = str(e)\n"
            "print(json.dumps({'said': said, 'loaded': sorted(\n"
            "    m for m in sys.modules if m in (\n"
            "        'annulon.response.audit_darwin',\n"
            "        'annulon.response.audit_provisioning'))}))\n")
        done = subprocess.run([sys.executable, "-c", script],
                              env=dict(os.environ, PYTHONPATH=str(src)),
                              capture_output=True, text=True, timeout=60)
        result = json.loads(done.stdout.strip().splitlines()[-1])
        assert "Darwin" in result["said"]
        assert result["loaded"] == []
