"""A cosmetic field must not be able to erase a connection.

KF-86 and KF-87, two defects in one place.

KF-86. `comm` is documented in the contract as "useful for humans, never an
identity". The normaliser nevertheless passed the kernel's raw bytes into
`ProcessRef`, whose contract requires printable ASCII, and caught the
resulting `NetworkContractError` by discarding the *whole* observation --
destination, port, pid and all. A process can set its own `comm` to arbitrary
bytes (`prctl(PR_SET_NAME)`), so this is an evasion primitive, not a parsing
nicety: rename yourself `"\\x01evil"` and every connection you open vanishes
before the egress detector sees it. The drop was counted in
`NormalizationStats.unusable_fields`, which the agent's turn report does not
read, so `trustworthy_absence` stayed true throughout.

KF-87. `tgid=event.pid` asserted a thread-group id from the trace line's PID
column, which for a threaded process is the *thread* id. `instance_key`
prefers `tgid` over `pid`, so the fabricated value was the one that would
have identified the process across PID reuse.

The layering these tests hold: the contract keeps refusing a malformed
`comm`, and the normaliser is responsible for never handing it one. Nothing
here loosens `ProcessRef`.
"""

from __future__ import annotations

import pytest

from annulon.network.normalize import NetworkNormalizer
from annulon.network.contract import (
    AttributionConfidence, NetworkContractError, ProcessRef)
from annulon.network.tracefs import RawEvent

STATE_FIELDS = {
    "family": "AF_INET", "protocol": "IPPROTO_TCP",
    "saddr": "10.0.0.5", "sport": "44000",
    "daddr": "203.0.113.9", "dport": "443",
    "oldstate": "TCP_CLOSE", "newstate": "TCP_SYN_SENT",
}

#: Bytes a process can legally put in its own name, and that `_COMM` refuses.
HOSTILE_COMMS = [
    "evil\x01proc",
    "\x01",
    "a\x00b",
    "tab\there",
    "bell\x07",
    "esc\x1b[2J",
    "del\x7f",
    "newline\nsplit",
    "\x80\x81",          # not ASCII at all
    "café",         # legitimate but outside printable ASCII
    "w" * 400,           # longer than the contract allows
]


def _state(comm="worker", pid=4242, flags="....."):
    return RawEvent(kind="inet_sock_set_state", comm=comm, pid=pid, cpu=0,
                    timestamp=10.0, flags=flags, fields=dict(STATE_FIELDS))


def _connect_result(comm="worker", pid=4242):
    return RawEvent(kind="sys_exit_connect", comm=comm, pid=pid, cpu=0,
                    timestamp=10.1, flags=".....", fields={"ret": "-115"})


# --- the negative control --------------------------------------------------

class TestTheOrdinaryCaseStillWorks:
    """If a clean event stopped producing an observation, every assertion
    below would pass for the wrong reason."""

    def test_a_clean_event_produces_an_observation(self):
        normalizer = NetworkNormalizer(sensor_id="s1")
        observation = normalizer.normalize(_state())
        assert observation is not None
        assert str(observation.remote) == "203.0.113.9:443"
        assert observation.process.pid == 4242
        assert observation.process.comm == "worker"

    def test_a_clean_connect_result_produces_an_observation(self):
        normalizer = NetworkNormalizer(sensor_id="s1")
        assert normalizer.normalize(_connect_result()) is not None

    def test_events_that_should_be_dropped_are_still_dropped(self):
        normalizer = NetworkNormalizer(sensor_id="s1")
        broken = dict(STATE_FIELDS, daddr="not-an-address")
        event = RawEvent(kind="inet_sock_set_state", comm="worker", pid=1,
                         cpu=0, timestamp=1.0, flags=".....", fields=broken)
        assert normalizer.normalize(event) is None
        assert normalizer.stats.malformed_address == 1


# --- KF-86: the connection survives a hostile comm -------------------------

class TestAHostileCommDoesNotEraseTheConnection:
    @pytest.mark.parametrize("comm", HOSTILE_COMMS)
    def test_the_observation_is_still_produced(self, comm):
        normalizer = NetworkNormalizer(sensor_id="s1")
        observation = normalizer.normalize(_state(comm=comm))
        assert observation is not None, (
            f"a connection to 203.0.113.9:443 was erased by comm {comm!r}")

    @pytest.mark.parametrize("comm", HOSTILE_COMMS)
    def test_the_security_relevant_fields_are_intact(self, comm):
        normalizer = NetworkNormalizer(sensor_id="s1")
        observation = normalizer.normalize(_state(comm=comm))
        assert str(observation.remote) == "203.0.113.9:443"
        assert observation.process.pid == 4242

    @pytest.mark.parametrize("comm", HOSTILE_COMMS)
    def test_the_hostile_bytes_do_not_reach_the_observation(self, comm):
        # Keeping the observation must not mean carrying the bytes through.
        normalizer = NetworkNormalizer(sensor_id="s1")
        observation = normalizer.normalize(_state(comm=comm))
        text = observation.process.comm
        assert len(text) <= 64
        assert all(0x20 <= ord(c) < 0x7f for c in text), repr(text)
        # And the contract would accept what we built.
        ProcessRef(pid=1, comm=text)

    @pytest.mark.parametrize("comm", HOSTILE_COMMS)
    def test_the_rewrite_is_recorded_rather_than_silent(self, comm):
        normalizer = NetworkNormalizer(sensor_id="s1")
        normalizer.normalize(_state(comm=comm))
        assert normalizer.stats.comm_sanitised == 1
        assert normalizer.stats.to_dict()["comm_sanitised"] == 1

    @pytest.mark.parametrize("comm", HOSTILE_COMMS)
    def test_a_connect_result_is_also_kept(self, comm):
        normalizer = NetworkNormalizer(sensor_id="s1")
        assert normalizer.normalize(_connect_result(comm=comm)) is not None

    def test_a_clean_comm_is_not_counted_as_sanitised(self):
        normalizer = NetworkNormalizer(sensor_id="s1")
        normalizer.normalize(_state(comm="worker"))
        assert normalizer.stats.comm_sanitised == 0

    def test_an_empty_comm_is_not_counted_as_sanitised(self):
        normalizer = NetworkNormalizer(sensor_id="s1")
        normalizer.normalize(_state(comm=""))
        assert normalizer.stats.comm_sanitised == 0

    def test_renaming_does_not_reduce_the_observation_count(self):
        """The whole point, stated as the attacker would measure it."""
        clean = NetworkNormalizer(sensor_id="s1")
        hostile = NetworkNormalizer(sensor_id="s1")
        events = [_state(comm="curl", pid=n) for n in range(1, 11)]
        renamed = [_state(comm="\x01hidden", pid=n) for n in range(1, 11)]
        assert len(clean.normalize_all(events)) == 10
        assert len(hostile.normalize_all(renamed)) == 10


# --- KF-87: tgid is not fabricated -----------------------------------------

class TestTgidIsNotAsserted:
    def test_the_state_transition_does_not_claim_a_tgid(self):
        normalizer = NetworkNormalizer(sensor_id="s1")
        observation = normalizer.normalize(_state(pid=4242))
        # The trace line's PID column is the thread id. The tracefs tier has
        # no way to read the thread group, so it says so.
        assert observation.process.tgid is None
        assert observation.process.pid == 4242

    def test_the_connect_result_does_not_claim_a_tgid(self):
        normalizer = NetworkNormalizer(sensor_id="s1")
        observation = normalizer.normalize(_connect_result(pid=4242))
        assert observation.process.tgid is None

    def test_attribution_confidence_is_unchanged(self):
        # This tier was already PID_ONLY; not fabricating a tgid neither
        # raises nor lowers what it can establish.
        normalizer = NetworkNormalizer(sensor_id="s1")
        observation = normalizer.normalize(_state())
        assert observation.process.confidence \
            is AttributionConfidence.PID_ONLY

    def test_no_instance_key_is_formed_from_this_tier(self):
        normalizer = NetworkNormalizer(sensor_id="s1")
        observation = normalizer.normalize(_state())
        assert observation.process.instance_key is None


# --- KF-86: the drop was invisible -----------------------------------------

class TestDropsAreVisibleToTheAgent:
    def test_produced_is_counted(self):
        # `produced` was declared, reported in `to_dict()`, and never
        # incremented, so a drop rate computed from it read as 100%.
        normalizer = NetworkNormalizer(sensor_id="s1")
        normalizer.normalize_all([_state(pid=1), _state(pid=2)])
        assert normalizer.stats.produced == 2

    def test_the_turn_report_states_what_normalisation_discarded(self):
        from annulon.cli.agent import Agent
        agent = Agent({})
        report = agent.turn()
        assert "normalization" in report, sorted(report)
        assert "dropped" in report["normalization"]


# --- the contract itself is not loosened -----------------------------------

class TestTheContractStillRefuses:
    @pytest.mark.parametrize("comm", [
        "evil\x01proc", "\x7f", "a\x00b", "café", "w" * 65,
    ])
    def test_process_ref_still_rejects_a_malformed_comm(self, comm):
        with pytest.raises(NetworkContractError):
            ProcessRef(pid=1, comm=comm)

    def test_process_ref_still_rejects_a_negative_tgid(self):
        with pytest.raises(NetworkContractError):
            ProcessRef(pid=1, tgid=-1)


# --- mutation survivors in the same module ---------------------------------

class TestSafeCommHandlesANonString:
    """L147, a gap the fix above introduced.

    `_safe_comm` guards `isinstance(raw, str)`, and every test above passes a
    string, so `tools/mutate.py` could delete that guard undetected. Without
    it a non-string `comm` raises `TypeError` out of `normalize()`, which is
    not a `NetworkContractError` and so is not caught -- one malformed event
    would stop the drain loop rather than one observation.

    `RawEvent.comm` is annotated `str` and nothing enforces it; the parser
    builds it from a regular expression, but `RawEvent` is also constructed
    directly by the correlator and by tests. A type annotation standing in
    for validation at a boundary is the KF-74 mistake.
    """

    @pytest.mark.parametrize("comm", [None, 0, 1.5, b"worker", [], {}, object()])
    def test_a_non_string_comm_does_not_raise(self, comm):
        normalizer = NetworkNormalizer(sensor_id="s1")
        observation = normalizer.normalize(_state(comm=comm))
        assert observation is not None
        assert observation.process.comm == ""
        assert str(observation.remote) == "203.0.113.9:443"

    @pytest.mark.parametrize("comm", [None, b"worker", []])
    def test_a_non_string_comm_does_not_stop_the_batch(self, comm):
        normalizer = NetworkNormalizer(sensor_id="s1")
        produced = normalizer.normalize_all(
            [_state(comm=comm, pid=1), _state(comm="curl", pid=2)])
        assert len(produced) == 2

    @pytest.mark.parametrize("comm", [None, b"worker"])
    def test_a_non_string_comm_is_recorded_as_sanitised(self, comm):
        normalizer = NetworkNormalizer(sensor_id="s1")
        normalizer.normalize(_state(comm=comm))
        assert normalizer.stats.comm_sanitised == 1


class TestEquivalentMutantsAreNamedNotAveraged:
    """Four survivors in this module are equivalent mutants, not gaps.

    Recorded here because an unexplained survivor and a survivor that cannot
    be killed look identical in a count, and only one of them is a defect.
    Each is shielded by a downstream check that rejects exactly what the
    guard rejects, so the mutated code reaches the same outcome by a longer
    path. The tests below assert the *outcome*, which is what callers depend
    on; they do not claim to kill the mutation.

      * L259 `local.family is IPV6 and remote.family is IPV6` -- `and -> or`
        is equivalent because `_endpoint` is called with one `family` for
        both endpoints, so the two are never different. The second clause is
        redundant, and the inner `unmapped_local is not None and
        unmapped_remote is not None` guard blocks the mutated path anyway.
      * L308 `if not address` -- `ipaddress.ip_address("")` raises
        `ValueError`, which the next block already returns `None` for.
      * L314 `parsed.version != family.version` -- `Endpoint` refuses an
        address whose version disagrees with its family
        ("address '203.0.113.9' is IPv4 but family says IPv6"), and that
        `NetworkContractError` is caught into the same `None`.
      * L326 `if mapped is None` -- `Endpoint(str(None), ...)` is refused as
        a malformed address, likewise into `None`.
    """

    def test_a_dual_stack_socket_is_recorded_as_the_ipv4_it_is(self):
        # The behaviour L259 and L326 exist for: a v4-mapped address on an
        # AF_INET6 socket is IPv4 on the wire, and an IPv4 egress rule has to
        # match it (KF-38).
        from annulon.network.contract import AddressFamily
        normalizer = NetworkNormalizer(sensor_id="s1")
        observation = normalizer.normalize(RawEvent(
            kind="inet_sock_set_state", comm="curl", pid=1, cpu=0,
            timestamp=1.0, flags=".....",
            fields=dict(STATE_FIELDS, family="AF_INET6",
                        saddrv6="::ffff:10.0.0.5",
                        daddrv6="::ffff:203.0.113.9")))
        assert observation is not None
        assert observation.remote.family is AddressFamily.IPV4
        assert observation.remote.address == "203.0.113.9"
        assert observation.local.family is AddressFamily.IPV4

    def test_a_genuine_ipv6_socket_is_left_as_ipv6(self):
        from annulon.network.contract import AddressFamily
        normalizer = NetworkNormalizer(sensor_id="s1")
        observation = normalizer.normalize(RawEvent(
            kind="inet_sock_set_state", comm="curl", pid=1, cpu=0,
            timestamp=1.0, flags=".....",
            fields=dict(STATE_FIELDS, family="AF_INET6",
                        saddrv6="2001:db8::5", daddrv6="2001:db8::9")))
        assert observation.remote.family is AddressFamily.IPV6
        assert observation.remote.address == "2001:db8::9"

    @pytest.mark.parametrize("fields", [
        # L314: the address and the declared family disagree.
        {"family": "AF_INET", "daddr": "2001:db8::9"},
        {"family": "AF_INET6", "daddrv6": "203.0.113.9"},
        # L308: no address at all.
        {"family": "AF_INET", "daddr": ""},
        {"family": "AF_INET6", "daddrv6": ""},
    ])
    def test_an_address_that_disagrees_with_its_family_is_not_recorded(
            self, fields):
        normalizer = NetworkNormalizer(sensor_id="s1")
        observation = normalizer.normalize(RawEvent(
            kind="inet_sock_set_state", comm="curl", pid=1, cpu=0,
            timestamp=1.0, flags=".....",
            fields=dict(STATE_FIELDS, **fields)))
        # Dropped, and counted -- a destination recorded under the wrong
        # family is worse than no destination, because an egress rule for
        # the right family would never match it.
        assert observation is None
        assert normalizer.stats.malformed_address == 1
